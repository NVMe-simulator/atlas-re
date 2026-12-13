"""SK hynix EKSSCHEP, EBCP and EBINCEP2 sector directories."""
from collections import Counter
import hashlib
import re
import struct
import zlib

from ..common import IntegrityError


_CONTAINERS = {
    b'EKSSCHEP': 'hynix_eksschep',
    b'EBCP\x15\x01\x15\x20': 'hynix_ebcp',
    b'EBINCEP2': 'hynix_ebincep2',
}
CONTAINERS = frozenset(_CONTAINERS.values())
_BIT_REVERSE = bytes(int(f'{n:08b}'[::-1], 2) for n in range(256))


def directory_crc(data):
    """Unreflected CRC-32, poly 04C11DB7, initial FFFFFFFF, final XOR zero."""
    reg = zlib.crc32(bytes(data).translate(_BIT_REVERSE)) ^ 0xffffffff
    return int.from_bytes(reg.to_bytes(4, 'little').translate(_BIT_REVERSE), 'big')


def _check_crc(data, start, end, field):
    stored, = struct.unpack_from('<I', data, field)
    if directory_crc(memoryview(data)[start:end]) != stored:
        raise IntegrityError(f'SK hynix CRC mismatch at {field:#x}')


def hynix_container(data):
    return _CONTAINERS.get(bytes(data[:8]))


def _section(data, magic, group, field, start, stop, *, align=False):
    if stop-start < 48 or data[start:start+8] != magic:
        raise ValueError('SK hynix section header missing')
    name = data[start+8:start+16].rstrip(b'\x00\xbb\xcc')
    length, pad, address, rounded = struct.unpack_from('<4I', data, start+16)
    if (not re.fullmatch(rb'[A-Za-z0-9_]{1,8}', name) or not length or pad >= 512 or
            rounded % 512 or length + pad != rounded or length > stop-start-48):
        raise ValueError('SK hynix section length or name mismatch')
    count = rounded // 512
    data_offset = start + 48
    tags_offset = data_offset + rounded
    end = tags_offset + 4*count
    # In the BC directories the group, including the last tag table, is
    # rounded up to eight bytes. No group padding belongs to the last item.
    if ((end+7) & ~7 if align else end) != stop or any(data[end:stop]):
        raise ValueError('SK hynix sector data/tag table length mismatch')
    tags = memoryview(data)[tags_offset:end]
    tag_max = max(v for v, in struct.iter_unpack('<I', tags))
    # Distinguish sections with the same label (e.g. I_TCM and D_TCM).
    # Keep both words as stored, without interpreting a group as a CPU id.
    kind, section_group = struct.unpack_from('<II', data, start+32)
    return dict(member=name.decode('ascii'), header_offset=group, table_offset=field,
                offset=start, size=end-start, transport_address=address, data_offset=data_offset,
                tags_offset=tags_offset, sector_count=count, tag_max=tag_max,
                section_word=kind, section_group=section_group, section_id_hex=data[start+40:start+48].hex(),
                tags_sha256=hashlib.sha256(tags).hexdigest(),
                declared_length=length, padding_bytes=pad)


def _directory(data, start, stop, magic):
    if stop - start < 48 or data[start:start+8] != magic:
        raise ValueError('missing SK hynix directory header')
    count, size = struct.unpack_from('<II', data, start + 12)
    if not 1 <= count <= 128:
        raise ValueError('invalid SK hynix directory count')
    first = start + 44 + 4*count
    end = first + size
    if end > stop:
        raise ValueError('SK hynix directory outside parent')
    offsets = struct.unpack_from(f'<{count}I', data, start + 44)
    if offsets[0] or list(offsets) != sorted(set(offsets)) or offsets[-1] >= size:
        raise ValueError('invalid SK hynix relative offsets')
    return first, end, [first+n for n in offsets] + [end]


def _suffix_key(data, outer_end):
    # BC511 carries a 264-byte public-key record both outside the counted
    # directory and in each group trailer. This is not a trusted signing root.
    if len(data) - outer_end != 272:
        raise ValueError('unsupported SK hynix outer suffix length')
    tail = data[outer_end:]
    if (tail[:4] != b'\x02\0\0\0'
            or tail[260:264] != b'\x01\0\x01\0' or tail[268:] != b'\x8d\x13\0\0'):
        raise ValueError('unsupported SK hynix outer suffix')
    from cryptography.hazmat.primitives.asymmetric import rsa
    modulus = int.from_bytes(tail[4:260], 'big')
    if modulus.bit_length() != 2048 or modulus % 2 == 0:
        raise ValueError('invalid SK hynix embedded RSA modulus')
    return tail[:264], rsa.RSAPublicNumbers(65537, modulus).public_key()


def _check_group(data, group, end, stop, record, key):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    if stop - end != 816:
        raise ValueError('invalid SK hynix embedded-key group length')
    tail = data[end:stop]
    if (tail[:4] != record[:4] or tail[260:524] != record
            or any(tail[524:556]) or tail[556:560] != record[:4]):
        raise ValueError('invalid SK hynix embedded-key group trailer')
    try:
        key.verify(bytes(tail[4:260]), memoryview(data)[group:end+4],
                   padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
    except InvalidSignature as exc:
        raise IntegrityError('SK hynix group signature does not match stored bytes') from exc


def _padding_evidence(data, rows):
    """Describe stored-byte equality only. Never trim bytes or infer plaintext.

    Compare the bytes even for the dominant tag. A 16-bit collision can
    involve an unrelated sector. Ties and partial disagreements are unsafe.
    """
    if max(r['tag_max'] for r in rows) > 65535 or sum(r['sector_count'] for r in rows) > 65536:
        return {}
    def tags(r):
        return struct.iter_unpack('<I', memoryview(data)[r['tags_offset']:r['offset']+r['size']])
    counts = Counter(t for r in rows for t, in tags(r))
    top = counts.most_common(2)
    t, copies = top[0]
    if copies < 3 or (len(top) == 2 and top[1][1] == copies):
        return {}
    positions = []
    values = Counter()
    for r in rows:
        for i, (v,) in enumerate(tags(r)):
            if v != t:
                continue
            pos = r['data_offset'] + i*512
            fingerprint = hashlib.sha256(data[pos:pos+512]).digest()
            positions.append((r['offset'], pos, fingerprint))
            values[fingerprint] += 1
    fingerprint, count = values.most_common(1)[0]
    if count < 3 or count*2 <= copies or len(top) == 2 and count <= top[1][1]:
        return {}
    first = next(pos for _,pos,h in positions if h == fingerprint)
    ref = data[first:first+512]
    groups = set()
    for group, pos, h in positions:
        sector = data[pos:pos+512]
        if h == fingerprint:
            if sector != ref:
                return {}
            groups.add(group)
        elif any(sector[k:k+16] == ref[k:k+16] for k in range(0, 512, 16)):
            return {}
    confirmed, tails = 0, 0
    for r in rows:
        blocks = r['padding_bytes']//16
        tails += bool(blocks)
        for k in range(512 - 16*blocks, 512, 16):
            at = r['tags_offset'] - 512 + k
            rotated = (k + 16) % 512
            if data[at:at+16] != ref[k:k+16] or data[at:at+16] == ref[rotated:rotated+16]:
                return {}
            confirmed += 1
    if tails < 2 or len(groups) < 2:
        return {}
    return dict(common_sector_tag_hex=f'0x{t:04x}', common_sector_copies=count,
                common_sector_tag_collisions=copies-count, common_sector_file_offset=first,
                common_sector_sha256=fingerprint.hex(), matched_padding_blocks_16b=confirmed)


def _bc_directory(data, start, stop, magic, alignment):
    """Offsets are relative to the end of the variable-length index."""
    if stop - start < 84 or data[start:start+8] != magic:
        raise ValueError('SK hynix BC directory header missing')
    size, _, _, count, _, _, payload, _, trailer = struct.unpack_from('<9I', data, start+12)
    base = start + 80 + 4*count
    end = start + size
    if not 1 <= count <= 128 or end + trailer > stop or base + payload != end:
        raise ValueError('invalid SK hynix BC directory length')
    offsets = struct.unpack_from(f'<{count}I', data, start+80)
    if (offsets[0] != -base % alignment or any(data[base:base+offsets[0]])
            or list(offsets) != sorted(set(offsets)) or offsets[-1] >= payload):
        raise ValueError('invalid SK hynix BC directory offsets')
    return end, trailer, [base+offset for offset in offsets] + [end]


def _check_bc_digest(data, start, field):
    if hashlib.sha256(memoryview(data)[start:field]).digest() != data[field:field+32]:
        raise IntegrityError('SK hynix BC SHA-256 does not match stored bytes')


def _bc_sections(data):
    magic = data[:8]
    alignment = 16 if magic == b'EBINCEP2' else 8
    outer_end, trailer, groups = _bc_directory(data, 0, len(data), magic, alignment)
    revision = data[48:56]
    tail = data[outer_end+trailer:]
    if (not re.fullmatch(rb'[A-Za-z0-9]{8}', revision) or trailer not in (0x770, 0x774)
            or len(tail) >= 1024 or any(tail) or tail and len(data) % 1024):
        raise ValueError('invalid SK hynix BC revision or package suffix')
    rows = []
    for group, stop in zip(groups, groups[1:]):
        end, trailer, items = _bc_directory(data, group, stop, b'P'+magic[1:], 1)
        following = end + trailer
        # The next group starts on an aligned address. The final group
        # ends where the outer suffix starts, without extra alignment.
        padding = 0 if stop == groups[-1] else -following % alignment
        if (group % alignment or data[group+48:group+56] != revision or trailer != 0x150
                or following + padding != stop or any(data[following:stop])):
            raise ValueError('invalid SK hynix BC group revision or trailer')
        _check_crc(data, group, end+8, end+8)
        _check_bc_digest(data, group, end+16)
        for i, (start, limit) in enumerate(zip(items, items[1:])):
            if len(rows) >= 1024:
                raise ValueError('too many SK hynix BC sections')
            rows.append(_section(data, b'I'+magic[1:], group, group+80+4*i, start, limit,
                                 align=limit == end))
    # Each stored digest covers all bytes from the start of the package
    # up to its own field, so the second includes the first.
    _check_crc(data, 0, 76, 76)
    for relative in (0x4e0, 0x628):
        _check_crc(data, 0, outer_end+relative-8, outer_end+relative-8)
        _check_bc_digest(data, 0, outer_end+relative)
    checks = dict(group_sha256_count=len(groups)-1, prefix_sha256_count=2,
                  group_crc_count=len(groups)-1, prefix_crc_count=3)
    return dict(padding_evidence=_padding_evidence(data, rows), verification=checks,
                revision=revision.decode('ascii'), directory=rows, header_offsets=[0, *groups[:-1]])


def transport_metadata(layout):
    return {**layout['padding_evidence'], **layout['verification'], 'revision': layout['revision'],
            'sector_count': sum(e['sector_count'] for e in layout['directory'])}


def hynix_sections(data):
    container = hynix_container(data)
    if not container:
        return None
    if container != 'hynix_eksschep':
        return _bc_sections(data)
    first, end, groups = _directory(data, 0, len(data), b'EKSSCHEP')
    revision = data[36:44]
    outer_end = end
    embedded = _suffix_key(data, end) if end != len(data) else None
    if not re.fullmatch(rb'[A-Za-z0-9]{8}', revision):
        raise ValueError('SK hynix outer size or revision mismatch')
    rows = []
    checked = 0
    for group, stop in zip(groups, groups[1:]):
        start, end, items = _directory(data, group, stop, b'PKSSCHEP')
        # Each counted inner directory excludes its trailer. The final group
        # in BC501 also has a four-byte package suffix.
        trailer = struct.unpack_from('<I', data, group+36)[0]
        if (trailer == 816) != bool(embedded):
            raise ValueError('SK hynix group trailer disagrees with outer suffix')
        if embedded:
            _check_group(data, group, end, stop, *embedded)
        if stop-end != trailer and not (stop == len(data) and stop-end == trailer+4):
            raise ValueError('SK hynix group length mismatch')
        if trailer == 260:
            _check_crc(data, start, end, group+20)
            checked += 1
        for i, (start, stop_item) in enumerate(zip(items, items[1:])):
            rows.append(_section(data, b'IKSSCHEP', group, group+44+4*i, start, stop_item))
    verification = (dict(embedded_key_groups=len(groups)-1, outer_suffix_offset=outer_end,
                         modulus_sha256=hashlib.sha256(embedded[0][4:260]).hexdigest(),
                         group_check='RSA-PSS-SHA256 with embedded key; not vendor authentication') if embedded else {})
    if checked:
        if checked != len(groups)-1:
            raise ValueError('mixed SK hynix group trailer variants')
        # BC501 includes the last four bytes and all group trailers in the
        # outer CRC. The two inner CRCs only cover their own section ranges.
        _check_crc(data, 12, first, 8)
        _check_crc(data, first, outer_end, 20)
        verification.update(group_crc_count=checked, package_crc_count=2)
    return dict(padding_evidence=_padding_evidence(data, rows), verification=verification, revision=revision.decode('ascii'), directory=rows, header_offsets=[0, *groups[:-1]])
