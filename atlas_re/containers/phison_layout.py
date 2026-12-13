"""Transport extents of Phison CODE BLOCK containers. All offsets are file offsets."""
import struct
import zlib

from ..common import IntegrityError


_MAGIC = b'CODE BLOCK\x55\xaa\xaa\x55\x00\xff'
_SECTOR = 512
_VERSIONS = {
    b'PS5025': {b'P003': b'\x00\x00\x05\x0d'},
    b'PS5027': {b'M007': b'\x00\x00\x03\x0d', b'M003': b'\x00\x00\x05\x0d', b'P00A': b'\x00\x00\x05\x13',
                b'P006': b'\x00\x00\x05\x13', b'P007': b'\x00\x00\x05\x0d'},
    b'PS5029': {b'M00B': b'\x00\x00\x03\x0d', b'P003': b'\x00\x00\x05\x0d'},
    b'PS5031': {b'P502': b'\x00\x00\x05\x30', b'P022': b'\x00\x00\x05\x0d'},
}
_SINGLE = {
    # Header identifier, BE body length field, trailer in 512-byte sectors.
    b'PS5019': (b'M006\x00\x00\x03\x01', 0x92, 3),
    b'PS5021': (b'M007\x00\x00\x03\x01', 0x92, 3),
    b'PS5921': (b'M003\x00\x00\x05\x0d', 0xae, 5),
}


def block_crc(data):
    """Zero-initialised CRC-32, bytes LSB first, register stored unreversed as u32 LE."""
    # zlib reflects the register and applies initial and final complements.
    reflected = zlib.crc32(data, 0xffffffff) ^ 0xffffffff
    return int(f'{reflected:032b}'[::-1], 2)


def _check_header(header, at, linked, checks):
    # The outer M003 envelope writes an ordinal and the next offset after the
    # two checksums have been produced. Only the package root owns that link.
    buf = bytearray(header)
    if linked:
        buf[0xfb:0x100] = bytes(5)
    descriptor, = struct.unpack_from('<I', buf, 0x9c)
    buf[0x9c:0xa0] = bytes(4)
    if block_crc(buf[0x80:]) != descriptor:
        raise IntegrityError(f'Phison descriptor CRC mismatch at {at:#x}')
    checks['descriptor_crc_count'] += 1
    # Headers with a separate trailer have no established whole-header check.
    if not header[0x2b]:
        buf[0x9c:0xa0] = header[0x9c:0xa0]
        reference, = struct.unpack_from('<I', buf, 0x2c)
        buf[0x2c:0x30] = bytes(4)
        if block_crc(buf) != reference:
            raise IntegrityError(f'Phison header CRC mismatch at {at:#x}')
        checks['header_crc_count'] += 1


def _check_body(data, start, end, checks):
    # These bytes are adjacent to the part length table. The same field in
    # other records can describe another representation, or a link.
    reference, = struct.unpack_from('<I', data, start + 0xfc)
    if block_crc(memoryview(data)[start+_SECTOR:end]) == reference:
        checks['payload_crc_count'] += 1
        return True
    return False


def _counts():
    return dict(descriptor_crc_count=0, header_crc_count=0, member_crc_count=0, payload_crc_count=0)


def single_header(data):
    family = _SINGLE.get(bytes(data[24:30]))
    return bool(family and data[:16] == _MAGIC and data[16:24] == family[0])


def detached_header(data):
    """A P block supplied on its own. Recognition still requires descriptor validation."""
    controller = bytes(data[24:30])
    variant = bytes(data[16:20])
    if data[:16] != _MAGIC or variant not in (b'P003', b'P006', b'P007', b'P00A', b'P022'):
        return False
    expected = _VERSIONS.get(controller, {}).get(variant)
    if expected != data[20:24] and not (controller == b'PS5027' and data[16:24] == b'P006\x00\x00\x05\x0d'):
        return False
    return data[0x90:0x91] == b'p' or data[0x90:0x91] == b'm' and data[0x94:0x96] == b'OF'


def _single(data, controller):
    _, field, sectors = _SINGLE[controller]
    length = int.from_bytes(data[field:field+4], 'big')
    end = _SECTOR + length
    if (length % _SECTOR or length <= 8*_SECTOR or end + sectors*_SECTOR != len(data)
            or data[0x200:0x203] != b'ID\0' or data[0x600:0x800] != struct.pack('<256H', *range(256))
            or sectors == 5 and data[end:end+4] != b'P000'
            or sectors == 3 and any(data[-256:])):
        raise ValueError('invalid single Phison envelope')
    return dict(controller=controller.decode('ascii'), header_offsets=[0], directory=[],
                regions=[dict(kind='header', offset=0, size=_SECTOR),
                         dict(kind='payload', offset=_SECTOR, size=length, table_offset=field),
                         dict(kind='trailer', offset=end, size=sectors*_SECTOR)])


def phison_layout(data):
    """Return file-relative extents, None for other variants, or raise on inconsistency.

    An m-header locates child records in sectors. A p-header lists sector counts
    for consecutive parts. Neither table provides processor load addresses.
    """
    controller = bytes(data[24:30])
    variant = bytes(data[16:20])
    if single_header(data):
        return _single(data, controller)
    if data[:30] == _MAGIC + b'R001\x00\x00\x05\x0bPS5031':
        return _r001(data)
    versions = _VERSIONS.get(controller, {})
    detached = detached_header(data)
    if not detached and (data[:16] != _MAGIC or variant not in (b'M003', b'M007', b'M00B', b'P003', b'P00A', b'P007', b'P502')
            or versions.get(variant) != data[20:24]):
        return None
    if len(data) < _SECTOR:
        raise ValueError('truncated Phison header')
    if not detached and not variant.startswith(b'M') and (data[0x90:0x91] != b'm' or data[0x94:0x96] != b'CZ'):
        return None
    if detached:
        versions = {variant: bytes(data[20:24])}
    elif variant == b'M007':
        versions = {b'P006': b'\x00\x00\x05\x0d'}
    elif variant == b'P007':
        versions = {variant: versions[variant]}
    elif controller == b'PS5027':
        versions = {k:v for k,v in versions.items() if k != b'P007'}
    if len(data) % _SECTOR:
        raise ValueError('unaligned Phison image length')

    header_offsets, directory, regions = [], [], []
    checks = _counts()

    def region(start, end, kind, **metadata):
        if end > start:
            if len(regions) >= 1024:
                raise ValueError('Phison region count exceeds limit')
            regions.append(dict(offset=start, size=end-start, kind=kind, **metadata))

    def block(start, limit, depth):
        if depth > 4 or len(header_offsets) >= 128:
            raise ValueError('Phison directory exceeds nesting or header limit')
        header = bytes(data[start:start+_SECTOR])
        version = header[16:20]
        if (len(header) != _SECTOR or header[:16] != _MAGIC or header[24:30] != controller
                or not version.startswith(b'P') or versions.get(version) != header[20:24]):
            raise ValueError('Phison directory references an invalid child header')
        name = header[0x80:0x90].rstrip(b'\0')
        marker, type_id = header[0x90:0x91], header[0x94:0x96]
        if not name or not name.isascii() or not all(32 <= c <= 126 for c in name):
            raise ValueError('invalid Phison member name')
        if marker not in (b'm', b'p') or not header[0x91:0x94].isdigit():
            raise ValueError('unknown Phison member layout')
        units = struct.unpack_from('<I', header, 0x98)[0]
        header_units, count = struct.unpack_from('<HH', header, 0xa0)
        end = start + units * _SECTOR
        # A flagged record includes five additional sectors in its enclosing
        # row. They fall outside its internal length table.
        extra = header[0x2b]
        # PS5031 counts eight trailing sectors of the OF pair in the
        # parent only. Its top-level suffix begins at the end of the CZ table.
        pair = controller == b'PS5031' and version == b'P022' and type_id == b'OF'
        if pair:
            if marker != b'm' or count != 2 or extra or end + 8*_SECTOR != limit:
                raise ValueError('invalid Phison OF pair boundary')
        elif variant == b'P502' and start == 0:
            if (not extra or not 1 <= limit//_SECTOR-units <= 32 or data[end:end+4] != version
                    or data[end+0xc04:end+0xc0a] != b'PHISON'):
                raise ValueError('invalid Phison P502 trailer')
        elif end + extra*5*_SECTOR != limit:
            raise ValueError('Phison member length disagrees with enclosing extent')
        if (header_units != 1 or not units or extra not in (0, 1)
                or limit > len(data)):
            raise ValueError('Phison member length disagrees with enclosing extent')
        _check_header(header, start, variant == b'M003' and depth == 0, checks)

        name = name.decode('ascii')
        header_offsets.append(start)
        region(start, start+_SECTOR, 'header', member=name)
        cursor = start + _SECTOR
        if marker == b'p':
            if not 1 <= count <= (_SECTOR - 0x100) // 2:
                raise ValueError('invalid Phison part count')
            matched = _check_body(data, start, end, checks)
            if detached and not depth and not extra and not matched:
                # Without an enclosing row, no independent stored checksum is
                # available for parts that use another body representation.
                raise ValueError('unsupported stand-alone Phison body CRC')
            for idx, (size,) in enumerate(struct.iter_unpack('<H', header[0x100:0x100+2*count])):
                stop = cursor + size * _SECTOR
                if not size or stop > end:
                    raise ValueError('Phison part outside declared member')
                region(cursor, stop, 'payload', member=name, part=idx, table_offset=start+0x100+2*idx)
                cursor = stop
        else:
            if not 1 <= count <= (_SECTOR - 0x100) // 32:
                raise ValueError('invalid Phison directory count')
            for idx in range(count):
                pos = 0x100 + idx * 32
                label, off, size, reference, tag = struct.unpack_from('<16sIII4s', header, pos)
                child = start + off * _SECTOR
                stop = child + size * _SECTOR
                if child != cursor or not size or stop > end:
                    raise ValueError('invalid or overlapping Phison directory extent')
                raw_gb = (controller in (b'PS5027', b'PS5029')
                          and (version in (b'P00A', b'P007') or variant in (b'M007', b'M00B') or detached)
                          and type_id == b'OF' and count == 1 and tag == b'GB\0\0')
                accounting = {}
                if raw_gb:
                    child_name = 'GB'
                    # In this OF row the label is not a string. Only annotate the
                    # observed accounting identity; it gives no confirmed inner
                    # file offsets, individual load addresses, or processor ISA.
                    *counts, total = struct.unpack_from('<6H', label)
                    if all(counts) and sum(counts) == total and total + 6 == size:
                        accounting = dict(gb_sector_counts=counts, gb_sector_total=total)
                    region(child, stop, 'payload', member=child_name, table_offset=start+pos)
                elif pair:
                    suffix = (b'FW', b'BL')[idx]
                    if (tag != suffix+b'\0\0' or label[2:4] != suffix or label[4:] != header[0x84:0x90]
                            or not all(32 <= c <= 126 for c in label)):
                        raise ValueError('invalid Phison OF pair entry')
                    child_name = label.decode('ascii')
                    region(child, stop, 'payload', member=child_name, table_offset=start+pos)
                else:
                    if data[child+0x80:child+0x90] != label or data[child+0x94:child+0x96] != tag[:2]:
                        raise ValueError('Phison child name or type disagrees with directory')
                    block(child, stop, depth+1)
                    # The CRC covers the entire child in storage, including any
                    # trailer. Raw GB, FW and BL rows use a different convention.
                    if block_crc(memoryview(data)[child:stop]) != reference:
                        raise IntegrityError(f'Phison member CRC mismatch at {child:#x}')
                    accounting['phison_crc32'] = f'{reference:08x}'
                    checks['member_crc_count'] += 1
                    child_name = label.rstrip(b'\0').decode('ascii')
                directory.append(dict(header_offset=start, table_offset=start+pos, member=child_name,
                                      offset=child, size=size*_SECTOR, type_hex=tag.hex(), **accounting))
                cursor = stop
        if cursor != end:
            raise ValueError('Phison table does not cover declared member')
        region(end, limit, 'trailer', member=name)

    if variant == b'M003':
        # The two observed package roots carry an ordinal and cumulative byte
        # offset relative to the byte after the M003 header.
        body_end = _SECTOR + int.from_bytes(data[0xae:0xb2], 'big')
        if body_end % _SECTOR or body_end + 5*_SECTOR != len(data):
            raise ValueError('invalid Phison M003 package extent')
        header_offsets.append(0)
        region(0, _SECTOR, 'header', member='M003')
        start, ordinal = _SECTOR, 1
        while True:
            if (start + _SECTOR > body_end or data[start+16:start+20] != b'P00A'
                    or data[start+0x90:start+0x91] != b'm' or data[start+0x94:start+0x96] != b'CZ'
                    or data[start+0xfb] != ordinal):
                raise ValueError('invalid Phison M003 package sequence')
            end = start + struct.unpack_from('<I', data, start+0x98)[0] * _SECTOR
            following = _SECTOR + struct.unpack_from('<I', data, start+0xfc)[0]
            if not start < end <= following <= body_end or following % _SECTOR:
                raise ValueError('invalid Phison M003 package link')
            block(start, end, 0)
            has_next = following < body_end and data[following:following+16] == _MAGIC
            gap_end = following if has_next else body_end
            if any(memoryview(data)[end:gap_end]):
                raise ValueError('unaccounted data between Phison M003 packages')
            region(end, gap_end, 'gap')
            if not has_next:
                break
            start, ordinal = following, ordinal+1
        region(body_end, len(data), 'trailer', member='M003')
    elif variant in (b'M007', b'M00B'):
        # Single flagged package. The outer BE size counts bytes after
        # sector zero, including the zero gap, excluding the outer trailer.
        inner = b'P006' if variant == b'M007' else b'P003'
        start = _SECTOR
        body_end = start + int.from_bytes(data[0xae:0xb2], 'big')
        if (body_end % _SECTOR or body_end + 5*_SECTOR != len(data) or body_end < 2*_SECTOR
                or data[0x2b] != 1 or data[body_end:body_end+4] != variant
                or data[start+16:start+20] != inner or data[start+0x2b] != 1
                or data[start+0x90:start+0x91] != b'm' or data[start+0x94:start+0x96] != b'CZ'):
            raise ValueError('invalid Phison M envelope')
        end = start + struct.unpack_from('<I', data, start+0x98)[0]*_SECTOR
        following = end + 5*_SECTOR
        if (not start < end <= following <= body_end or data[end:end+4] != inner
                or any(memoryview(data)[following:body_end])):
            raise ValueError('invalid Phison M package boundary')
        header_offsets.append(0)
        region(0, start, 'header', member=variant.decode('ascii'))
        block(start, following, 0)
        region(following, body_end, 'gap')
        region(body_end, len(data), 'trailer', member=variant.decode('ascii'))
    elif variant == b'P007' and not detached:
        end = struct.unpack_from('<I', data, 0x98)[0]*_SECTOR
        stop = end + 5*_SECTOR
        if data[0x2b] != 1 or data[end:end+4] != variant or not stop <= len(data) or any(memoryview(data)[stop:]):
            raise ValueError('invalid Phison P007 package boundary')
        block(0, stop, 0)
        region(stop, len(data), 'gap')
    else:
        block(0, len(data), 0)
    return dict(controller=controller.decode('ascii'), header_offsets=header_offsets, checks=checks,
                directory=sorted(directory, key=lambda row: row['table_offset']), regions=regions)


def _r001(data):
    """PS5031 R001 has mixed F/R headers, binary labels and three raw OF rows."""
    roots, rows, regions, checks = [], [], [], _counts()
    view = memoryview(data)

    def span(kind, start, end, **fields):
        if not 0 <= start < end <= len(data):
            raise ValueError('invalid PS5031 region')
        regions.append(dict(kind=kind, offset=start, size=end-start, **fields))

    def header(start, kind, count, role):
        h = bytes(view[start:start+_SECTOR])
        prefix = (b'R001\x00\x00\x05\x0b' if kind == 'R' else b'F001\x00\x00\x05\x0d')
        if (len(h) != _SECTOR or h[:30] != _MAGIC+prefix+b'PS5031' or h[0x90:0x96] != role
                or h[0x2b] != (kind == 'R') or h[0xa0:0xa4] != struct.pack('<HH', 1, count)):
            raise ValueError('invalid PS5031 F001/R001 header')
        roots.append(start)
        span('header', start, start+_SECTOR)
        return start + struct.unpack_from('<I', h, 0x98)[0]*_SECTOR

    def directory(start, stop, tags):
        cursor = start+_SECTOR
        for i, tag in enumerate(tags):
            at = start+0x100+i*32
            name, pos, n, ref, mark = struct.unpack_from('<16sIII4s', data, at)
            end = cursor+n*_SECTOR
            suffix = b'\x01\x00' if tag == b'OF' else bytes(2)
            if (not n or start+pos*_SECTOR != cursor or end > stop or mark != tag+suffix
                    or name[:4] != b'EV'+tag or not all(32 <= c <= 126 for c in name[:12])):
                raise ValueError('invalid PS5031 directory row')
            printable = name if all(32 <= c <= 126 for c in name) else name[:12]
            entry = dict(header_offset=start, table_offset=at, member=printable.decode('ascii'),
                         offset=cursor, size=end-cursor, type_hex=mark.hex())
            rows.append(entry)
            yield entry, tag, cursor, end, name, ref
            cursor = end
        if cursor != stop:
            raise ValueError('incomplete PS5031 directory')

    body = header(0, 'R', 5, b'm000CZ')
    # The footer repeats the revision and the first seven bytes of the family.
    # All bytes between the five-sector suffix and the footer are zero padding.
    tail = bytes(data[-96:])
    identity = bytes(data[0x80:0x8c])
    if (len(data) % 4096 or not 5*_SECTOR+96 <= len(data)-body < 64*_SECTOR
            or any(view[body+5*_SECTOR:-96]) or not tail.startswith(b'SsdBinTagNVMe')
            or tail[56:64] != identity[:7]+b' ' or not tail[64:72].isdigit()
            or tail[64:72] != data[0xf0:0xf8]):
        raise ValueError('invalid PS5031 revision or trailer')
    configs = {}
    for row, tag, pos, stop, label, reference in directory(0, body, (b'IC', b'BC', b'IM', b'BM', b'OF')):
        if data[pos+0x80:pos+0x90] != label:
            raise ValueError('PS5031 child label differs from parent')
        if tag == b'OF':
            if label[4:] != identity or header(pos, 'F', 3, b'm000OF') != stop:
                raise ValueError('invalid PS5031 OF extent')
            for item, _, a, b, sublabel, _ in directory(pos, stop, (b'FW', b'BL', b'KS')):
                if sublabel[4:] != identity:
                    raise ValueError('invalid PS5031 OF member')
                span('payload', a, b, member=item['member'], table_offset=item['table_offset'])
            continue
        flagged = tag.endswith(b'M')
        end = header(pos, 'R' if flagged else 'F', 1, b'p000'+tag)
        n, = struct.unpack_from('<H', data, pos+0x100)
        if (not n or pos+(1+n)*_SECTOR != end or end+(5*_SECTOR if flagged else 0) != stop
                or configs.setdefault(tag[:1], n) != n):
            raise ValueError('invalid PS5031 configuration length')
        if block_crc(view[pos:stop]) != reference or not _check_body(view, pos, end, checks):
            raise IntegrityError('invalid PS5031 configuration CRC')
        row['phison_crc32'] = f'{reference:08x}'
        checks['member_crc_count'] += 1
        span('payload', pos+_SECTOR, end, member=row['member'], table_offset=pos+0x100, part=0)
        if flagged:
            if data[end:end+4] != b'R001':
                raise ValueError('missing PS5031 configuration trailer')
            span('trailer', end, stop)
        else:
            _check_header(data[pos:pos+_SECTOR], pos, False, checks)
    span('trailer', body, len(data))
    return dict(controller='PS5031', header_offsets=roots, checks=checks, directory=rows, regions=regions)
