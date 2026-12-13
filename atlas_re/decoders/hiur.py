"""UMIS HIUR. The directory uses offsets relative to the end of the optional header."""
import struct

from .api import Bank, Format, Framing, Layout, swap32
from ..common import IntegrityError
from ..mapping.arm_vectors import arm_candidate, branch, thumb_callees, thumb_push, word_at
from ..mapping.load_map import region


def _arm_links(data, body, base=0):
    targets = set()
    for ptr, in struct.iter_unpack('<I', data):
        off = ptr - base
        if not (0 <= off <= len(body)-4 and off % 4 == 0):
            continue
        w = word_at(body, off)
        if w >> 16 == 0xe92d and w & 0x4000 and w & 0xfff:
            targets.add(ptr)
    return targets


def _core(body):
    """The processor sees its local RAM at zero, even for a nonzero transport address."""
    if len(body) < 160:
        return None
    load = word_at(body, 0)
    if load not in (0xe59ff018, 0xe59ff01c) or word_at(body, 20) != 0xe320f000:
        return None
    slots = (0, 4, 8, 12, 16, 24, 28)
    if any(word_at(body, site) != load for site in slots):
        return None
    start = 8 + (load & 0xfff)
    if start == 36 and word_at(body, 32) != 0x5aa5005a:
        return None
    reset, *handlers = (word_at(body, start + site) for site in slots)
    if (handlers != list(range(start+32, start+56, 4)) or reset % 4
            or not start+56 <= reset <= len(body)-48):
        return None
    for handler in handlers:
        w = word_at(body, handler)
        if w >> 24 != 0xea or not 0 <= branch(w, handler) <= len(body)-4:
            return None
    for i, mode in enumerate((0xd3, 0xdb, 0xd7, 0xd2, 0xd1, 0xdf)):
        if struct.unpack_from('<2I', body, reset+8*i) != (0xe321f000 | mode, 0xe59fd034 - i*4):
            return None
    links = _arm_links(body, body)
    if len(links) < 6:
        return None
    entries = dict.fromkeys([*slots, reset, *handlers, *sorted(links)[:80]], False)
    return arm_candidate(0, entries, links | {reset, *handlers},
                         'HIUR local A32 literal vectors, six banked stack loads and local call pointers')


def _auxiliary(body, base):
    if (len(body) < 64 or struct.unpack_from('<2I', body) != (0xe59ff000, 0x12345678)
            or word_at(body, 12) != 0xe59fd00c or word_at(body, 16) >> 24 != 0xfa
            or struct.unpack_from('<2I', body, 20) != (0xe59f0000, 0xe12fff10)):
        return None
    reset = word_at(body, 8) - base
    dest = word_at(body, 28)
    if (reset % 4 or not 32 <= reset <= len(body)-16 or not dest&1 or
            not 32 <= dest-1-base <= len(body)-4 or
            struct.unpack_from('<3I', body, reset) != (0xe321f0df, 0xe59fd004, 0xe59fa004) or
            word_at(body, reset+12) >> 24 != 0xea or branch(word_at(body, reset+12), reset+12) != 12):
        return None
    links = {p-1 for p, in struct.iter_unpack('<I', body) if p&1 and thumb_push(body, p-1-base)}
    if len(links) < 4:
        return None
    entries = {base: False, base+reset: False, base+12: False, dest-1: True}
    entries.update(dict.fromkeys(sorted(links)[:64], True))
    return arm_candidate(base, entries, links | {base+reset, dest-1},
                         'HIUR absolute reset agrees with branch back to startup and Thumb callbacks')


def erom_body(body):
    """Bound the Thumb image at the referenced version. Leave the following data unplaced."""
    if not 1024 <= len(body) <= 1 << 20:
        return None
    version = body.find(b'RCASP BLANK EROM ', 128, 65536)
    if version < 0 or not body.startswith(bytes.fromhex('10b5124c2060d0f8')):
        return None
    end = body.find(b'\0', version, version+128)
    if end == -1:
        return None
    # Two Thumb pointers land exactly on the second and third routines.
    # A separate pointer to the version string must agree with this base.
    base = word_at(body, 0x54) - 0x81
    if (base < 0 or base % 4096 or base+end+4 > 2**32 or not thumb_push(body, 0x80)
            or word_at(body, 0x7c) != base+0x59 or body[0x58:0x5c] != bytes.fromhex('06480068')
            or struct.pack('<I', base+version) not in body[:version]):
        return None
    targets = thumb_callees(body, base, 0x80, version)
    if len(targets) < 12:
        return None
    entries = dict.fromkeys([base, base+0x58, base+0x80, *sorted(targets)[:64]], True)
    candidate = arm_candidate(base, entries, targets | {base+0x58, base+0x80},
                              'EROM, two Thumb literals, version pointer and local BL targets', thumb=True)
    candidate['regions'] = [region(0, (end+4) & ~3, base)]
    return candidate


def _erom(data):
    if 1024 <= len(data) <= 1 << 20:
        return erom_body(swap32(data))


def parse(data):
    if not data.startswith(b'HIUR'):
        return None
    if len(data) < 12:
        raise ValueError('truncated HIUR header')
    header, size = struct.unpack_from('<II', data, 4)
    if header not in (512, 1024):
        raise ValueError('unsupported HIUR header size')
    if header+size != len(data) or size % 512 or size > 16 << 20 or word_at(data, 184) != 19:
        raise ValueError('invalid HIUR header or length')
    if sum(data[:510]) & 255 != data[511]:
        raise IntegrityError('HIUR header checksum mismatch')
    # The single-header variant can contain opaque sectors. Its stored
    # bytes do not necessarily satisfy the clear-image byte sum.
    clear = header == 1024
    if clear and (sum(data[512:1023]) & 255 != data[1023] or
                  sum(memoryview(data)[header:]) & 255 != data[510]):
        raise IntegrityError('HIUR secondary header or payload checksum mismatch')
    rows = []
    cursor = header
    for table in range(192, 496, 16):
        rel, n, base, reserved = struct.unpack_from('<4I', data, table)
        if not n and not (rel or base or reserved):
            if any(data[table:496]):
                raise ValueError('HIUR nonconsecutive rows')
            break
        offset = header - 512 + rel
        if (offset != cursor or reserved or not n or n % 4 or offset+n > len(data)
                or base+n > 2**32 or base % 4):
            raise ValueError('HIUR invalid extent')
        rows.append((table, offset, n, base))
        cursor = (offset+n+511) & ~511
        if clear and any(data[offset+n:cursor]):
            raise ValueError('HIUR nonzero alignment gap')
    if not rows or len(data)-cursor > 4096 or clear and any(data[cursor:]):
        raise ValueError('HIUR unexplained tail')
    banks = []
    cores = []
    for i, (table, offset, n, base) in enumerate(rows):
        body = memoryview(data)[offset:offset+n]
        candidate = None
        transform = None
        if clear:
            candidate = _core(body)
            if candidate:
                cores.append(body)
            elif base:
                candidate = _auxiliary(body, base)
            if not candidate and base and len(body) >= 64 and word_at(body, 0) >> 16 == 0xe92d:
                local = _arm_links(body, body, base)
                incoming = max((_arm_links(core, body, base) for core in cores), key=len, default=set())
                if len(local) >= 8 and len(incoming) >= 8:
                    links = incoming | local
                    entries = dict.fromkeys([base, *sorted(links)[:96]], False)
                    candidate = arm_candidate(base, entries, links,
                                              'HIUR A32 prologues at local and cross-bank pointers at the transport VA')
            if not candidate and i == len(rows)-1:
                candidate = _erom(body)
                if candidate:
                    transform = 'swap32'
        name = 'erom.bin' if transform else f'section_{i}.bin'
        banks.append(Bank(offset, n, name, candidate, table, base, transform=transform))
    return Layout('umis_hiur', tuple(banks), directory=True)


def _size(data, at):
    if len(data)-at >= 12:
        return sum(struct.unpack_from('<II', data, at+4))


HIUR = Format('hiur', parse, (Framing(b'HIUR', 0, _size),))
