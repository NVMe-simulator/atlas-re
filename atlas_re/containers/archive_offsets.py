"""Prove a direct byte location for selected archive members, independent of file names."""
from collections import defaultdict, deque
from hashlib import sha256
import struct
from zipfile import ZIP_STORED


def stored_zip_offset(source, member):
    """Use the local extra length, which can differ from the central directory."""
    if member.compress_type != ZIP_STORED or member.compress_size != member.file_size or member.flag_bits & 1:
        return 0
    start = member.header_offset
    if start < 0 or start+30 > len(source) or source[start:start+4] != b'PK\x03\x04':
        return 0
    flags, codec = struct.unpack_from('<HH', source, start+6)
    name_size, extra_size = struct.unpack_from('<HH', source, start+26)
    pos = start+30+name_size+extra_size
    if codec or flags != member.flag_bits or not name_size or pos+member.file_size > len(source):
        return 0
    return pos


_SECTOR = 2048


def _dual(data, pos, size):
    value = int.from_bytes(data[pos:pos+size], 'little')
    if value == int.from_bytes(data[pos+size:pos+size*2], 'big'):
        return value


def _record(raw, at, end):
    size = raw[at]
    if (size < 34 or at+size > end or not 1 <= raw[at+32] <= size-33 or raw[at+1]
            or _dual(raw, at+28, 2) != 1
            or raw[at+26:at+28] != b'\0\0' or raw[at+25] & 0x80):
        return None
    sector = _dual(raw, at+2, 4)
    length = _dual(raw, at+10, 4)
    if not sector or not length or sector*_SECTOR+length > len(raw):
        return None
    return sector*_SECTOR, length, bool(raw[at+25] & 2)


def iso_offsets(raw):
    """Index only unique, uninterrupted ISO 9660 file extents on a bounded directory walk."""
    pvd = 16*_SECTOR
    if (raw[pvd:pvd+7] != b'\1CD001\1' or _dual(raw, pvd+128, 2) != _SECTOR or
            _dual(raw, pvd+80, 4) != len(raw)//_SECTOR or len(raw) % _SECTOR):
        return {}
    if raw[pvd+156] != 34 or raw[pvd+188:pvd+190] != b'\1\0':
        return {}
    root = _record(raw, pvd+156, pvd+190)
    if not root or not root[2]:
        return {}
    dirs = deque([root[:2]])
    visited = set()
    files = set()
    budget = 65536
    while dirs:
        at, size = dirs.popleft()
        if (at, size) in visited:
            continue
        visited.add((at, size))
        end = at+size
        while at < end:
            budget -= 1
            if budget < 0:
                return {}
            boundary = (at//_SECTOR+1)*_SECTOR
            if raw[at] == 0:
                at = boundary
                continue
            record = _record(raw, at, min(end, boundary))
            if record:
                pos, length, directory = record
                if directory:
                    dirs.append((pos, length))
                else:
                    files.add((pos, length))
            at += raw[at]
    if sum(length for _, length in files) > 2*len(raw):
        return {}
    view = memoryview(raw)
    offsets = defaultdict(list)
    for pos, length in files:
        key = sha256(view[pos:pos+length]).hexdigest()
        offsets[key].append(pos)
    return {key: positions[0] for key, positions in offsets.items() if len(positions) == 1}
