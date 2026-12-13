"""Read stored Cabinet folders without confusing member offsets with file offsets."""
from dataclasses import dataclass
import struct

from .archives import safe_name
from ..common import IntegrityError
from ..model import require


@dataclass(frozen=True)
class Member:
    name: str
    size: int
    segments: list

    def read(self, raw):
        view = memoryview(raw)
        return b''.join(view[s['parent_file_offset']:s['parent_file_offset']+s['size']] for s in self.segments)


@dataclass(frozen=True)
class Cabinet:
    members: tuple
    blocks: int
    checksums: int

    def metadata(self):
        return dict(cab_block_count=self.blocks, cab_checksum_count=self.checksums)


def checksum(data):
    """XOR little-endian words. A short tail is a single big-endian value."""
    end = len(data) & ~3
    result = int.from_bytes(data[end:], 'big')
    for word, in struct.iter_unpack('<I', data[:end]):
        result ^= word
    return result


def _segments(blocks, files):
    # Both ordered lists describe the same logical byte stream. One physical
    # block may end one file and start a different one.
    block = end = 0
    for start, size, name in sorted(files):
        require(start >= end, 'overlapping CAB members')
        end = start+size
        segments = []
        while block < len(blocks) and blocks[block][1] <= start:
            block += 1
        cursor = start
        while cursor < end:
            require(block < len(blocks), 'CAB member exceeds folder data')
            lo, hi, physical = blocks[block]
            length = min(end, hi)-cursor
            segments.append(dict(file_offset=cursor-start, parent_file_offset=physical+cursor-lo, size=length))
            cursor += length
            if cursor == hi:
                block += 1
        yield Member(name, size, segments)


def stored_cabinet(data, *, limit=65536):
    """Handle ordinary single-cabinet files. Defer other versions and codecs to 7-Zip."""
    if (len(data) < 44 or data[:8] != b'MSCF\0\0\0\0' or data[24:26] != b'\x03\x01'
            or any(data[30:32]) or any(data[34:36])):
        return None
    size, reserved, directory, reserved2 = struct.unpack_from('<4I', data, 8)
    folders, count = struct.unpack_from('<HH', data, 26)
    if reserved or reserved2 or not (folders and count) or directory != 36+8*folders:
        return None
    require(directory < len(data) and count <= limit, 'invalid CAB directory or entry budget')
    tables = list(struct.iter_unpack('<IHH', memoryview(data)[36:directory]))
    if any(codec for _, _, codec in tables) or size != len(data):
        return None
    require(0 < sum(t[1] for t in tables) <= 65535, 'invalid CAB block count')
    files = [[] for _ in tables]
    names = set()
    for _ in range(count):
        require(directory+16 < size, 'truncated CAB file record')
        length, start, folder = struct.unpack_from('<IIH', data, directory)
        attributes = data[directory+14]
        directory += 16
        end = data.find(b'\0', directory, directory+4097)
        require(end >= directory and folder < folders, 'invalid CAB name or folder')
        try:
            name = data[directory:end].decode('utf-8' if attributes & 128 else 'ascii').replace('\\', '/')
        except UnicodeDecodeError:
            return None
        require(safe_name(name) and name not in names, 'unsafe or duplicate CAB member name')
        names.add(name)
        if length:
            files[folder].append((start, length, name))
        directory = end+1

    members = []
    total = checks = 0
    previous = directory
    view = memoryview(data)
    for (offset, number, _), group in zip(tables, files, strict=True):
        if offset < previous:
            raise ValueError('overlapping CAB folder records')
        blocks = []
        cursor = 0
        for _ in range(number):
            require(offset+8 <= size, 'missing CAB block header')
            expected, stored, length = struct.unpack_from('<IHH', view, offset)
            stop = offset+8+stored
            require(0 < stored == length <= 32768 and stop <= size, 'invalid stored CAB block length')
            if expected:
                if checksum(view[offset+4:stop]) != expected:
                    raise IntegrityError('CAB data block checksum mismatch at '+hex(offset))
                checks += 1
            blocks.append((cursor, cursor+length, offset+8))
            cursor += length
            offset = stop
        previous = offset
        total += len(blocks)
        members.extend(_segments(blocks, group))
    return Cabinet(tuple(members), total, checks)


def verify_segments(location, size, parent):
    """All logical bytes must be covered once, without crossing block headers."""
    segments = location.get('segments')
    limit = parent.get('transport_metadata', {}).get('cab_block_count') if parent else None
    require(parent and parent.get('container') == 'cab' and type(limit) is int
            and isinstance(segments, list) and 0 < len(segments) <= limit, 'invalid CAB segment count')
    cursor = 0
    end = 0
    for segment in segments:
        require(isinstance(segment, dict) and segment.keys() == {'file_offset', 'parent_file_offset', 'size'}
                and all(type(v) is int for v in segment.values()), 'invalid CAB segment')
        pos, length = segment['parent_file_offset'], segment['size']
        require(segment['file_offset'] == cursor and 0 < length <= 32768
                and (pos == end+8 if end else pos >= 44+16+2+8)
                and pos+length <= parent['size'], 'invalid CAB segment bounds')
        cursor += length
        end = pos+length
    require(cursor == size, 'CAB segments do not cover member')
