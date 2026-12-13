"""Read regular members without ever materializing an archive-supplied path."""

import io
import stat
import struct
import tarfile
import zlib
from pathlib import PurePosixPath


MEMBER_FAMILY = {
    '7z': '7z', 'iso_file': '7z', 'zip': 'zip', 'zip_stored': 'zip',
    'tar': 'tar', 'cpio': 'cpio', 'cab_stored': 'cab',
}


def safe_name(name):
    path = PurePosixPath(name.replace("\\", "/"))
    return bool(path.parts) and not path.is_absolute() and ".." not in path.parts


def system_path(name):
    parts = PurePosixPath(name.replace("\\", "/").lower()).parts
    if not parts:
        return False
    if parts[0] in {
        "bin",
        "sbin",
        "lib",
        "lib64",
        "etc",
        "proc",
        "sys",
        "dev",
        "efi",
        "[boot]",
    }:
        return True
    if parts[0] == "usr" and (len(parts) < 2 or parts[1] != "local"):
        return True
    return False


def cpio_header(data):
    if data[:6] in (b'070701', b'070702'):
        return True
    if len(data) < 27 or data[:2] not in (b'\xc7\x71', b'\x71\xc7'):
        return False
    fields = struct.unpack_from('<13H' if data[:2] == b'\xc7\x71' else '>13H', data)
    end = 26 + fields[10]
    return (1 <= fields[10] <= 4096 and end <= len(data) and data[end-1] == 0
            and b'\0' not in data[26:end-1] and ((end+1) & ~1) + (fields[11] << 16) + fields[12] <= len(data))


def sevenzip_extent(data, pos):
    """Validate both CRCs and the end of an embedded 7z before slicing its parent."""
    header = pos + 32
    if header > len(data) or data[pos:pos+7] != b"7z\xbc\xaf\x27\x1c\x00":
        return None
    start_crc, off, size, next_crc = struct.unpack_from('<IQQI', data, pos+8)
    start, stop = header + off, header + off + size
    if not size or stop > len(data) or zlib.crc32(data[pos+12:header]) != start_crc:
        return None
    if zlib.crc32(memoryview(data)[start:stop]) == next_crc:
        return stop
    return None


def binary_cpio_members(data, max_file):
    # Historical cpio stores the high 16-bit word before the low word in both
    # byte orders. Padding is to an even address, including after the name.
    header = struct.Struct('<13H' if data[:2] == b'\xc7\x71' else '>13H')
    pos = 0
    for _ in range(65536):
        if pos + header.size > len(data):
            raise ValueError('truncated binary cpio header')
        fields = header.unpack_from(data, pos)
        mode, namesize = fields[3], fields[10]
        if fields[0] != 0o70707 or not 1 <= namesize <= 4096:
            raise ValueError('invalid binary cpio header')
        size = (fields[11] << 16) | fields[12]
        name_pos = pos + header.size
        end = name_pos + namesize
        if end > len(data) or data[end-1] != 0 or b'\0' in data[name_pos:end-1]:
            raise ValueError('invalid binary cpio name')
        name = data[name_pos:end-1].decode('utf-8', 'replace')
        start = (end + 1) & ~1
        if start + size > len(data):
            raise ValueError('truncated binary cpio member')
        if name == 'TRAILER!!!' and size == 0:
            return
        if stat.S_ISREG(mode) and 0 < size <= max_file and safe_name(name):
            yield name, start, size
        pos = (start + size + 1) & ~1
    raise ValueError('cpio directory budget reached')


def members(data, kind, max_file):
    stream = io.BytesIO(data)
    if kind == "tar":
        with tarfile.open(fileobj=stream, mode="r:") as tar:
            for index, info in enumerate(tar):
                if index >= 65536:
                    raise ValueError("tar directory budget reached")
                if (
                    info.isreg()
                    and not info.sparse
                    and 0 < info.size <= max_file
                    and safe_name(info.name)
                ):
                    yield info.name, info.offset_data, info.size
        return
    if data[:2] in (b'\xc7\x71', b'\x71\xc7'):
        yield from binary_cpio_members(data, max_file)
        return
    pos = 0
    for _ in range(65536):
        header = data[pos : pos + 110]
        if len(header) != 110 or header[:6] not in (b"070701", b"070702"):
            raise ValueError("invalid newc header")
        mode, size, namesize = (int(header[i : i + 8], 16) for i in (14, 54, 94))
        end = pos + 110 + namesize
        if not 1 <= namesize <= 4096 or end > len(data) or data[end - 1]:
            raise ValueError("invalid newc name")
        name = data[pos + 110 : end - 1].decode("utf-8", "replace")
        start = (end + 3) & ~3
        if start + size > len(data):
            raise ValueError("truncated newc member")
        if name == "TRAILER!!!":
            return
        if stat.S_ISREG(mode) and 0 < size <= max_file and safe_name(name):
            if header[:6] == b"070702" and sum(
                memoryview(data)[start : start + size]
            ) & 0xFFFFFFFF != int(header[102:], 16):
                raise ValueError("cpio CRC mismatch")
            yield name, start, size
        pos = (start + size + 3) & ~3
    raise ValueError("cpio directory budget reached")
