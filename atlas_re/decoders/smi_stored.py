"""SMI directory variants with opaque stored extents.

Some fields have the width and position of SHA-2 values, yet differ from
hashes of the stored bytes. Keep both values. No decryption, map or meaning
of an unmatched field is assumed.
"""
from dataclasses import replace
import re
import struct

from .api import Bank, Format, Framing, Layout, stored_checksum


def _bank(data, pos, tag, algorithm):
    kind, start, size, reserved = struct.unpack_from('<4I', data, pos)
    width = 32 if algorithm == 'sha256' else 48
    reference = data[pos+16:pos+16+width]
    if (kind != tag or reserved or not size or start+size > len(data)
            or start % 16 or size % 16 or len(set(reference)) < 2):
        raise ValueError('invalid SMI directory entry')
    return Bank(start, size, f'smi_{kind:03x}.bin', table_offset=pos,
                checksum=algorithm + ':' + reference.hex())


def _check_boot(data, boot, main):
    end = boot.offset + boot.size
    if main.offset != 0x8000 or end > main.offset or any(data[end:main.offset]) or main.size % 0x4000:
        raise ValueError('inconsistent SMI extent boundaries')


def parse(data):
    if data[0x3f0:0x400] == b'SM2269XTCSSHEAD\0':
        if (len(data) < 0x8000 or struct.unpack_from('<5I', data) != (0, 0xa1, 0, 0, 0x126f)
                or not re.fullmatch(b'69AABOOTSVN[0-9A-Z]{5}', data[0x800:0x810])
                or any(data[0x810:0x850]) or any(data[0x854:0x870]) or any(data[0x320:0x3f0])):
            raise ValueError('invalid SM2269XT header')
        version, = struct.unpack_from('<I', data, 0x850)
        if version == 0xbba0ffee:
            order = (3, 5, 0x100)
        elif version == 0xbba0fff2:
            order = (0x100, 3, 5)
        else:
            raise ValueError('unknown SM2269XT directory order')
        entries = {tag: _bank(data, 0x290+48*i, tag, 'sha256') for i, tag in enumerate(order)}
        prefix, boot, main = entries[0x100], entries[3], entries[5]
        _check_boot(data, boot, main)
        extra = data[main.offset+main.size:]
        if ((prefix.offset, prefix.size, boot.offset) != (0x400, 0x400, 0x870)
                or extra and (len(extra) != 0x400 or extra[:32] != b'`'*32 or any(extra[0x240:]))):
            raise ValueError('invalid SM2269XT extent or length')
        return Layout('smi_css', (prefix, boot, replace(main, autodetect=True)), directory=True)

    if (data[:8] != b'nvm \0\x08\0\0' or data[0x20:0x24] != b'RSA3'
            or not data.startswith(b"Don't_Start_Now_SsdBinTagNVMe", 0x40)
            or data[0xf4:0x100] != b'SM2268XTHEAD'):
        return None
    if len(data) < 0x8000 or data[0x1c0:0x4c0].strip(b'\xff'):
        raise ValueError('invalid SM2268XT header')
    prefix = _bank(data, 0x100, 0x100, 'sha384')
    boot = _bank(data, 0x140, 3, 'sha384')
    main = _bank(data, 0x180, 5, 'sha384')
    _check_boot(data, boot, main)
    mirror = main.offset + main.size
    if ((prefix.offset, prefix.size, boot.offset) != (0x800, 0x800, 0x1000)
            or mirror+0x18000 != len(data) or data[:0x4c0] != data[mirror:mirror+0x4c0]
            or any(data[mirror+0x800:])):
        raise ValueError('invalid SM2268XT mirror or extent')
    banks = (prefix, boot, main)
    if all(b.checksum == stored_checksum(b.checksum, memoryview(data)[b.offset:b.offset+b.size]) for b in banks):
        return None  # The existing strict SHA384 directory reader handles these.
    return Layout('smi_rsa3_stored', banks, directory=True)


def _css_size(data, at):
    length = max(sum(struct.unpack_from('<2I', data, at+pos+4)) for pos in (0x290, 0x2c0, 0x2f0))
    if data.startswith(b'`'*32, at+length):
        length += 0x400
    return length


def _rsa3_size(data, at):
    if len(data)-at >= 0x1c0:
        return sum(struct.unpack_from('<2I', data, at+0x184)) + 0x18000


SMI_STORED = Format('smi_stored', parse, (Framing(b'SM2269XTCSSHEAD\0', 0x3f0, _css_size),
                                         Framing(b"Don't_Start_Now_SsdBinTagNVMe", 0x40, _rsa3_size)))
