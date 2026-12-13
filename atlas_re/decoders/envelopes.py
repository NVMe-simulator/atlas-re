"""Directories that delimit stored bytes without establishing an executable map."""
import re
import struct

from .api import Bank, Format, Framing, Layout


def _sparse_footer(data):
    """Observed page layout only. No known signature, header, payload size field or vendor ID."""
    page = 4096
    end = len(data) - page
    if end % page or not 16*page <= end <= 16 << 20:
        return None
    tail = data[end:]
    if (any(tail[0x100:0x200]) or any(tail[0x210:])
            or len(set(tail[:0x100])) < 128 or len(set(tail[0x200:0x210])) < 12):
        return None
    # Keep only the dense variant. Decline structured pages or repeated test patterns.
    for pos in range(0, end, page):
        block = data[pos:pos+page]
        if len(set(block)) < 254 or len({block[i:i+16] for i in range(0, page, 16)}) != page//16:
            return None
    return Layout('opaque_4k_footer', (
        Bank(0, end, 'before_footer.bin'),
        Bank(end, 0x100, 'footer_000.bin'),
        Bank(end+0x200, 0x10, 'footer_200.bin'),
    ))


OPAQUE_FOOTER = Format('opaque_4k_footer', _sparse_footer, fallback=True)


def _ps13(data):
    if data[:4] not in (b'PS\x13\x95', b'PS\x13\x9d'):
        return None
    if (len(data) % 512 or int.from_bytes(data[0x78:0x7c], 'big')*256 != len(data)
            or data[510:514] != b'\x55\xaaID' or data[0x600:0x800] != struct.pack('<256H', *range(256))):
        raise ValueError('inconsistent PS13 length or ID table')
    # The first and last descriptors name the same release. The intervening
    # one changes F to B. The flags and the extents distinguish all three.
    name = data[0x80:0x90]
    if not re.fullmatch(rb'E[DL]F[A-Z0-9.]{9}\0{4}', name) or name[3:6] != data[4:7]:
        raise ValueError('invalid PS13 revision')
    banks = []
    end = 1
    for at, flag, label in ((0x80, 0x81, 'id'), (0xa0, 0x10, 'b'), (0xc0, 0x21, 'f')):
        row = data[at:at+32]
        expected = name[:2]+b'B'+name[3:] if flag == 0x10 else name
        size = int.from_bytes(row[17:20], 'big')
        start = int.from_bytes(row[20:24], 'big')
        if (row[:16] != expected or row[16] != flag or any(row[24:]) or not size
                or flag == 0x81 and size != 8 or start != end or start+size > len(data)//512):
            raise ValueError('invalid PS13 descriptor')
        banks.append(Bank(start*512, size*512, label+'.bin', table_offset=at))
        end = start+size
    if len(data)//512-end >= 32 or data[end*512:].strip(b'\xff'):
        raise ValueError('invalid PS13 suffix')
    return Layout('phison_ps13', tuple(banks), directory=True)


def _cl4(data):
    if data[12:16] != b'CL4 ' or data[16:24] != struct.pack('<II', 0x1e95, 0x20200827):
        return None
    # Lengths are 32-bit words. Two-member packages have a blank gap up
    # to the next 64-KiB boundary. Validate the second header separately.
    banks = []
    start = 0
    for index in range(2):
        header = data[start:start+0x4000]
        if len(header) != 0x4000 or header[12:24] != data[12:24]:
            raise ValueError('invalid CL4 header')
        reserved, words, zero, _, _, _, total = struct.unpack_from('<7I', header)
        if (reserved or zero or words*4 != len(header) or total*4 != 0x134000
                or header[0x360:0x36d] != b'SsdBinTagNVMe'
                or header[0x400:-16].strip(b'\xff') or header[-16:] != b'SM2267XTCSSHEAD\x01'):
            raise ValueError('invalid CL4 length, tag or header fill')
        end = start + total*4
        kind, offset, length, flags = struct.unpack_from('<4I', header, 0x290)
        if ((kind, offset, length, flags) != (5, words*4, (total-words)*4-32, 0xffffffff)
                or data[end-32:end] != bytes(32)):
            raise ValueError('inconsistent CL4 body extent or padding')
        banks.append(Bank(start+offset, length, f'cl4_{index}.bin', table_offset=start+0x290))
        if end == len(data):
            return Layout('smi_cl4', tuple(banks), directory=True)
        start = (end+0xffff) & ~0xffff
        if start >= len(data) or any(data[end:start]):
            raise ValueError('invalid CL4 member extent or gap')
    raise ValueError('unexpected CL4 suffix')


def _ps13_size(data, at):
    return int.from_bytes(data[at+0x78:at+0x7c], 'big')*256


_CL4_HEADER = b'CL4 '+struct.pack('<II', 0x1e95, 0x20200827)


def _cl4_size(data, at):
    size = int.from_bytes(data[at+24:at+28], 'little')*4
    second = (size+0xffff) & ~0xffff
    if data.startswith(_CL4_HEADER, at+second+12):
        size = second + int.from_bytes(data[at+second+24:at+second+28], 'little')*4
    return size


PS13 = Format('phison_ps13', _ps13, tuple(Framing(tag, 0, _ps13_size) for tag in (b'PS\x13\x95', b'PS\x13\x9d')))
CL4 = Format('smi_cl4', _cl4, (Framing(_CL4_HEADER, 12, _cl4_size),))
