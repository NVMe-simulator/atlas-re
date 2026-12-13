"""Toshiba ID and Kioxia five-area transport tables. No payload signature or map claim."""
import re
import struct

from .api import Bank, Format, Framing, Layout


def slots(data):
    # Three independent fields precede the five offset and length entries.
    if (data[0x100:0x104] != struct.pack('<I', 2048) or data[0x204:0x20c] != struct.pack('<II', 3, 65537)
            or data[0x320:0x324] != struct.pack('<I', 5)):
        return None
    if (len(data) < 0x1800 or len(data)%4096 or struct.unpack_from('<I',data,0x30c)[0] + 0x30c != len(data)
            or not data[0x104]&1 or not data[0x203]&128 or any(data[0x34c:0x360])):
        raise ValueError('inconsistent five-area header or length')
    offsets = struct.unpack_from('<5I', data, 0x324)
    lengths = struct.unpack_from('<5I', data, 0x338)
    if (offsets[:3] != (0x360,0x1800,0xf000) or data[0x360:0x374] != struct.pack('<5I',lengths[0],1,32,0x1400,0x800800)
            or any(data[0x374:offsets[1]])):
        raise ValueError('invalid five-area descriptor')
    banks = []
    end = 0x360
    for i, (start, size) in enumerate(zip(offsets,lengths)):
        if start != end or not size or i > 1 and size%4096 or start+size > len(data):
            raise ValueError('invalid five-area extent')
        banks.append(Bank(start, size, f'area_{i}.bin', table_offset=0x324+4*i))
        end = start+size
    if end != len(data):
        raise ValueError('incomplete five-area table')
    return Layout('kioxia_five_areas', tuple(banks), directory=True)


_PAGE = 4096
_ID_TAG = bytes.fromhex('00776b80562e084a450733b505663b11')


def id_pages(data):
    if data[:2] != b'ID' or data[0xe020:0xe030] != _ID_TAG:
        return None
    if len(data) < 0x10000 or len(data) % _PAGE or data[2:4] not in (b'\0\0',b'\1\0'):
        raise ValueError('invalid ID variant or extent')
    variant = data[2]
    count, stride, addresses, marker, name = ((9,20,0xe0ec,0xe130,0xe150),
                                             (11,52,0xe284,0xe2d4,0xe2f4))[variant]
    revision = data[name:name+8]
    if (not re.fullmatch(b'[0-9A-Z]{8}', revision) or data[marker:marker+4] != struct.pack('<I', 0x50010001)
            or struct.unpack_from('<H',data,0xe032)[0]*512 != len(data)-variant*_PAGE):
        raise ValueError('ID revision or sector total mismatch')
    start, prefix = struct.unpack_from('<II', data, 0xe034)
    if (start, prefix) != ((0,0) if variant else (15,2)):
        raise ValueError('invalid ID prefix')
    end = 15 + prefix
    previous = 0
    banks = []
    for i in range(count):
        at = 0xe03c + i*stride
        first, pages = struct.unpack_from('<II', data, at)
        address, = struct.unpack_from('<I',data,addresses+4*i)
        if (first != end or not pages or not address or address%_PAGE or address < previous
                or address+pages*_PAGE > 1<<32 or (first+pages)*_PAGE > len(data)):
            raise ValueError('invalid ID page directory')
        # Last row has a shorter record. In v1 its internal byte accounting is
        # unknown. Only the enclosing pages, their start and end are checked.
        if i < count-1 or not variant:
            parts = struct.unpack_from('<3I' if i < count-1 else '<2I', data, at+8)
            size = sum(parts)
            if not all(parts) or (size+_PAGE-1)//_PAGE != pages or not variant and size != pages*_PAGE:
                raise ValueError('ID length fields disagree with page count')
        banks.append(Bank(first*_PAGE, pages*_PAGE, f'{revision.decode("ascii")}_{i}.bin',
                          table_offset=at, transport_address=address))
        previous = address+pages*_PAGE
        end = first+pages
    suffix = 0x100 if variant else 0x120
    if len(data) != (end+(1 if variant else 3))*_PAGE or any(data[end*_PAGE+suffix:]):
        raise ValueError('invalid ID page trailer')
    return Layout('toshiba_id_pages', tuple(banks), directory=True)


def _five_size(data, at):
    if len(data)-at >= 0x310:
        return 0x30c + struct.unpack_from('<I', data, at+0x30c)[0]


def _id_size(data, at):
    if data[at:at+2] == b'ID' and len(data)-at >= 0xe034:
        return struct.unpack_from('<H', data, at+0xe032)[0]*512 + data[at+2]*_PAGE


KIOXIA = Format('kioxia_five_areas', slots, (Framing(struct.pack('<II', 3, 65537), 0x204, _five_size),))
TOSHIBA = Format('toshiba_id_pages', id_pages, (Framing(_ID_TAG, 0xe020, _id_size),))
