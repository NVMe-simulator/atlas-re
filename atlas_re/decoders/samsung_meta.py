"""Samsung FW_IMAGE_META_SIGNATURE directories. Offsets describe the transport only."""
import hashlib
import re
import struct

from .api import Bank, Format, Framing, Layout, Part


_MAGIC = b'FW_IMAGE_META_SIGNATURE_________'
_PAGE = 0x4000
_HEADERS = (0x200, 0x800, 0x3000)
# The last fifteen complete pages are identical in five independently
# packaged v3 releases, including images with different final descriptors.
# Use the complete common trailer as a marker. Its semantics are unknown.
_V3_TRAILER = 'f6372108b8fe2f59ec9d07a4dfe75ef462e182679c15404782c0b5f1f48f52c5'


def _secondary(data, revision, start, end):
    """Two v3 slot lists and one additional descriptor, in file order."""
    banks = []
    for pos in (0x3200, 0x3300):
        unit, _, offset, sectors, count = struct.unpack_from('<4IH', data, pos)
        if (unit != _PAGE or sectors*512 != unit or offset != start or not 2 <= count <= 119
                or any(data[pos+18+count*2:pos+256])):
            raise ValueError('invalid Samsung secondary page list')
        slots = struct.unpack_from(f'<{count}H', data, pos+18)
        first = offset//_PAGE + 3
        if slots != tuple(range(first, first+count)):
            raise ValueError('inconsistent Samsung secondary slots')
        parts = tuple(Part(pos+18+i*2, unit, slot) for i, slot in enumerate(slots))
        banks.append(Bank(offset, unit*count, f'{revision}_pages_{pos:x}.bin',
                          table_offset=pos+18, parts=parts))
        start += count*unit
    address, sectors, pages, slot, offset = struct.unpack_from('<5I', data, 0x31c0)
    if (address or not pages or sectors*512 != pages*_PAGE or slot != start//_PAGE+3
            or offset != start or offset+sectors*512 != end):
        raise ValueError('inconsistent Samsung secondary extent')
    banks.append(Bank(offset, end-offset, f'{revision}_extra.bin', table_offset=0x31c0))
    return banks


def _records(data, header, revision, version):
    first = header + (44 if version == 1 else 48)
    record = struct.Struct('<4I' if version == 1 else '<5I')
    rows = []
    padding = []
    for index in range(129):
        at = first + index*record.size
        fields = record.unpack_from(data, at)
        if not any(fields):
            break
        address, n, pages, slot = fields[:4]
        offset = slot*_PAGE if version == 1 else fields[4]
        # The two initial rows in the wide directory retain 512-byte
        # sectors and 4-KiB pages, even in the byte-counted variant.
        unit = 4096 if version > 1 and index < 2 else _PAGE
        length = n if version == 4 and index >= 2 else n*512
        if not address or address%4 or not n or (length + unit-1)//unit != pages:
            raise ValueError('inconsistent Samsung metadata page count or address')
        if not index:
            if slot or offset or length != _PAGE:
                raise ValueError('invalid Samsung metadata header extent')
            continue
        aligned = version != 4 or index == 1
        limit = offset + (unit*pages if aligned else length)
        if (offset < _PAGE or offset % (_PAGE if aligned else 128) or length % 128
                or slot != offset//_PAGE + (3 if version > 1 else 0) or limit > len(data)):
            raise ValueError('invalid Samsung metadata slot or extent')
        if version <= 2 and length < pages*unit:
            padding.append(bytes(data[limit-16:limit]))
        rows.append((Bank(offset, length, f'{revision}_{index:02}.bin', table_offset=at,
                          transport_address=address), limit))
    else:
        raise ValueError('Samsung metadata terminator missing')
    if len(rows) < 3 or rows[0][0].offset != max(b.offset for b, _ in rows):
        raise ValueError('invalid Samsung metadata final slot')
    # After the header and final-area descriptor the stored payload is
    # contiguous. Version 4 allows alignment gaps between compacted areas.
    end = _PAGE
    banks = []
    for bank, limit in sorted(rows, key=lambda pair: pair[0].offset):
        if (bank.offset < end or bank.offset > end and bank != rows[0][0]
                and (version != 4 or bank.offset-end >= _PAGE)):
            raise ValueError('overlap or unexpected gap in Samsung metadata directory')
        banks.append(bank)
        end = limit
    if version <= 2 and len(set(padding)) > 1:
        raise ValueError('Samsung metadata padding positions disagree')
    if version == 3 and at+record.size <= 0x31c0 and any(data[0x31c0:0x3400]):
        previous = banks[-2]
        start = (previous.offset+previous.size+_PAGE-1) & ~(_PAGE-1)
        banks[-1:-1] = _secondary(data, revision, start, banks[-1].offset)
    return tuple(banks)


def parse(data):
    offsets = [k for k in _HEADERS if data.startswith(_MAGIC, k)]
    if not offsets:
        return None
    if len(offsets) != 1 or len(data) < _PAGE or len(data) % _PAGE:
        raise ValueError('ambiguous or truncated Samsung metadata')
    header, = offsets
    revision = data[header+32:header+40]
    if not re.fullmatch(b'[0-9A-Z]{8}', revision):
        raise ValueError('invalid Samsung metadata release')
    version = 1 if header < 0x3000 else struct.unpack_from('<I', data, header+44)[0]
    if (header < 0x3000 and data[header+40] != 0x31 or
            header == 0x3000 and (version not in (2, 3, 4) or data[header+40:header+42] != b'!@')):
        raise ValueError('unsupported Samsung metadata descriptor width')
    banks = _records(data, header, revision.decode('ascii'), version)
    return Layout(f'samsung_meta_v{version}', banks, directory=True)


def _size(data, at):
    """The second entry is the final area. Keep any unrelated trailer outside the slice."""
    if len(data)-at < _PAGE:
        return None
    header = next(k for k in _HEADERS if data.startswith(_MAGIC, at+k))
    if header < 0x3000:
        _, _, pages, slot = struct.unpack_from('<4I', data, at+header+60)
        end = (slot+pages)*_PAGE
        version = 1
    else:
        version, = struct.unpack_from('<I', data, at+header+44)
        _, _, pages, _, offset = struct.unpack_from('<5I', data, at+header+68)
        end = offset+pages*4096
    end = (end+_PAGE-1) & ~(_PAGE-1)
    if not _PAGE < end <= min(16 << 20, len(data)-at):
        return None
    if (version == 3 and end <= 0x204000 and at+0x240000 <= len(data)
            and data.startswith(b'\x00\x40\x00\x00', at+0x3200)
            and hashlib.sha256(memoryview(data)[at+0x204000:at+0x240000]).hexdigest() == _V3_TRAILER):
        return 0x240000
    # Older revisions can repeat a 4-KiB padding pattern observed in the gaps
    # between entries. Consume only complete pages with this exact pattern.
    if version <= 2:
        pad = data[at+end:at+end+4096]
        if len(pad) == 4096 and data.find(pad, at+_PAGE, at+end) != -1:
            page = pad*4
            while end < 16 << 20 and data.startswith(page, at+end):
                end += _PAGE
    return end


SAMSUNG_META = Format('samsung_meta', parse, tuple(Framing(_MAGIC, k, _size) for k in _HEADERS))
