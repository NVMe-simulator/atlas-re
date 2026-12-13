"""Checked SMI transport tables surrounding independently detected ARM programs.

Payload records can cover several disjoint programs or only non-code data.
Keep these checks separate from the directory of inferred code banks.
"""
import hashlib
import re
import struct

from ..common import IntegrityError
from ..model import require
from .smi_signatures import signed_header

CSS = struct.pack('<3I', 6, 0xa1, 0x10000)
SM2508 = struct.pack('<3I', 0, 0x200, 0x20000)
SM2263 = b'SM2263XTCSSHEAD\x01'
CONTAINERS = frozenset({'smi_dual', 'smi_paired_arm', 'vector_banks', 'smi_directory'})
_HEADERS = {'css': 0x400, 'sm2508': 0x800, 'sm2263': 0x4000}
_ORDERS = {
    'css': ((3, 4, 5, 6), (3, 12, 4, 5, 6), (3, 12, 4, 5, 11), (0x100, 3, 4, 5, 11, 12)),
    'sm2508': ((0x100, 3, 4, 5),),
    'sm2263': ((5,),),
}
_P41_PAD = bytes(0x9000) + b'\xff'*0xf000
_TAIL = bytes(range(32))


def identify(data, at=0):
    if data.startswith(CSS, at):
        return 'css'
    if data.startswith(SM2508, at) and data[at+40:at+44] == struct.pack('<I', 0x2508):
        return 'sm2508'
    # The same literal also appears in the controller program. It is
    # a boundary only in conjunction with the corresponding CSS header.
    if data.startswith(SM2263, at+0x3ff0) and data.startswith(struct.pack('<3I', 0, 0x1000, 0), at):
        return 'sm2263'


def _positions(table):
    start, stride = (0x100, 64) if table == 'sm2508' else (0x290, 48)
    return range(start, start+stride*max(map(len, _ORDERS[table])), stride)


def _records(data, at, table):
    for pos in _positions(table):
        tag, offset, size, flags = struct.unpack_from('<4I', data, at+pos)
        if tag == 0xffffffff:
            break
        yield pos, tag, offset, size, flags


def extent(data, at):
    """Bound verification before copying anything. The optional trailer has no signed length."""
    table = identify(data, at)
    if not table or at+_HEADERS[table] > len(data):
        return None
    end = _HEADERS[table]
    for _, _, offset, size, _ in _records(data, at, table):
        end = max(end, offset+size)
    if table == 'css':
        if data.startswith(_TAIL, at+end):
            end += 0x400
        elif data.startswith(_P41_PAD, at+end):
            end += len(_P41_PAD)
    # A truncated but recognizable table must still be checked before
    # considering any of the inner code banks as independent updates.
    return min(end, len(data)-at, 64 << 20)


def _check(condition, message):
    if not condition:
        raise IntegrityError('SMI directory: '+message)


def _covered(table, tag, size):
    # The SM2508 SHA384 covers the boot extension, its auxiliary slot and
    # a transfer stub, ending 80 bytes before the sector boundary.
    return size-80 if table == 'sm2508' and tag == 3 else size


def _columns(table):
    return ('sha384', 48) if table == 'sm2508' else ('sha256', 32)


def _check_shape(table, tags, tail):
    _check(tags in _ORDERS[table], 'unexpected SMI directory tags')
    if tail:
        _check(table == 'css' and (tail == 0x400 and tags[-1] == 6 or
                tail == len(_P41_PAD) and tags[-1] == 12), 'unexpected SMI trailer')


def read(data):
    table = identify(data)
    if not table:
        return None
    head = _HEADERS[table]
    _check(len(data) >= head, 'truncated header')
    css = table != 'sm2508'
    if css:
        _check(struct.unpack_from('<3I', data, 28) == (64, 64, 1) and not any(data[0x284:0x290]),
               'invalid CSS dimensions or reserved bytes')
    else:
        _check(struct.unpack_from('<3I', data, 28) == (96, 96, 1), 'invalid SM2508 dimensions')
    algorithm, width = _columns(table)
    tags = []
    cursor = head
    regions = [dict(kind='header', offset=0, size=head)]
    end = _positions(table).start
    for pos, tag, offset, size, flags in _records(data, 0, table):
        _check(offset == cursor and size and size % 512 == 0 and size <= len(data)-cursor,
               f'invalid extent at {pos:#x}')
        _check(flags == 0xffffffff or (tag == 4 and table == 'css' and flags*4096 == size), 'invalid flags')
        n = _covered(table, tag, size)
        _check(not any(data[offset+n:offset+size]), 'nonzero boot padding')
        end = pos+16+width
        checksum = hashlib.new(algorithm, memoryview(data)[offset:offset+n]).digest()
        _check(data[pos+16:end] == checksum, f'{algorithm} mismatch at {offset:#x}')
        regions.append(dict(kind='payload', member=f'tag_{tag:x}', offset=offset, size=size,
                            table_offset=pos, checksum=algorithm+':'+checksum.hex(), checksum_size=n))
        tags.append(tag)
        cursor += size
    _check_shape(table, tuple(tags), len(data)-cursor)
    stop = {'css': 0x400, 'sm2263': 0x3ff0, 'sm2508': 0x4c0}[table]
    _check(not data[end:stop].strip(b'\xff'), 'unexpected directory end')
    if not css:
        _check(not any(data[stop:0x4fc]), 'invalid SM2508 header padding')
    elif table == 'sm2263':
        _check(struct.unpack_from('<I', data, 24)[0]*4 == cursor, 'invalid SM2263 length')
    else:
        _check(struct.unpack_from('<I', data, 24)[0]*4 in (head, cursor-regions[1]['size']),
               'invalid CSS length')
    if cursor < len(data):
        trail = data[cursor:]
        _check(trail == _P41_PAD or trail.startswith(_TAIL) and not any(trail[0x240:]), 'invalid trailer')
        regions.append(dict(kind='trailer', offset=cursor, size=len(trail)))
    metadata = {'smi_table': table, f'payload_{algorithm}_count': len(tags)}
    result = dict(header_offsets=[0], transport_metadata=metadata, transport_regions=regions)
    if css and not any(data[0x80:0x284]):
        # Accept the empty record only on the two observed unsigned header variants.
        vendor, date = struct.unpack_from('<2I', data, 16)
        _check((table, vendor, date) in (('css', 0x8086, 0x20141203), ('sm2263', 0x1cc1, 0x20190528)),
               'missing key or signature')
        metadata['smi_key'] = 'empty'
    else:
        result['signed_ranges'] = signed_header(data, css=css)
        metadata['smi_key'] = 'embedded'
    return result


def check_record(record):
    """Validate a detached table. Recomputing its digests still requires the source."""
    meta = record.get('transport_metadata', {})
    table = meta.get('smi_table')
    spans = record.get('transport_regions')
    require(record.get('container') in CONTAINERS and table in _HEADERS
            and record.get('header_offsets') == [0] and isinstance(spans, list) and len(spans) >= 2
            and spans[0] == dict(kind='header', offset=0, size=_HEADERS[table]), 'invalid SMI header')
    algorithm, width = _columns(table)
    key = meta.get('smi_key')
    require(key in ('empty', 'embedded') and (key == 'embedded') == bool(record.get('signed_ranges'))
            and (key != 'empty' or table != 'sm2508'), 'invalid SMI key state')
    trail = spans[-1] if spans[-1]['kind'] == 'trailer' else None
    if trail:
        require(set(trail) == {'kind', 'offset', 'size'}, 'invalid SMI trailer')
    payloads = spans[1:-1] if trail else spans[1:]
    require(meta == {'smi_table': table, 'smi_key': key, f'payload_{algorithm}_count': len(payloads)},
            'invalid SMI digest count')
    tags = []
    for i, span in enumerate(payloads):
        require(set(span) == {'kind', 'offset', 'size', 'member', 'table_offset', 'checksum', 'checksum_size'}
                and span['kind'] == 'payload' and span['size'] % 512 == 0
                and i < len(_positions(table)) and span['table_offset'] == _positions(table)[i]
                and isinstance(span['member'], str) and re.fullmatch(r'tag_(?:[3-6bc]|100)', span['member'])
                and isinstance(span['checksum'], str) and re.fullmatch(algorithm+':'+r'[0-9a-f]{%d}' % (2*width),
                                                                       span['checksum']),
                'invalid SMI digest record')
        tag = int(span['member'][4:], 16)
        require(type(span['checksum_size']) is int and span['checksum_size'] == _covered(table, tag, span['size']),
                'invalid SMI digest length')
        tags.append(tag)
    _check_shape(table, tuple(tags), trail['size'] if trail else 0)
