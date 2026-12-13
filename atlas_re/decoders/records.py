"""Address-bearing images. Preserve holes and keep transport addresses distinct from ISA evidence."""
from binascii import unhexlify
from dataclasses import dataclass
import re
import struct

from .api import Bank, Format, Layout, Transform
from ..common import IntegrityError, digest


_MAX_FILE = 64 << 20
_MAX_ROWS = 1 << 19
_MAX_RUNS = 1024
_UF2_MAGIC = b'UF2\n\x57\x51\x5d\x9e'
_UF2_FAMILY = 0x2000
CONTAINERS = frozenset({'intel_hex', 'motorola_srec', 'uf2'})


@dataclass(frozen=True)
class RecordImage(Transform):
    address_records: dict


def _lines(data, prefix):
    offset = 1 if prefix == b':' else 2
    for number, line in enumerate(re.finditer(rb'[^\r\n]+', data), 1):
        if number > _MAX_ROWS or line.end() - line.start() > 521:
            raise ValueError('record count or line too large')
        raw = line[0]
        if (not raw.startswith(prefix) or len(raw) < (11 if prefix == b':' else 10)
                or not re.fullmatch(rb'(?:[a-fA-F0-9]{2})+', raw[offset:])):
            raise ValueError(f'invalid hexadecimal record {number}')
        yield number, raw


def _intel(data):
    chunks = []
    base = 0
    start = None
    segmented = ended = False
    lengths = {1: 0, 2: 2, 3: 4, 4: 2, 5: 4}
    for number, line in _lines(data, b':'):
        raw = unhexlify(line[1:])
        count, address, kind = struct.unpack_from('>BHB', raw)
        body = raw[4:-1]
        if ended or len(body) != count or kind and (address or count != lengths.get(kind)):
            raise ValueError(f'invalid Intel HEX record {number}')
        if sum(raw) & 255:
            raise IntegrityError(f'Intel HEX checksum at record {number}')
        if kind == 0:
            if not count or segmented and address+count > 65536:
                raise ValueError('empty or wrapping Intel HEX data')
            chunks.append((base + address, body))
        elif kind == 1:
            ended = True
        elif kind in (2, 4):
            segmented = kind == 2
            base = int.from_bytes(body, 'big') << (4 if segmented else 16)
        elif start is not None:
            raise ValueError('multiple start addresses')
        elif kind == 3:
            cs, ip = struct.unpack('>HH', body)
            start = (cs << 4) + ip
        else:
            start = int.from_bytes(body, 'big')
    if not ended:
        raise ValueError('missing Intel HEX end record')
    return chunks, start, None


def _motorola(data):
    chunks = []
    start = width = None
    counted = False
    widths = {0: 2, 1: 2, 2: 3, 3: 4, 5: 2, 6: 3, 7: 4, 8: 3, 9: 2}
    for number, line in _lines(data, b'S'):
        # The type is a single digit outside the octet stream.
        kind = line[1] - ord('0')
        n = widths.get(kind)
        raw = unhexlify(line[2:])
        if not n or start is not None or raw[0] != len(raw)-1 or raw[0] < n+1:
            raise ValueError(f'invalid S-record {number}')
        if sum(raw) & 255 != 255:
            raise IntegrityError(f'S-record checksum at record {number}')
        address = int.from_bytes(raw[1:n+1], 'big')
        body = raw[n+1:-1]
        if kind == 0:
            if number != 1 or address:
                raise ValueError('invalid S0 header')
        elif kind in (1, 2, 3):
            if (counted or width not in (None, n) or not body or address + len(body) > 1 << (n*8)):
                raise ValueError('ambiguous, empty or wrapping S-record data')
            width = n
            chunks.append((address, body))
        elif kind in (5, 6):
            if counted or body or address != len(chunks):
                raise ValueError('invalid S-record count')
            counted = True
        elif body or width != n:
            raise ValueError('invalid S-record termination')
        else:
            start = address
    if start is None:
        raise ValueError('missing S-record termination')
    return chunks, start, None


def _uf2(data):
    if len(data) % 512:
        raise ValueError('partial UF2 block')
    chunks, seen = [], set()
    blocks = len(data) // 512
    mode = None
    for pos in range(0, len(data), 512):
        flags, address, size, index, total, value = struct.unpack_from('<6I', data, pos+8)
        if (not data.startswith(_UF2_MAGIC, pos) or not data.startswith(b'\x30\x6f\xb1\x0a', pos+508)
                or total != blocks or index >= blocks or index in seen or not 1 <= size <= 476
                or any(data[pos+32+size:pos+508])):
            raise ValueError('inconsistent UF2 block geometry or missing magic')
        if flags not in (0, _UF2_FAMILY) or mode not in (None, (flags, value)):
            raise ValueError('unsupported UF2 flags or mixed families')
        mode = flags, value
        seen.add(index)
        chunks.append((address, data[pos+32:pos+32+size]))
    flags, value = mode
    if flags == 0 and value not in (0, sum(len(b) for _, b in chunks)):
        raise ValueError('inconsistent UF2 size')
    return chunks, None, value if flags == _UF2_FAMILY else None


def _parse(data, reader):
    if len(data) > _MAX_FILE:
        raise ValueError('addressed image exceeds size limit')
    chunks, start, family = reader(data)
    if not chunks:
        raise ValueError('empty addressed image')
    chunks.sort(key=lambda c: c[0])
    runs = []
    size = 0
    end = -1
    for address, body in chunks:
        if address < end or address+len(body) > 1 << 32:
            raise ValueError('overlapping or wrapping address records')
        if address != end:
            if len(runs) >= _MAX_RUNS:
                raise ValueError('too many address ranges')
            runs.append(dict(address=address, file_offset=size, size=0))
        runs[-1]['size'] += len(body)
        size += len(body)
        end = address+len(body)
    info = dict(data_records=len(chunks), ranges=runs)
    if start is not None:
        info['start_address'] = start
    if family is not None:
        info['family_id'] = family
    return b''.join(body for _, body in chunks), info


def check_records(info, size, container):
    if (container not in CONTAINERS or not isinstance(info, dict)
            or not {'data_records', 'ranges'} <= info.keys() <= {'data_records', 'ranges', 'start_address', 'family_id'}
            or type(info['data_records']) is not int or not isinstance(info['ranges'], list)
            or not 1 <= len(info['ranges']) <= _MAX_RUNS or
            not len(info['ranges']) <= info['data_records'] <= min(size, _MAX_ROWS)
            or container == 'motorola_srec' and 'start_address' not in info
            or 'start_address' in info and container == 'uf2'
            or 'family_id' in info and container != 'uf2'
            or any(type(info[k]) is not int or not 0 <= info[k] < 2**32
                   for k in ('start_address', 'family_id') if k in info)):
        return False
    end = -1
    offset = 0
    for run in info['ranges']:
        if (not isinstance(run, dict) or run.keys() != {'address', 'file_offset', 'size'}
                or any(type(v) is not int for v in run.values()) or run['file_offset'] != offset
                or run['address'] <= end or run['size'] <= 0):
            return False
        end = run['address'] + run['size']
        offset += run['size']
    return offset == size and end <= 2**32


def parse(data):
    if data.startswith(_UF2_MAGIC):
        name, reader = 'uf2', _uf2
    elif re.match(rb'[\r\n]{0,16}:[0-9a-fA-F]{8}', data):
        name, reader = 'intel_hex', _intel
    elif re.match(rb'[\r\n]{0,16}S[0123][0-9a-fA-F]{8}', data):
        name, reader = 'motorola_srec', _motorola
    else:
        return None
    decoded, info = _parse(data, reader)
    encoded_sha = digest(data)

    def decode(payload, limit):
        if digest(payload) != encoded_sha or len(decoded) > limit:
            raise ValueError('unexpected address record source or size')
        return decoded

    transform = RecordImage(len(decoded), digest(decoded), decode, info)
    bank = Bank(0, len(data), name + '.bin', autodetect=True, transform=transform)
    return Layout(name, (bank,), directory=True)


ADDRESS_RECORDS = Format('address_records', parse)
