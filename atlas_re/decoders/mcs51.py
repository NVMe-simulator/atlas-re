"""MCS-51 auxiliary program found alongside several SMI controller banks.

The LJMP operands are big-endian CODE addresses. The container checksum is
the sum of little-endian words before *and* after its own word. It is not
part of the code. Some versions call two tiny functions beyond that word.
"""
import struct

from .api import Bank, Format, Layout, program_map, region
from ..common import IntegrityError


_RESET = bytes.fromhex('020030 000000 02')
_STARTUP = bytes.fromhex('c2af 75d000 7801 02003a 7600 08 b800fa 7581')
_PUSH = bytes.fromhex('c0e0 c0f0 c083 c082 c0d0 75d000 c000 c001 c002 c003 c004 c005 c006 c007')
_RETI = bytes.fromhex('d007 d006 d005 d004 d003 d002 d001 d000 d0d0 d082 d083 d0f0 d0e0 32')
_WORD = 0x7ffc
_TAIL = bytes.fromhex('43d904 22 22 000000')


def _read(data, start):
    b = data[start:start+0x8008]
    if len(b) < 0x8000 or not b.startswith(_RESET) or not b.startswith(_STARTUP, 0x30):
        return None
    handlers = []
    for pos in (6, 14, 22):
        if b[pos] != 2 or any(b[pos+3:pos+8]):
            return None
        handlers.append(int.from_bytes(b[pos+1:pos+3], 'big'))
    end = len(b[:_WORD].rstrip(b'\0'))
    if (len(set(handlers)) != 3 or not 0x100 < min(handlers) < max(handlers) < end
            or b[end-1] != 0x22 or b[0x67] != 2):
        return None
    ordered = sorted(handlers)
    for target, stop in zip(ordered, [*ordered[1:], end], strict=True):
        if not b.startswith(_PUSH, target) or b.find(_RETI, target+len(_PUSH), stop) < 0:
            return None
    main = int.from_bytes(b[0x68:0x6a], 'big')
    if not 0x6a <= main < end or not b.startswith(bytes.fromhex('7580ff7590ff75a0ff'), main):
        return None
    size = 0x8000
    spans = [region(0, end, 0)]
    if b[0x8000:] == _TAIL:
        if b'\x12\x80\x00' not in b[:end] or b'\x12\x80\x04' not in b[:end]:
            return None
        spans.append(region(0x8000, 5, 0x8000))
        size += len(_TAIL)
    checksum = sum(word for word, in struct.iter_unpack('<I', b[:_WORD]+b[0x8000:size])) & 0xffffffff
    if checksum != struct.unpack_from('<I', b, _WORD)[0]:
        raise IntegrityError('MCS-51 program word sum mismatch')
    targets = [0x30, *handlers, main]
    candidate = program_map(size, '8051:BE:16:default', spans, [0, 6, 14, 22, *targets],
                            pointer_targets=targets,
                            reason='MCS-51 reset, three LJMP handlers with balanced saves and RETI, word sum')
    return Bank(start, size, 'mcs51.bin', candidate)


def parse(data):
    if len(data) in (0x8000, 0x8008) and (bank := _read(data, 0)) and bank.size == len(data):
        return Layout('mcs51', (bank,))


def embedded(data):
    at = data.find(_RESET)
    if at < 0 or data.find(_RESET, at+1) >= 0:
        return None
    return _read(data, at)


MCS51 = Format('mcs51', parse)
