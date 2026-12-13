"""Identify the small Thumb overlay referenced by the Micron resident program."""
import re
import struct

from ..mapping.arm_vectors import arm_candidate, thumb_branch_at, thumb_branches, thumb_push, word_at
from ..common import digest
from ..mapping.load_map import region

# B +2 skips the previous callback literal. PUSH {r0-r3}, LDR r1,[pc,#8],
# MOVS r0,#0 and B.W share one dispatcher. The LDR reaches the next literal.
_GATE = re.compile(rb'\x01\xe0....\x0f\xb4\x02\x49\x00\x20', re.S)
_TAIL = struct.pack('<3I', 0x24, 0x38, 0xffffffff)


def needs_resident(body):
    """Recognize the padded bank without guessing its VA in isolation."""
    if not 1024 <= len(body) <= 16384 or len(body) % 512:
        return False
    end = len(body)//2
    if any(body[end:]) or bytes(body[:end]).count(b'\xdf\xf8\x00\xf0') < 3:
        return False
    if sum(thumb_push(body, p) for p in range(0, end, 2)) < 8:
        return False
    return len({v for _, v in thumb_branches(body, 0, 0, end) if v >= 0xfff00000}) >= 5


def _descriptor(data, layout):
    spans = layout.get('regions', ())
    if len(spans) < 2:
        return
    code, init = spans[:2]
    off, size = init['file_offset'], init['file_size']
    if (code['file_offset'] or code['va'] != layout['base'] or 'x' not in code['permissions']
            or code['file_size'] > off or init['permissions'] != 'rw' or off+size > len(data)):
        return
    for hit in re.finditer(re.escape(_TAIL), data[off:off+size]):
        at = off+hit.start()-8
        if at < off or at % 4:
            continue
        base, length = struct.unpack_from('<II', data, at)
        if (base % 256 == length % 256 == 0 and 512 <= length <= 8192
                and code['va']+code['memory_size'] <= base and base+length <= init['va']):
            yield base, length


def _dispatch(low, origin, base, span):
    rows = []
    dispatcher = None
    for match in _GATE.finditer(low):
        pos = match.start()
        if pos % 4 != 2 or pos+22 > len(low):
            continue
        dst = thumb_branch_at(low, pos+12, 'b.w')
        ptr = word_at(low, pos+18)
        if (not ptr & 1 or not base <= ptr-1 < base+span or dst is None
                or not 0 <= dst < len(low)-2 or len(rows) >= 64):
            return
        if rows and (rows[-1][0]+16 != origin+pos or dst != dispatcher):
            return
        rows.append((origin+pos, ptr-1))
        dispatcher = dst
    if len(rows) >= 8 and len(set(p for _, p in rows)) == len(rows):
        return rows


def gates(program, origin, regions):
    slots = list(_descriptor(program, dict(regions=regions, base=origin)))
    if len(slots) != 1:
        return ()
    low = memoryview(program)[:regions[0]['file_size']]
    rows = _dispatch(low, origin, *slots[0])
    return tuple(p for p, _ in rows) if rows else ()


def linked(program, body, layout):
    if not layout or not needs_resident(body):
        return None
    slots = list(_descriptor(program, layout))
    if len(slots) != 1:
        return None
    base, span = slots[0]
    if len(body) != 2*span:
        return None
    low = memoryview(program)[:layout['regions'][0]['file_size']]
    rows = _dispatch(low, layout['base'], base, span)
    if not rows:
        return None
    ptrs = [p for _, p in rows if thumb_push(body, p-base)]
    reached = {p for _, p in thumb_branches(body, base, 0, span)}
    back = reached.intersection(a for a, _ in rows)
    if len(ptrs) < 8 or len(back) < 5:
        return None
    result = arm_candidate(base, dict.fromkeys(ptrs, True), set(ptrs),
                           f'Resident slot length, {len(ptrs)} Thumb callbacks through one dispatcher '
                           f'and calls to {len(back)} distinct resident entry points', thumb=True)
    return dict(result, regions=[region(0, span, base)],
                linked_bank=dict(base=layout['base'], sha256=digest(program)))
