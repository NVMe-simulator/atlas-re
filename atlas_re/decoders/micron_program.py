"""Recover the program copied by a Micron tag-1 reset bank.

The low code, initialized data and optional second Thumb area have different
file-to-VA deltas. The copy loop and an optional internal range table give
independent placements. A high region needs mutual long-range calls.
"""
from dataclasses import dataclass
import re
import struct

from ..mapping.arm_vectors import arm_candidate, literal_vectors, thumb_branch_at, thumb_callees, thumb_push, word_at
from .micron_dispatch import arm_callbacks, separated
from .micron_overlay import gates
from ..mapping.callbacks import arm_calls, callback_bank
from ..mapping.load_map import region

_COPY = bytes.fromhex('2de9f80703e0b1e8f807a0e8f807083af9d2bde8f8077047')
_RESUME = bytes.fromhex('bff34f8fbff36f8f')
_ROUND = bytes.fromhex('073030f00702')
_INTERWORK = bytes.fromhex('01c08fe21cff2fe1')
_HIGH_ENTRY = bytes.fromhex('08b400b5034610461a4601a9')
_VECTOR = bytes.fromhex('dff800f0')
_SPLIT = bytes.fromhex('406b0168012904d1')
_SEPARATE = bytes.fromhex('000040f20001caf2')


@dataclass(frozen=True)
class Copies:
    base: int
    entry: int
    code_size: int
    data_offset: int
    data_size: int
    data_va: int
    split: bool


def _literal(stub, at, register=0):
    # Thumb LDR Rt,[PC,#imm8*4], aligned PC = (site+4) & ~3.
    if not 0 <= at <= len(stub)-2 or stub[at+1] != 0x48+register:
        return None
    pos = ((at+4) & ~3) + stub[at]*4
    if pos <= len(stub)-4:
        return word_at(stub, pos)


def _copies(stub, first, second, resume):
    split = second-first == 34
    if second-first not in (32, 34):
        return None
    tag_lookup = bytes.fromhex('a468022c01d11846' if split else 'ad6b022d01d10146')
    if tag_lookup not in stub[max(0, first-64):first]:
        return None
    if (_ROUND != stub[first-10:first-4] or _ROUND != stub[second-12:second-6]
            or _ROUND != stub[second+8:second+14]):
        return None
    length = _literal(stub, first-(16 if split else 20))
    base = _literal(stub, first-4)
    origin = _literal(stub, first+6, 1)
    init = _literal(stub, second-16)
    source = _literal(stub, second-6)
    dest = _literal(stub, second-2)
    zero = _literal(stub, second+14)
    entry = thumb_branch_at(stub, resume+len(_RESUME), 'b.w')
    if None in (length, base, origin, init, source, dest, zero, entry):
        return None
    # The literals are lengths + 3 before the right shift. The loop rounds
    # the transfer up to eight words. Do not assign VA to that extra padding.
    size, n = length-3, init-3
    off = source-origin
    if (not len(stub)-16 <= base <= len(stub) or base % 4 or origin != 0x80000000+(0 if split else base)
            or not base <= entry < base+size or not 0 < size <= off < size+16 or not 0 < n
            or off % 4 or dest < base+size or zero != dest+((n+7) & ~7) or zero >= 1 << 32):
        return None
    return Copies(base, entry, size, off, n, dest, split)


def reset_copies(stub):
    if not 256 <= len(stub) <= 8192 or not literal_vectors(stub, 0, 0xeafffffe):
        return None
    stub = bytes(stub)
    if stub.count(_COPY) != 1:
        return None
    copier = stub.index(_COPY)
    calls = [at for at in range(20, copier, 2) if stub[at+1] == 0xf0 and
             thumb_branch_at(stub, at, 'bl') == copier]
    matches = []
    for first, second in zip(calls, calls[1:]):
        resume = stub.find(_RESUME, second+4, copier)
        if resume >= 0 and (item := _copies(stub, first, second, resume)):
            matches.append(item)
    if len(matches) == 1:
        return matches[0]


def _targets(body):
    return {word_at(body, m.start()+4) for m in re.finditer(_VECTOR, body)
            if not m.start() % 4 and m.start()+8 <= len(body)}


def needs_reset(body):
    return (1024 <= len(body) <= 2 << 20 and body[:8] in (_SPLIT, _SEPARATE)
            and len(_targets(body)) >= 16)


def _entries(targets, maximum):
    points = sorted(targets)
    return points[::max(1, (len(points)+maximum-1)//maximum)]


def _reciprocal(low, high, base):
    forward, reverse = _targets(low), _targets(high)
    if len(forward) < 16 or len(reverse) < 16:
        return None
    # Both sides have an absolute long branch to byte zero of the opposite
    # area. Test the other destinations against local BL and PUSH pairs.
    top = min(forward) & ~1
    if top < 0x100000 or top & 0xffff or top + 1 not in forward or base + 1 not in reverse:
        return None
    if top+len(high) > 1 << 32:
        return None
    low_calls = thumb_callees(low, base, 0, len(low))
    high_calls = thumb_callees(high, top, 0, len(high))
    to_high = {va for va in high_calls if va+1 in forward}
    to_low = {va for va in low_calls if va+1 in reverse}
    if min(len(to_high), len(to_low)) < 12:
        return None
    return top, to_low, to_high


def program(stub, body):
    if not needs_reset(body) or not (copy := reset_copies(stub)):
        return None
    if not thumb_push(body, copy.entry-copy.base):
        return None
    return _place(body, copy, 'Tag-2 lookup, two reset copies, data/zero boundary and direct Thumb entry after DSB/ISB')


def _place(body, copy, reason):
    base, entry = copy.base, copy.entry
    end = copy.data_offset+copy.data_size
    if (end > len(body) or copy.split != (body[:8] == _SPLIT)
            or any(body[copy.code_size:copy.data_offset])):
        return None
    regions = [region(0, copy.code_size, base), region(copy.data_offset, copy.data_size, copy.data_va, 'rw')]
    low = memoryview(body)[:copy.code_size]
    seeds = [entry]
    if copy.split:
        raw = bytes(body)
        start = raw.find(_HIGH_ENTRY, end)
        if start < 0 or start % 4 or raw.find(_HIGH_ENTRY, start+1) >= 0:
            return None
        high = memoryview(body)[start:]
        if not (links := _reciprocal(low, high, base)):
            return None
        top, to_low, to_high = links
        if top < copy.data_va+copy.data_size:
            return None
        regions.append(region(start, len(high), top))
        seeds += [base, top, *_entries(to_low, 60), *_entries(to_high, 60)]
        links = to_low | to_high
        reason += f', {len(to_high)} calls up and {len(to_low)} back via Thumb LDR PC'
    else:
        if len(body)-end >= 16 or any(body[end:]):
            return None
        links = thumb_callees(low, base, 0, len(low))
        if len(links) < 12:
            return None
        seeds += _entries(links, 96)
        reason += f', {len(links)} local Thumb BL destinations'
    stubs = gates(body, base, regions)
    if stubs:
        seeds = list(dict.fromkeys([entry, *stubs, *seeds]))[:128]
        reason += f', {len(stubs)} Thumb stubs to a common dispatcher'
    candidate = arm_candidate(base, dict.fromkeys(seeds, True), links, reason, thumb=True)
    return dict(candidate, regions=regions)


def detached(body):
    """Infer the same code/data split without the reset bank.

    For a two-region program use both dispatch arrays. For three regions,
    four (start, length, zero) records near EXITPS3 give the code range,
    a later reserved span, initialized data and its aligned continuation.
    Require absolute pointers to *resident* labels through the derived
    mapping. The main entry in the reset bank is unknown in this case.
    """
    if not 1024 <= len(body) <= 2 << 20:
        return None
    if body[:8] == _SEPARATE:
        shape = separated(bytes(body))
        if not shape:
            return None
        layout = _place(body, Copies(*shape, split=False),
                        'Two indexed Thumb call tables and three pointers into the initialized region. '
                        'Entry is a callback, reset unknown')
        if layout and gates(body, layout['base'], layout['regions']):
            return layout
        return None
    if body[:8] != _SPLIT:
        return None
    data = bytes(body)
    marker = data.find(b'EXITPS3\r')
    if marker < 0 or data.find(b'EXITPS3\r', marker+1) >= 0:
        return None
    matches = []
    for pos in range((marker+11) & ~3, min(len(data)-47, marker+25), 4):
        rows = struct.unpack_from('<12I', data, pos)
        if any(rows[2::3]):
            continue
        (base, size), (reserved, span), (va, n), (continuation, extra) = zip(rows[::3], rows[1::3])
        off = (size+15) & ~15
        if (not 0 < base <= 0x10000 or (base | size | va | n) % 4 or not span or not extra
                or not base+size <= reserved < reserved+span <= va
                or continuation != (va+n+7) & ~7 or continuation+extra > 2**32
                or not off <= marker < pos+48 <= off+n <= len(data)):
            continue
        labels = set()
        for ptr, in struct.iter_unpack('<I', memoryview(data)[off:off+n]):
            if va <= ptr < va+n:
                at = off + ptr-va
                if re.match(rb'[A-Za-z0-9_]{3,24}\0', data[at:min(at+25, off+n)]):
                    labels.add(ptr)
        if len(labels) >= 3:
            matches.append(Copies(base, base, size, off, n, va, True))
    if len(matches) == 1:
        return _place(data, matches[0], 'Internal range table near EXITPS3 and initialized data label pointers')


def interworking_header(header):
    return header[:8] == _INTERWORK and header[8:8+len(_HIGH_ENTRY)] == _HIGH_ENTRY


def interworking(body, resident=None, *, require_peer=False):
    """The separate high program has an A32-to-Thumb bridge and its own A32 callbacks."""
    if not interworking_header(body):
        return None
    if not (candidate := callback_bank(body)) or candidate['thumb']:
        return None
    targets = arm_callbacks(resident, body, candidate['base']) if resident is not None else set()
    modes = candidate['seed_modes']
    seeds = list(dict.fromkeys([*candidate['seeds'], *sorted(targets)]))
    if not targets or len(seeds) > 128 or any(modes.get(str(ptr)) for ptr in targets):
        return None if require_peer else candidate
    candidate['seeds'] = seeds
    modes.update(dict.fromkeys(map(str, targets), False))
    candidate['pointer_targets'] = sorted(set(candidate['pointer_targets']) | targets)
    candidate['anchors'] = len(candidate['pointer_targets'])
    candidate['reason'] += f', {len(targets)} A32 callbacks in two resident dispatches'
    return candidate


def compact(body):
    """A smaller pair has a contiguous 0x210-byte reset table and tag-2 image.

    Three exception literals in the reset table must land on the consecutive
    ARM traps inside the copied code. Retain the pair in one address space.
    """
    prefix = 0x210
    if not 1024 <= len(body) <= 0x40000 or body[:20] != bytes.fromhex('18f09fe5')*5:
        return None
    stub = bytes(body[:prefix])
    if (stub[20:32] != bytes.fromhex('feffffea14f09fe514f09fe5') or stub[0x1f8:] != _COPY
            or stub[0x1bc:0x1c4] != _RESUME or stub[0x130:0x132] != b'\x02\x21'
            or thumb_branch_at(stub, 0x132, 'bl') != 0x100 or not thumb_push(stub, 0x100)
            or any(thumb_branch_at(stub, site, 'bl') != 0x1f8 for site in (0x152, 0x176))
            or any(stub[at:at+6] != _ROUND for at in (0x148, 0x16a, 0x17e))):
        return None
    length, base, origin, init, source, dest, zero = (
        _literal(stub, at, reg) for at, reg in
        ((0x142, 0), (0x14e, 0), (0x158, 1), (0x166, 0), (0x170, 0), (0x174, 0), (0x184, 0)))
    entry = thumb_branch_at(stub, 0x1c4, 'b.w')
    if None in (length, base, origin, init, source, dest, zero, entry):
        return None
    size, off, count = length-3, source-origin, init-3
    if (origin not in (prefix, 0x80000000+prefix) or not 0 < size <= off < size+16 or not 0 < count
            or not prefix <= base <= entry < base+size <= dest or not dest+count <= zero <= dest+count+0x10000
            or zero >= 1 << 32 or not 0 <= len(body)-(prefix+off+count) < 16
            or any(body[prefix+size:prefix+off]) or any(body[prefix+off+count:])):
        return None
    code = memoryview(body)[prefix:prefix+size]
    vectors = struct.unpack_from('<7I', stub, 32)
    if (vectors[:3] != (0x3d, 0xd7, 0xd9) or vectors[6] != 0xdb or stub[0xd6:0xdc] != b'\xfe\xe7'*3
            or not thumb_push(code, entry-base) or vectors[3] % 4 or vectors[3] < base
            or vectors[3:6] != tuple(range(vectors[3], vectors[3]+12, 4))
            or code[vectors[3]-base:vectors[3]-base+12] != bytes.fromhex('feffffea')*3):
        return None
    calls = thumb_callees(code, base, 0, len(code))
    if len(calls) < 12:
        return None
    entries = dict.fromkeys((0, 4, 8, 12, 16, 24, 28, *vectors[3:6]), False)
    entries.update(dict.fromkeys((60, 0xd6, 0xd8, 0xda, 0x100, 0x12a, 0x1c8, 0x1f8, entry,
                                   *_entries(calls, 80)), True))
    entries.update(dict.fromkeys([base+p for p in _entries(arm_calls(code), 20)], False))
    result = arm_candidate(0, entries, calls | set(vectors[3:6]),
                           'Compact reset, two copies, direct Thumb continuation and three external ARM traps')
    return dict(result, regions=[region(0, prefix, 0), region(prefix, size, base),
                                 region(prefix+off, count, dest, 'rw')])
