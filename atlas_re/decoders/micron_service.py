"""Small mixed-mode images in word-summed sections 11 and 12.

The two revisions share a table of six A32 copy routines. A Thumb stub in
section 11 sets up the second area on newer images. Require its literal,
the matching length and BL instructions in both directions before joining.
"""
import struct

from ..mapping.arm_vectors import arm_candidate, thumb_branches, thumb_callees, thumb_push, word_at
from ..mapping.load_map import region

_TABLE = b'\x34\x12\xcd\xab'
_SINGLE = b'\x00\x48\x00\x47'  # LDR r0,[PC,#0], BX r0
_PAIRED = b'\x19\xee\x11\x0f'
_BARRIERS = bytes.fromhex('bff36f8fbff34f8f')


def _copy_size(body, at):
    """STMDB SP!, LDM R0, STM R1, LDMIA SP!, BX LR with matched masks."""
    if at % 4 or at < 0 or at + 20 > len(body):
        return 0
    save, load, store = struct.unpack_from('<3I', body, at)
    mask = save & 0xffff
    if save >> 16 != 0xe92d or not mask or mask & ~0xffc:
        return 0
    if (load, store) == (0xe8900000 | mask, 0xe8810000 | mask):
        size = 20
    elif (load, store) == (0xe8b00000 | mask, 0xe8a10000 | mask) and at + 28 <= len(body):
        load2, store2 = struct.unpack_from('<II', body, at+12)
        subset = load2 & 0xffff
        if not subset or subset & ~mask or load2 >> 16 != 0xe8b0 or store2 != 0xe8a10000 | subset:
            return 0
        size = 28
    else:
        return 0
    restore, ret = struct.unpack_from('<II', body, at+size-8)
    return size if restore == 0xe8bd0000 | mask and ret == 0xe12fff1e else 0


def _table(lo, hi, base):
    at = hi.rfind(_TABLE)
    if at < 0 or at % 4 or at+28 > len(hi):
        return ()
    starts = struct.unpack_from('<6I', hi, at+4)
    if any(not _copy_size(lo, pc-base) for pc in starts):
        return ()
    if any(a < b + _copy_size(lo, b-base) for a, b in zip(starts, starts[1:])):
        return ()
    return starts


def _destinations(body, origin, other, base):
    """Require a recognizable entry at the branch destination."""
    for _, target in thumb_branches(body, origin, 0, len(body)):
        off = target - base
        if not 0 <= off <= len(other)-6:
            continue
        half, following = struct.unpack_from('<HH', other, off)
        if thumb_push(other, off) or half == 0xb500:
            yield target
        elif half & 0xf800 == 0x4800 and following & 0xf800 == 0x6800:
            literal = ((off+4) & ~3) + 4 * (half & 0xff)
            if literal+4 <= len(other):
                yield target


def _single(body, other):
    if len(body) != 512 or body[:4] != _SINGLE or body[8:10] != b'\x00\xb5':
        return None
    base = word_at(body, 4) - 9
    if base < 0 or base % 4096:
        return None
    copies = tuple(base+p for p in range(0, len(body)-19, 4) if _copy_size(body, p))
    if len(copies) != 6 or other is not None and _table(body, bytes(other), base) != copies[::-1]:
        return None
    local = set(_destinations(body, base, body, base))
    if len(local) < 4:
        return None
    seeds = dict.fromkeys([base, base+8, *sorted(local)], True)
    seeds.update(dict.fromkeys(copies, False))
    return arm_candidate(base, seeds, local | {base+8},
                         'Thumb literal reset into +8, local BL and six A32 copy routines', thumb=True)


def _paired(lo, hi):
    if (len(lo) < 256 or len(hi) < 32 or hi[:8] != bytes(8) or not thumb_push(hi, 8)
            or lo[62:70] != _BARRIERS or lo[5] != 0x49 or lo[83:86] != b'\x48\x00\x47'):
        return None
    # Thumb literal loads at +4 (TCM base) and +0x52 (BX destination).
    high_at, main_at = 8+4*lo[4], 0x54+4*lo[82]
    if max(high_at, main_at) + 4 > len(lo):
        return None
    high, reset = word_at(lo, high_at), word_at(lo, main_at)
    base = reset & ~4095
    if (not high or high % 4096 or high+len(hi) > 2**32 or high < base+len(lo) or
            not reset & 1 or not thumb_push(lo, reset-1-base)):
        return None
    copies = _table(lo, hi, base)
    if not copies:
        return None
    forward = set(_destinations(lo, base, hi, high))
    back = set(_destinations(hi, high, lo, base))
    local = thumb_callees(lo, base, 0, len(lo)) | thumb_callees(hi, high, 0, len(hi))
    if high+8 not in forward or len(forward) < 2 or len(back) < 2 or len(local) < 8:
        return None
    seeds = dict.fromkeys([base, reset-1, *sorted(forward | back), *sorted(local)[:64]], True)
    seeds.update(dict.fromkeys(copies, False))
    result = arm_candidate(base, seeds, set(copies) | local | back | forward | {reset-1},
                           'Literal TCM base, Thumb BX, reciprocal BL and six A32 copy pointers', thumb=True)
    result['regions'] = [region(0, len(lo), base), region(len(lo), len(hi), high)]
    return result


def service(body, *, boundary=None, other=None):
    if not 512 <= len(body) <= 65536 or len(body) % 4:
        return None
    if body[:4] == _SINGLE and boundary is None:
        return _single(body, other)
    if body[:4] != _PAIRED or len(body) < 1024:
        return None
    # The size before the repeated TCM literal excludes up to one alignment word.
    # A detached pair must recover the same split without the section directory.
    data = bytes(body)
    at = 8+4*data[4]
    if at + 4 > len(data):
        return None
    high = word_at(data, at)
    if not high or high % 4096:
        return None
    splits = set()
    for pos in range(128, min(4096, len(data)-7), 4):
        if word_at(data, pos+4) == high:
            split = len(data) - ((word_at(data, pos)+7) & ~7)
            if pos+8 <= split < len(data):
                splits.add(split)
    if len(splits) != 1 or boundary is not None and boundary not in splits:
        return None
    start = splits.pop()
    return _paired(data[:start], data[start:])
