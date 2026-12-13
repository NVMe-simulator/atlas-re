"""Place a vectorless ARM bank using callback addresses and independent relative calls."""
from collections import defaultdict
import re
import struct

from .arm_vectors import arm_candidate, branch, thumb_callees, thumb_entry, thumb_push, word_at

_PAGE = 4096
_MASK = _PAGE-1
# A32 STMDB sp!,{...,lr}, Thumb-2 PUSH.W and 16-bit Thumb PUSH.
_SAVES = re.compile(rb'\x2d\xe9|\xb5')
_BUDGET = 1 << 20


def _arm_save(data, off):
    if off < 0 or off % 4 or off > len(data)-4:
        return False
    word = word_at(data, off)
    return word & 0xffffe000 == 0xe92d4000 and bool(word & 0xfff)


def _starts(data):
    """For a page-aligned base the low address bits give a sparse reverse index."""
    index = defaultdict(set)
    for count, match in enumerate(_SAVES.finditer(data)):
        if count >= 65536:
            return {}
        at = match.start()
        if data[at] == 0x2d and _arm_save(data, at-2):
            index[(at-2) & _MASK].add(at-2)
        thumb = at if data[at] == 0x2d else at-1
        if thumb_push(data, thumb):
            for start in (thumb, thumb-2, thumb-4):
                if start >= 0 and thumb_entry(data, start):
                    index[(start & _MASK) | 1].add(start)
    return index


def _votes(data, starts):
    """Use distinct targets in a local table. Repeating one address never adds votes."""
    view = memoryview(data)
    scores = defaultdict(dict)
    peak = defaultdict(int)
    budget = _BUDGET
    for pos in range(0, len(data), 1024):
        spans = defaultdict(dict)
        for word, in struct.iter_unpack('<I', view[pos:min(pos+1024, len(data) & ~3)]):
            if word in (0, 1, 0xffffffff) or word & 3 == 2:
                continue
            key = word & _MASK
            target = word & ~1
            buckets = starts.get(key, ())
            budget -= len(buckets)
            if budget < 0:
                return None  # Returning the best partial count would hide competing maps.
            for off in buckets:
                base = target - off
                if 0 <= base <= 2**32-len(data):
                    spans[base][target] = bool(word & 1)
        for base, hits in spans.items():
            if len(hits) >= 3:
                scores[base].update(hits)
                peak[base] = max(peak[base], len(hits))
    if not scores:
        return None
    ranked = sorted(scores, key=lambda a: -len(scores[a]))
    base = ranked[0]
    hits = scores[base]
    if peak[base] < 4 or len(ranked) > 1 and len(hits) < 2 * len(scores[ranked[1]]):
        return None
    return base, hits


def arm_calls(data):
    destinations = set()
    for at in range(0, len(data)-3, 4):
        if data[at+3] != 0xeb:
            continue
        target = branch(word_at(data, at), at)
        if _arm_save(data, target):
            destinations.add(target)
    return destinations


def callback_bank(data):
    """No VA from branch displacements alone. The result still requires a Ghidra probe."""
    if not 1024 <= len(data) <= 2 << 20:
        return None
    starts = _starts(data)
    if not starts or not (placement := _votes(data, starts)):
        return None
    base, hits = placement
    # Require local call targets independently of the array and its inferred VA.
    # This also rules out sparse data tables pointing at opcode-like bytes.
    thumb = sum(hits.values()) * 2 > len(hits)
    targets = thumb_callees(data, base, 0, len(data)) if thumb else arm_calls(data)
    if len(targets) < 12:
        return None
    addresses = sorted(hits)
    entries = {addr: hits[addr] for addr in addresses[::max(1, len(hits)//80)][:96]}
    return arm_candidate(base, entries, set(hits),
                         f'{len(hits)} distinct callback pointers agree on one page base, '
                         f'{len(targets)} local BL targets save LR', thumb=thumb)
