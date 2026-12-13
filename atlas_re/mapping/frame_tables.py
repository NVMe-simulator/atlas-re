"""Find a common load address for an array of pointers to independently identified frames."""
from collections import defaultdict
import struct


def callback_tables(data, width, starts, endian='little'):
    """Collect at least four distinct function pointers sharing a page-aligned bias."""
    lows = defaultdict(list)
    for pos in starts:
        lows[pos & 4095].append(pos)
    live, found = {}, defaultdict(set)
    budget = 65536
    fmt = ('<' if endian == 'little' else '>') + ('I' if width == 4 else 'Q')
    for word, in struct.iter_unpack(fmt, memoryview(data)[:len(data)//width*width]):
        if not word:
            live = {}
            continue
        layer = {}
        for pos in lows.get(word & 4095, ()):
            budget -= 1
            if budget < 0:
                return {}  # Repetitive data. Do not select an arbitrary partial result.
            base = word-pos
            if base < 0 or base+len(data) > 1 << (width*8):
                continue
            hits = live.get(base, set())
            hits.add(pos)
            layer[base] = hits
            if len(hits) == 4:
                found[base].update(hits)
            elif len(hits) > 4:
                found[base].add(pos)
        live = layer
    return found
