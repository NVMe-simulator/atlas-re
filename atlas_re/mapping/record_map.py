"""Join address records without synthesizing file-backed bytes between them."""
from bisect import bisect_right
import struct

from .arm_vectors import thumb_entry
from .arm_links import references, targets
from .callbacks import _arm_save
from ..decoders.api import program_map
from .load_map import normalize, region


def regions(info):
    ranges = info['ranges']
    return [region(r['file_offset'], r['size'], r['address']) for r in ranges]


def _vectors(data, blocks):
    # A reset vector can refer across a hole. Never read a pointer across it.
    addresses = [b['va'] for b in blocks]
    for block in blocks:
        if block['file_size'] < 64 or block['va'] & 3:
            continue
        sp, *words = struct.unpack_from('<16I', data, block['file_offset'])
        if sp & 3 or not 0x10000000 <= sp < 0x40000000 or not words[0] & 1:
            continue
        entries = []
        for pointer in words:
            if pointer in (0, 0xffffffff):
                continue
            va = pointer & ~1
            index = bisect_right(addresses, va)-1
            if (not pointer & 1 or index < 0 or va+2 > blocks[index]['va'] + blocks[index]['file_size']
                    or block['va'] <= va < block['va']+64):
                break
            if va not in entries:
                entries.append(va)
        else:
            if len(entries) >= 3 and entries[0] == words[0]-1:
                return program_map(len(data), 'ARM:LE:32:Cortex', blocks, entries,
                                   thumb_entries=entries, pointer_targets=entries,
                                   reason='Address records, stack pointer and Thumb exception vectors')


def _callback_table(data, blocks):
    """Three consecutive distinct callbacks into matching ARM prologues at declared addresses."""
    addresses = [b['va'] for b in blocks]
    for block in blocks:
        run = {}
        lo = block['file_offset'] + (-block['va'] % 4)
        end = block['file_offset'] + min(block['file_size'], 65536)
        for pos in range(lo, end-3, 4):
            pointer, = struct.unpack_from('<I', data, pos)
            va = pointer & ~1
            i = bisect_right(addresses, va)-1
            if i < 0 or va+4 > blocks[i]['va'] + blocks[i]['file_size']:
                run.clear()
                continue
            dest = blocks[i]
            offset = va-dest['va']
            thumb = bool(pointer & 1)
            at = dest['file_offset']+offset
            window = memoryview(data)[at:dest['file_offset']+dest['file_size']]
            valid = thumb_entry(window, 0) if thumb else not (va & 3) and _arm_save(window, 0)
            if valid and va not in run:
                run[va] = thumb
            else:
                run.clear()
            if len(run) == 3:
                return program_map(len(data), 'ARM:LE:32:v7', blocks, run,
                                   thumb_entries=[k for k, v in run.items() if v], pointer_targets=run,
                                   reason='Address records and consecutive pointers to ARM stack frames')


def _arm_calls(data, blocks):
    # Relative calls have no information about the image base. The input
    # supplies that evidence here. Ghidra must observe real calls independently.
    entries = {}
    inspected = 0
    for block in blocks:
        n = block['file_size']
        va = block['va']
        if not 128 <= n <= 256 << 10 or va & 3:
            continue
        inspected += n
        if inspected > 1 << 20:
            break
        start = block['file_offset']
        body = data[start:start+n]
        local = targets(references(body), va, body, va, relative_only=True)
        if len(local) >= 4:
            entries.update(sorted(local.items())[:128-len(entries)])
        if len(entries) >= 128:
            break
    if entries:
        candidate = program_map(len(data), 'ARM:LE:32:v7', blocks, entries,
                                thumb_entries=[k for k, v in entries.items() if v],
                                reason='Address records and ARM calls to matching stack frames')
        candidate['addressed_calls'] = sorted(entries)
        return candidate


def candidates(data, info, raw_candidates, limit):
    if len(info['ranges']) > 64 or limit <= 0:
        return []
    blocks = regions(info)
    if candidate := _vectors(data, blocks):
        return [candidate]
    if len(blocks) == 1:
        # Keep all existing ISA readers. Require an independent vote for precisely this VA.
        matches = []
        for raw in raw_candidates(data, limit):
            mapped = normalize(raw, len(data))
            if len(mapped['regions']) == 1 and all(mapped['regions'][0][k] == blocks[0][k]
                                                     for k in ('va', 'file_offset', 'file_size', 'memory_size')):
                matches.append(mapped)
        if matches:
            return matches
    if candidate := _callback_table(data, blocks) or _arm_calls(data, blocks):
        return [candidate]
    return []


def constrain(candidate, info, size):
    """Never let an explicit hypothesis implicitly join disjoint address ranges."""
    blocks = regions(info)
    if candidate.get('base', blocks[0]['va']) != blocks[0]['va']:
        raise ValueError('base disagrees with address records')
    mapped = normalize(dict(candidate, regions=candidate.get('regions', blocks)), size)
    if len(blocks) != len(mapped['regions']) or any(
            actual[k] != expected[k] for actual, expected in zip(mapped['regions'], blocks)
            for k in ('va', 'file_offset', 'file_size', 'memory_size')):
        raise ValueError('map disagrees with address records')
    return mapped
