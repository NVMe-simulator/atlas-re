"""Compact navigation over a listing, not a classifier of NAND algorithms.

A landmark groups a pivot with *direct* neighbors; groups partition entries so
one popular helper cannot fill an inventory page. Neither a motif nor group
membership is evidence of a firmware subsystem.
"""
from collections import Counter, deque
import re

# Match tokens, not arbitrary substrings (e.g. "window" isn't a WL signal).
VOCAB = {
    'ftl_mapping': r'l2p|p2l|ftl|cmt|hmb|address translation|page map(?:ping)?|logical slice',
    'gc': r'garbage collect(?:ion)?|victim block|gc',
    'wear_leveling': r'wear level(?:l?ing)?|erase count|erase cycles|wear',
    'slc_cache': r'pslc|slc|folding|foggy fine',
    'scheduling': r'arbitrat(?:ion|e)|scheduler|request queue|way priority|round robin',
    'host_and_cache': r'identify device|flush cache|nvme|sata|trim|write zeroes|fua|hmb|host memory buffer',
    'rain': r'rain|parity|stripe|raid',
    'reliability': r'ecc|ldpc|read retry|read disturb|read reclaim|patrol|thermal|bad block',
    'other': r'cam lookup|crc|compress(?:ion)?|decompress(?:ion)?|telemetry|diagnostic',
}
TOKENS = {k: re.compile(r'\b(?:' + v + r')\b', re.I) for k, v in VOCAB.items()}


def anchors(text):
    original = re.sub(r'[^a-zA-Z0-9]+', ' ', text[:512])
    words = re.sub(r'([A-Z]+)([A-Z][a-z])', r'\1 \2', text[:512])
    words = re.sub(r'([a-z])([A-Z])', r'\1 \2', words)
    words = re.sub(r'[^a-zA-Z0-9]+', ' ', words)
    return {key: m[0].lower() for key, pattern in TOKENS.items() if (m := pattern.search(words) or pattern.search(original))}


def signatures(ops, loop, conditional, calls, shared, immediates):
    """Low-specificity alternatives for stripped code. Rank *questions*."""
    load, store = 'LOAD' in ops, 'STORE' in ops
    indexed = bool({'INT_LEFT', 'INT_MULT'} & ops)
    ordered = bool({'INT_LESS', 'INT_SLESS'} & ops)
    if shared and load and indexed and (store or conditional):
        yield 'ftl_mapping', 'scaled lookup with shared data operand'
    if shared and loop and load and store and ordered:
        yield 'wear_leveling', 'ordered loop with shared operand and update'
    if shared and conditional and load and store and len(calls) >= 2:
        yield 'slc_cache', 'conditional transfer with alternate calls and shared operand'
    if shared and conditional and load and store and ('INT_AND' in ops or ordered):
        yield 'scheduling', 'guarded update of candidate shared state'
    if loop and load and store and 'INT_XOR' in ops:
        yield 'rain', 'read/write loop containing XOR'
    if loop and conditional and calls and load and ordered:
        yield 'reliability', 'conditional read loop with comparison and call'
    if loop and load and 'INT_XOR' in ops and 'INT_RIGHT' in ops:
        yield 'other', 'read loop with XOR and logical right shift'
    if loop and load and 'INT_XOR' in ops and immediates & {0xedb88320, 0x04c11db7, 0x82f63b78}:
        yield 'other', 'XOR loop with CRC polynomial operand'


def landmarks(index):
    rows, _ = index
    # Only use *listing* data references here. Coincident large immediates in
    # the candidate index (and dynamically folded offsets) are not objects.
    objects = {}
    for a, r in rows.items():
        for obj in r['xref_data']:
            objects.setdefault(obj, []).append(a)
    neighbors = {a: set() for a in rows}
    for owners in objects.values():
        if 2 <= len(owners) <= 6:
            for a in owners:
                neighbors[a].update(set(owners) - {a})
    for a, r in rows.items():
        for b in r['site_calls']:
            if len(rows[b]['callers']) <= 8:
                neighbors[a].add(b)
                neighbors[b].add(a)
    def priority(a):
        return (-bool(rows[a]['tags']), -len(rows[a]['motifs']), -min(12, len(neighbors[a])), -rows[a]['length'], a)
    order = sorted(rows, key=priority)
    assigned, groups = set(), []
    for a in order:
        if a in assigned:
            continue
        members = [a, *sorted(neighbors[a] - assigned, key=priority)[:7]]
        assigned.update(members)
        cues = Counter(f'{k}: {word}' for b in members for k, word in rows[b]['tags'].items())
        shapes = Counter(v for b in members for v in rows[b]['motifs'].values())
        groups.append(dict(entry=hex(a), members=[hex(b) for b in members],
                           terms=dict(cues.most_common(5)), shapes=[s for s, _ in shapes.most_common(3)],
                           instructions=rows[a]['length'],
                           table_leads=[dict(owner=hex(b), **t) for b in members
                                        for t in rows[b]['unresolved_tables']][:3]))
    return groups


def call_route(rows, start, end, depth=5, edge_limit=4096):
    """Shortest directed path of indexed direct calls/tail jumps. Never infer
    def-use, dispatch slots or a feasible execution from reachability."""
    if start not in rows or end not in rows or start == end:
        raise ValueError('supply two distinct function entries in this module')
    pending = deque([(start, 0)])
    parent = {start: None}
    scanned = 0
    while pending:
        a, level = pending.popleft()
        if level == depth:
            continue
        for b, site in sorted(rows[a]['site_calls'].items()):
            if scanned == edge_limit:
                return dict(status='edge_limit', edges_examined=scanned, hops=[])
            scanned += 1
            if b in parent:
                continue
            parent[b] = a, site
            if b == end:
                path = []
                while b != start:
                    a, (pc, kind) = parent[b]
                    path.append(dict(source=hex(a), site=hex(pc), kind=kind, target=hex(b)))
                    b = a
                return dict(status='candidate_path', edges_examined=scanned, hops=path[::-1])
            pending.append((b, level + 1))
    return dict(status='no_indexed_path_within_depth', edges_examined=scanned, depth=depth, hops=[])


def pointer_frontier(binary, regions, bases, entries, width, endian, arm=False):
    """Probe only aligned, referenced bases, not every word of the binary.
    Interior labels, literal pools and aliases can survive these filters.
    Return hints only; do not disassemble or change the load map.
    """
    if width not in (4, 8):
        return {}
    backed = [r for r in regions if r['file_size']]
    code = [(r['start'], r['start'] + r['file_size']) for r in backed
            if r.get('flags', 0) & 1 or 'x' in r.get('permissions', '')]
    found = {}
    for base in bases:
        if base % width:
            continue
        for r in backed:
            delta = base - r['start']
            if 0 <= delta <= r['file_size'] - 3*width:
                break
        else:
            continue
        slots = {}
        for i in range(min(16, (r['file_size']-delta)//width)):
            off = r['file_offset'] + delta + i*width
            raw = int.from_bytes(binary[off:off+width], endian)
            target = raw & ~1 if arm else raw
            if not raw or not any(lo <= target < hi for lo, hi in code):
                break
            slots.setdefault(target, (hex(base+i*width), hex(raw)))
        if len(slots) >= 3 and slots.keys() - entries:
            found[base] = dict(base=hex(base), width=width,
                               without_entry=[dict(slot=slot, word=word, target=hex(target))
                                              for target, (slot, word) in slots.items() if target not in entries][:4])
    return found


def mixed_starts(ranked, indexes, limit, opened=()):
    """Interleave subject cues with two *independent* listing-only baselines.

    Never turn function size or fan-out into a subsystem classification. This
    is an optional starting list, not an instruction to open every entry.
    """
    from heapq import nsmallest
    seen = set(opened)
    if limit <= 0:
        return []
    def baseline(field):
        def items():
            for module, rows in indexes.items():
                for addr, row in rows.items():
                    value = row['length'] if field == 'instructions' else len(row['site_calls'])
                    if value and (module, hex(addr)) not in seen:
                        yield -value, module, addr
        return [dict(module=m, address=hex(a), depth=0, score=0, reasons=[f'listing: {-v} {field}'])
                for v,m,a in nsmallest(limit, items())]
    streams = [iter(ranked), iter(baseline('instructions')), iter(baseline('direct destinations'))]
    selected = []
    while len(selected) < limit:
        before = len(selected)
        for stream in (0, 1, 0, 2, 0, 1):
            for row in streams[stream]:
                key = row['module'], row['address']
                if key not in seen:
                    selected.append(row)
                    seen.add(key)
                    break
            if len(selected) == limit:
                break
        if len(selected) == before:
            break
    return selected


def quick_anchors(backend, module, limit=2):
    """Cold-start pass: actual instruction users, before any function/P-code census.
    No calibration against oracle addresses. Per-section limit avoids one noisy
    string family consuming the response. Empty slots are not negative evidence.
    """
    from itertools import islice
    from pathlib import Path
    if not 1<=limit<=6:
        raise ValueError('limit between 1 and 6 per section required')
    p=backend.api(module).getCurrentProgram();space=p.getAddressFactory().getDefaultAddressSpace()
    fm=p.getFunctionManager(); refs=p.getReferenceManager(); listing=p.getListing()
    out={key:[] for key in VOCAB};seen=set();truncated=False
    def add(key, va, reason):
        nonlocal truncated
        if len(out[key])>=limit:
            truncated=True;return
        for ref in islice(refs.getReferencesTo(space.getAddress(hex(va)[2:])),16):
            at=ref.getFromAddress();fn=fm.getFunctionContaining(at)
            if fn is None or listing.getInstructionAt(at) is None:continue
            entry=hex(int(fn.getEntryPoint().getOffset()))
            if (key,entry) in seen:continue
            seen.add((key,entry));out[key].append(dict(entry=entry,site=hex(int(at.getOffset())),
                                  object=hex(va),kind=str(ref.getReferenceType()),reason=reason));break
    endian='big' if p.getLanguage().isBigEndian() else 'little'
    data=Path(next(m['path'] for m in backend.triage['modules'] if m['id']==module)).read_bytes()
    if endian == 'little' and str(p.getLanguage().getProcessor()) == 'ARM':
        from .nvme_landmarks import identity_copy_sites, queue_field_sites
        from itertools import chain
        for r in backend.selected[module]['regions']:
            if not (r.get('flags', 0) & 1 or 'x' in r.get('permissions', '')):
                continue
            lo = r['file_offset']
            block = data[lo:lo+r['file_size']]
            queues = ((tuple(pos+n for n in (0,4,6,8,10)),
                       '0x66 and 0x44 stored at reply offsets 512 and 513; test NVMe Identify Controller against caller and adjacent fields')
                      for pos in islice(queue_field_sites(block), 16))
            copies = ((sites, 'calls to one target with common buffer at +4, +24 and +64, sizes 20 and 40; test Identify serial, model and firmware fields')
                      for sites in islice(identity_copy_sites(block), 16))
            for sites, reason in chain(queues, copies):
                addresses = [space.getAddress(hex(r['start']+pos)[2:]) for pos in sites]
                fn = fm.getFunctionContaining(addresses[0])
                if (fn is None or any(listing.getInstructionAt(at) is None or
                                      not fn.equals(fm.getFunctionContaining(at)) for at in addresses)):
                    continue
                entry = hex(int(fn.getEntryPoint().getOffset()))
                if ('host_and_cache', entry) not in seen and len(out['host_and_cache']) < limit:
                    seen.add(('host_and_cache', entry))
                    out['host_and_cache'].append(dict(entry=entry, site=hex(r['start']+sites[0]),
                                                     sites=[hex(r['start']+pos) for pos in sites],
                                                     kind='instruction_sequence', reason=reason))
    for number in (0x82f63b78,0xedb88320,0x04c11db7):
        word=number.to_bytes(4,endian)
        for r in backend.selected[module]['regions']:
            lo=r['file_offset'];end=lo+r['file_size'];at=lo
            for _ in range(32):
                pos=data.find(word,at,end)
                if pos<0:break
                at=pos+1;va=r['start']+pos-lo
                if not va%4:add('other',va,'referenced word '+hex(number)+'; test CRC vs mere configuration')
            else:truncated=True
    for s in backend.raw_strings(module):
        if s['xref_count']:
            for k,word in anchors(s['text']).items():
                add(k,int(s['address'],16),'referenced string token '+word)
    return dict(module=module,by_section=out,bounded=True,truncated=truncated,
                scope='Sample of witnessed references only, not a census. Use mechanism_map and state_changes for unlabelled behavior.')
