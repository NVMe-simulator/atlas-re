"""Compare stored bytes and locate shared ranges without inferring an ISA or encoding."""
from contextlib import contextmanager
import heapq
from mmap import ACCESS_READ, mmap
from pathlib import Path

from ..dossier.artifacts import DIRECT
from ..common import digest
from ..decoders.sector_tags import compare_sector_tags
from ..decoders.sections import sector_context
from ..model import require
from ..scan import _inspect
from ..triage import select_member


_WIDTH = 32
_STRIDE = 128
_MIN_SPAN = 256
_MAX_FILE = 16 << 20
_MAX_MATCHES = 32


def _unique_windows(data, needles):
    """Keep offsets of windows occurring exactly once, including unaligned occurrences."""
    seen = {}
    if needles:
        for at in range(len(data) - _WIDTH + 1):
            window = data[at:at+_WIDTH]
            if window in needles:
                seen[window] = None if window in seen else at
    return {key: pos for key, pos in seen.items() if pos is not None}


def _expand(a, b, x, y):
    """Extend a verified unique match maximally, including partial leading and trailing blocks."""
    shift = y - x
    lo, hi = max(0, -shift), min(len(a), len(b) - shift)
    start, end = x, x + _WIDTH
    while start - lo >= 1024 and a[start-1024:start] == b[start+shift-1024:start+shift]:
        start -= 1024
    while start > lo and a[start-1] == b[start+shift-1]:
        start -= 1
    while hi - end >= 1024 and a[end:end+1024] == b[end+shift:end+shift+1024]:
        end += 1024
    while end < hi and a[end] == b[end+shift]:
        end += 1
    return start, end


def shared_ranges(a, b):
    """Find byte-identical stretches at arbitrary displacements. Sampling is directional."""
    require(max(len(a), len(b)) <= _MAX_FILE, 'shared search limit is 16 MiB per side, select smaller members')
    needles = {a[x:x+_WIDTH] for x in range(0, len(a)-_WIDTH+1, _STRIDE)}
    left = _unique_windows(a, needles)
    right = _unique_windows(b, left)
    # When a run has many anchors, extend only the first one on its diagonal.
    covered = {}
    runs = []
    for window, x in left.items():
        if window not in right:
            continue
        y = right[window]
        shift = y - x
        if x + _WIDTH <= covered.get(shift, 0):
            continue
        start, end = _expand(a, b, x, y)
        covered[shift] = end
        if end - start >= _MIN_SPAN:
            runs.append((end - start, start, start + shift))
    runs.sort(key=lambda t: (-t[0], t[1], t[2]))
    matches = []
    for size, x, y in runs[:_MAX_MATCHES]:
        matches.append(dict(left_offset=x, right_offset=y, size=size, shift=y-x, sha256=digest(a[x:x+size])))
    return dict(anchor_bytes=_WIDTH, left_stride=_STRIDE, unique_common_anchors=len(right),
                min_bytes=_MIN_SPAN, count=len(runs), omitted=len(runs)-len(matches), matches=matches)


def difference(left, right):
    """Only complete, aligned blocks in the common interval count towards block totals."""
    common = min(len(left), len(right))
    first = last = start = None
    changed = sectors = runs = 0
    longest = []

    def finish(end):
        nonlocal start, runs
        if start is not None:
            runs += 1
            heapq.heappush(longest, (end-start, -start))
            if len(longest) > 8:
                heapq.heappop(longest)
            start = None

    for offset in range(0, common, 512):
        end = min(offset+512, common)
        a, b = left[offset:end], right[offset:end]
        if a == b:
            finish(offset)
            continue
        sectors += end-offset == 512
        if first is None:
            first = offset + next(i for i, x in enumerate(a) if x != b[i])
        last = offset + next(i for i in reversed(range(len(a))) if a[i] != b[i])
        for pos in range(0, len(a)-15, 16):
            if a[pos:pos+16] == b[pos:pos+16]:
                finish(offset+pos)
            else:
                changed += 1
                if start is None:
                    start = offset+pos
    finish(common & ~15)
    return dict(compared_bytes=common, left_only_bytes=len(left)-common, right_only_bytes=len(right)-common,
                first_difference=first, last_difference=last,
                blocks_16b=common//16, changed_blocks_16b=changed,
                sectors_512b=common//512, changed_sectors_512b=sectors, changed_runs_16b=runs,
                longest_changed_runs_16b=[dict(offset=-p, size=size) for size, p in sorted(longest, reverse=True)])


def _extents(records, selected):
    by_id = {r['id']: r for r in records}
    spans = {}

    def add(record, method, offset):
        if method in DIRECT:
            spans[offset, record['size']] = dict(id=record['id'], method=method, sha256=record['sha256'])

    for child in records:
        if child['parent'] == selected['id']:
            add(child, child['method'], child['offset'])
    for item in selected.get('member_aliases', []):
        add(by_id[item['artifact']], item['method'], item['offset'])
    return spans


@contextmanager
def _selection(source, member):
    with _inspect(source, {}) as (checksum, triage):
        records = triage['artifacts']
        manifest = [r for r in records if r.get('releases') and r['parent'] == records[0]['id']]
        if member is not None:
            item = select_member(records, member)
            selection = 'explicit'
        elif len(manifest) == 1:
            item = manifest[0]
            selection = 'manifest'
        else:
            require(not manifest, 'multiple manifest payloads, select --left-member and --right-member from inspect')
            item = records[0]
            selection = 'input'
        info = dict(source_sha256=checksum, selection=selection, id=item['id'], size=item['size'],
                    sha256=item['sha256'], container=item.get('container'), method=item['method'],
                    warnings=triage['warnings'])
        with Path(item['path']).open('rb') as stream, mmap(stream.fileno(), 0, access=ACCESS_READ) as data:
            require(len(data) == info['size'] and digest(data) == info['sha256'], 'artifact hash mismatch')
            yield info, data, _extents(records, item), sector_context({r['id']:r for r in records}, item)


def compare_sources(source, other, left_member=None, right_member=None, *, find_shared=False):
    """Match children by offset and size. Optionally compare bytes at different offsets."""
    with (_selection(source, left_member) as (left, a, ax, left_section),
          _selection(other, right_member) as (right, b, bx, right_section)):
        rows = []
        for offset, size in sorted(ax.keys() | bx.keys()):
            x, y = ax.get((offset, size)), bx.get((offset, size))
            if x is None:
                state = 'right_only'
            elif y is None:
                state = 'left_only'
            else:
                state = 'same' if x['sha256'] == y['sha256'] else 'changed'
            rows.append(dict(offset=offset, size=size, left=x, right=y, state=state))
        report = dict(status='COMPARED', schema_version=1, coordinates='selected_artifact', left=left, right=right,
                      identical=left['sha256'] == right['sha256'], difference=difference(a, b), direct_extents=rows)
        if find_shared:
            report['shared'] = shared_ranges(a, b)
        if check := compare_sector_tags(b, left_section):
            report['left_tags_against_right'] = check
        if check := compare_sector_tags(a, right_section):
            report['right_tags_against_left'] = check
        return report
