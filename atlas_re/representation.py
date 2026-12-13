"""Bounded measurements and a stopping rule for unresolved payloads."""
from collections import Counter
import math
import mmap
from pathlib import Path

from .model import require
from .containers.release import releases

METHODS = frozenset({'after_block_header', 'hynix_sectors', 'fluf_body', 'untested_span', 'unverified_extent'})
LIMIT = 4 << 20
WINDOW = 4096
MAX_WINDOWS = LIMIT // WINDOW
MIN_SAMPLE = 4 * WINDOW
MIN_PAYLOAD = 64 << 10
HIGH_ENTROPY = 7.95
HIGH_WINDOW = 7.90
PROFILE_MIN = 7.5


def entropy(data):
    """Shannon entropy of observed bytes, in bits per byte."""
    if not data:
        return 0.0
    return -sum((n / len(data)) * math.log2(n / len(data)) for n in Counter(data).values())


def _offsets(size):
    """Window-aligned, evenly spread across the image, including its last full window."""
    count = size // WINDOW
    if count <= MAX_WINDOWS:
        return range(0, count*WINDOW, WINDOW)
    starts = [(i*count // MAX_WINDOWS)*WINDOW for i in range(MAX_WINDOWS-1)]
    return [*starts, (count-1)*WINDOW]


def describe_file(path, *, legacy=False):
    """Sample a large artifact without loading an extra copy into memory."""
    with Path(path).open('rb') as stream:
        if legacy:
            return describe(stream.read(LIMIT), trim=False)
        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
            return describe(data)


def _padding(data):
    return bytes(16) in data or b'\xff' * 16 in data


def describe(data, *, trim=True):
    """Measure a bounded sample. A short clear header or padding can skew the histogram."""
    offsets = _offsets(len(data))
    stats = {}
    if len(data) > LIMIT:
        stats['source_windows'] = len(data) // WINDOW
        # Whole windows preserve each block's position inside a 512 B sector.
        data = b''.join(data[at:at+WINDOW] for at in offsets)
    else:
        data = bytes(data[:len(data) & ~15])
    tested = len(data)
    if tested >= MIN_SAMPLE:
        high = [entropy(data[i:i+WINDOW]) >= HIGH_WINDOW for i in range(0, tested-WINDOW+1, WINDOW)]
        if trim and sum(high)*10 >= 9*len(high):
            first, end = high.index(True), len(high)-high[::-1].index(True)
            # A short run of padding can leave an edge window above the
            # entropy threshold but dominate all 16-byte repeats. Keep the
            # same 90% requirement against the original window count.
            if _padding(data[first*WINDOW:(first+1)*WINDOW]):
                first += 1
            if _padding(data[(end-1)*WINDOW:end*WINDOW]):
                end -= 1
            trim_edges = first or end < len(high) or _padding(data[len(high)*WINDOW:])
            if trim_edges and sum(high[first:end])*10 >= 9*len(high):
                data = data[first*WINDOW:end*WINDOW]
                high = high[first:end]
                tested = len(data)
                stats.update(sample_offset=offsets[first], sample_entropy=round(entropy(data), 5))
        stats.update(window_bytes=WINDOW, windows=len(high), high_entropy_windows=sum(high))
    seen = {}
    repeats = same_position = 0
    for pos in range(0, tested, 16):
        block = data[pos:pos+16]
        index = pos % 512
        if block in seen:
            repeats += 1
            same_position += index == seen[block]
        else:
            seen[block] = index
    return dict(sample_bytes=tested, repeated_blocks_16b=repeats,
                repeated_at_same_sector_offset=same_position, **stats)


def verify_profile(row):
    profile = row['profile']
    fields = {'sample_bytes', 'repeated_blocks_16b', 'repeated_at_same_sector_offset'}
    require(isinstance(profile, dict) and type(row.get('entropy')) in (int, float) and 0 <= row['entropy'] <= 8,
            'invalid transport statistics or missing entropy')
    if 'windows' in profile:
        fields.update(('windows', 'window_bytes', 'high_entropy_windows'))
        if row['size'] > LIMIT:
            fields.add('source_windows')
            require(profile.get('source_windows') == row['size'] // WINDOW, 'invalid source window count')
    else:
        # Older dossiers recorded repeats only for known transports.
        require(row['method'] in METHODS, 'missing window statistics')
    if 'sample_offset' in profile:
        fields.update(('sample_offset', 'sample_entropy'))
    require(profile.keys() == fields and all(type(v) is int for k, v in profile.items() if k != 'sample_entropy'),
            'invalid transport statistics')
    limit = min(row['size'], LIMIT) & ~15
    if 'sample_offset' in profile:
        start, length = profile['sample_offset'], profile['sample_bytes']
        offsets = _offsets(row['size'])
        require('windows' in profile and type(profile['sample_entropy']) in (int, float)
                and 0 <= profile['sample_entropy'] <= 8 and start in offsets
                and length % WINDOW == 0 and 0 < length < limit
                and offsets.index(start) + length // WINDOW <= len(offsets)
                and 10 * profile['high_entropy_windows'] >= 9 * (limit // WINDOW), 'invalid entropy sample')
    else:
        require(profile['sample_bytes'] == limit, 'invalid transport sample size')
    require(0 <= profile['repeated_at_same_sector_offset'] <= profile['repeated_blocks_16b']
            <= max(0, profile['sample_bytes']//16-1), 'invalid transport statistics')
    if 'windows' in profile:
        require(profile['window_bytes'] == WINDOW and profile['sample_bytes'] >= MIN_SAMPLE
                and profile['windows'] == profile['sample_bytes'] // WINDOW
                and 0 <= profile['high_entropy_windows'] <= profile['windows'], 'invalid entropy windows')


def uniform_payload(row):
    """Reject byte ramps and repeated pages even if their byte histogram is flat."""
    p = row.get('profile', {})
    full = row.get('entropy', 0)
    if not p.get('windows') or full < PROFILE_MIN or p.get('sample_entropy', full) < HIGH_ENTROPY:
        return False
    repeats = p['repeated_blocks_16b']
    return (10 * p['high_entropy_windows'] >= 9 * p['windows']
            and repeats == p['repeated_at_same_sector_offset']
            and 10 * repeats <= p['sample_bytes'] // 16)


def suspect_payloads(leaves):
    """Apply the size floor to the group, before accepting any user map hints."""
    affected = []
    for r in leaves:
        analysis = r.get('analysis') or {}
        if (r.get('extraction_issues') or r['method'] == 'unverified_extent'
                or r.get('transport_metadata', {}).get('required_peer') or analysis.get('format') == 'elf'
                or any(c.get('pointer_targets') or 'vector_offset' in c for c in analysis.get('candidates', ()))):
            continue
        if uniform_payload(r):
            affected.append(r)
    return affected if sum(r['size'] for r in affected) >= MIN_PAYLOAD else []


def encryption_risk(records, mapped):
    """An operational stop, never proof of encryption. Count terminal payloads only."""
    leaves = [r for r in records if r.get('status') in ('opaque', 'unresolved_package', 'unidentified')
              and not r.get('container') and r['role'] == 'unknown']
    affected = suspect_payloads(leaves)
    if not affected:
        return None
    size = sum(r['size'] for r in affected)
    unresolved = sum(r['size'] for r in leaves)
    other_work = mapped or any(r['status'] == 'unselected' or r.get('extraction_issues')
                               or r.get('transport_metadata', {}).get('required_peer') for r in records)
    stop = not other_work and 100 * size >= 85 * unresolved
    return dict(assessment='possible_encryption', action='stop' if stop else 'skip_affected',
                artifacts=[r['id'] for r in affected], affected_bytes=size, unresolved_bytes=unresolved,
                alternatives=['compression', 'unknown_encoding'])


def origins(records, mapped):
    """Follow inherited scope through archives and keep the external input boundary."""
    scopes, external = {}, []
    for r in records:  # Parent precedes child in the extraction tree.
        if r['method'] in ('provided_decoded', 'vendor_decoder'):
            external.append(r['id'])
        scope = r.get('transport_metadata', {}).get('code_scope', scopes.get(r['parent']))
        if scope:
            scopes[r['id']] = scope
    result = dict(external_payloads=external, code_scope={mid: scopes[mid] for mid in sorted(mapped) if mid in scopes})
    if risk := encryption_risk(records, mapped):
        result['encryption'] = risk
    if labels := releases(records):
        result['releases'] = labels
    if signed := [dict(artifact=r['id'], **s) for r in records for s in r.get('signed_ranges', [])]:
        result['signed_ranges'] = signed
    return result


def locked_archives(records):
    return {r['id'] for r in records
            if any(i['reason'] == 'encrypted_member' for i in r.get('extraction_issues', ()))}


def targets(records, *, with_offsets=True):
    """Rank unresolved artifacts for offline extraction, keeping aliases and machine identities distinct."""
    parents = {r['id']: r for r in records}
    extents = {(r['id'], span['offset'], span['size']): span for r in records
               for span in r.get('transport_regions', []) if span['kind'] == 'payload'}
    sections = {entry['artifact']: entry for r in records for entry in r.get('directory', [])
                if 'artifact' in entry}
    gb_sizes = {(r['id'], e['offset'], e['size']): e['gb_sector_counts']
                for r in records if r.get('transport_metadata', {}).get('controller') == 'PS5027'
                for e in r.get('directory', []) if e.get('member') == 'GB' and 'gb_sector_counts' in e}
    items = []
    for r in records:
        if r['status'] in ('mapped', 'container', 'ancillary'):
            continue
        if r['method'] == 'unverified_extent' or any(e['reason'] in ('reference_mismatch', 'integrity_failure')
                                                     for e in r.get('extraction_issues', [])):
            need = 'integrity'
        elif r.get('extraction_issues'):
            need = 'archive'
        elif r.get('transport_metadata', {}).get('required_peer'):
            need = 'companion'
        elif r.get('candidates') or r['status'] == 'unselected':
            need = 'map_validation'
        elif r.get('entropy', 0) >= 7.8 or r['status'] == 'opaque':
            need = 'representation'
        else:
            need = 'format_or_map'
        parent = parents.get(r['parent'], {})
        target = dict(artifact=r['id'], name=r['name'], sha256=r['sha256'], size=r['size'], needs=need,
                      container=parent.get('container'), method=r['method'])
        offset = r['location'].get('parent_file_offset')
        if with_offsets and offset is not None:
            target.update(parent=r['parent'], parent_file_offset=offset)
            info = sections.get(r['id'], extents.get((r['parent'], offset, r['size']), {}))
            target.update({k: info[k] for k in ('member', 'part', 'section_group', 'transport_address',
                                                'declared_length') if k in info})
            if counts := gb_sizes.get((r['parent'], offset, r['size'])):
                # The five lengths are stored. Their positions inside GB
                # are a cross-release hypothesis, never automatic children.
                cursor, parts = 512, []
                for sectors in counts:
                    parts.append(dict(offset=cursor, size=sectors*512))
                    cursor += sectors*512
                target['gb_layout'] = dict(status='hypothesis', coordinates='selected_artifact', parts=parts)
        items.append(target)
    return sorted(items, key=lambda x: (-x['size'], x['artifact']))
