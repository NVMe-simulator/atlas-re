"""Translate one byte between an artifact tree and the independently mapped programs."""
from collections import defaultdict, deque

from ..model import require


def _direct(location):
    return location['kind'] in ('parent_file_extent', 'parent_file_segments') or (
        location['kind'] == 'transformed_extent' and location['transform'] == 'swap32')


def _swap(location, offset):
    return offset ^ 3 if location['kind'] == 'transformed_extent' else offset


def _project(location, pos, *, reverse=False):
    if location['kind'] == 'parent_file_segments':
        source, target = 'file_offset', 'parent_file_offset'
        if reverse:
            source, target = target, source
        for segment in location['segments']:
            delta = pos - segment[source]
            if 0 <= delta < segment['size']:
                return segment[target]+delta
        return None
    if reverse:
        return _swap(location, pos-location['parent_file_offset'])
    return _swap(location, pos)+location['parent_file_offset']


def locations(index, module, va):
    """Report the canonical ancestry. Arbitrary transforms and archive members stop projection."""
    bank = index['modules'][module]
    for span in bank['backed']:
        if not span['va'] <= va < span['va'] + span['size']:
            continue
        pos = span['file_offset'] + va - span['va']
        return file_locations(index, module, pos)
    return []


def file_locations(index, artifact, offset):
    """Follow a member byte toward the package even if no code could be placed."""
    records = {r['id']: r for r in index['coverage'].get('artifacts', [])}
    row = records.get(artifact)
    if not row:
        require(artifact in index['modules'], 'unknown file artifact')
        return [dict(artifact=artifact, file_offset=offset, sha256=index['modules'][artifact]['sha256'])]
    require(0 <= offset < row['size'], 'offset outside selected artifact')
    path = [dict(artifact=artifact, file_offset=offset, sha256=row['sha256'])]
    while row['parent'] and _direct(row['location']):
        offset = _project(row['location'], offset)
        require(offset is not None, 'incomplete parent file segments')
        row = records[row['parent']]
        require(len(path) < len(records) and 0 <= offset < row['size'], 'invalid artifact ancestry')
        path.append(dict(artifact=row['id'], file_offset=offset, sha256=row['sha256']))
    return path


def resolve(index, artifact, offset):
    """Follow direct children at this byte, including aliases and multiple VAs for the same file."""
    coverage = index['coverage']
    targets = {t['artifact']: t['needs'] for t in coverage.get('targets', [])}
    records = {r['id']: r for r in coverage.get('artifacts', [])}
    require(artifact in records, 'artifact absent from dossier: ' + artifact)
    require(0 <= offset < records[artifact]['size'], 'offset outside selected artifact')
    children = defaultdict(list)
    for mid, row in records.items():
        if row['parent'] and _direct(row['location']):
            children[row['parent']].append((mid, row['location'], False))
        for alias in row.get('member_aliases', []):
            if alias['location']['kind'] in ('parent_file_extent', 'parent_file_segments'):
                children[mid].append((alias['artifact'], alias['location'], True))

    seen, members, addresses = set(), [], set()
    queue = deque([(artifact, offset, None, False)])
    while queue:
        mid, pos, parent, alias = queue.popleft()
        if (mid, pos) in seen:
            continue
        seen.add((mid, pos))
        require(len(seen) <= 8192, 'too many artifact projections')
        row = records[mid]
        detail = dict(artifact=mid, file_offset=pos, sha256=row['sha256'], name=row['name'])
        if parent:
            detail.update(via=parent, alias=alias)
        if mid in targets:
            detail['needs'] = targets[mid]
        members.append(detail)
        for span in index['modules'].get(mid, {}).get('backed', []):
            delta = pos - span['file_offset']
            if 0 <= delta < span['size']:
                addresses.add((mid, span['va'] + delta))
        for child, loc, is_alias in children[mid]:
            delta = _project(loc, pos, reverse=True)
            if delta is not None and 0 <= delta < records[child]['size']:
                queue.append((child, delta, mid, is_alias))
    return members, sorted(addresses)


def peer_calls(index, module, address, size):
    """Find outgoing call instructions and incoming calls to entries in this precise bank."""
    for mid, bank in index['modules'].items():
        peer = bank.get('peer')
        if not peer or module not in (mid, peer['module']):
            continue
        for c in peer['calls']:
            site, target = c['site'], c['target']
            reached = (target, c.get('thunk_target', target))
            if (mid == module and site < address + size and site + 4 > address
                    or peer['module'] == module and any(address <= a < address+size for a in reached)):
                row = dict(c, source_module=mid, target_module=peer['module'], status=peer['status'],
                           site=hex(site), target=hex(target), caller=hex(c['caller']))
                if 'thunk_target' in row:
                    row['thunk_target'] = hex(row['thunk_target'])
                yield row
