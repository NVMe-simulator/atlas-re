"""Private copies of unresolved artifacts. Bind every supplied result to a freshly parsed input."""
from collections import defaultdict
import json
from pathlib import Path
import shutil
import tempfile

from ..dossier.artifacts import artifact_coverage, artifact_records
from ..common import digest, sha
from ..decoders.sections import sector_context
from ..model import require
from ..representation import targets


def _index(triage, destination=None):
    raw = {r['id']: r for r in triage['artifacts']}
    rows = artifact_records(triage, artifact_coverage(triage, ()), ())
    aliases = defaultdict(list)
    for row in rows:
        for copy in row.get('member_aliases', []):
            aliases[copy['artifact']].append(dict(parent=row['id'], parent_sha256=row['sha256'], **copy))
    entries = targets(rows)
    require(entries, 'no targets to extract')
    for item in entries:
        mid = item['artifact']
        record = raw[mid]
        if parent := record['parent']:
            item.update(parent=parent, parent_sha256=raw[parent]['sha256'])
        if mid in aliases:
            item['member_aliases'] = aliases[mid]
        item.update(stored=f'stored/{mid}.bin', decoded=f'decoded/{mid}.bin')
        section = sector_context(raw, record)
        if section and section.tags is not None:
            item['tags'] = dict(path=f'tags/{mid}.bin', size=len(section.tags), sha256=digest(section.tags),
                                parent_file_offset=section.descriptor['tags_offset'])
            if destination:
                (destination/'tags').mkdir(exist_ok=True)
                (destination/item['tags']['path']).write_bytes(section.tags)
        if destination:
            shutil.copyfile(record['path'], destination/item['stored'])
    return dict(schema_version=1, source_sha256=raw['m000']['sha256'], targets=entries)


def _serialized(index):
    return (json.dumps(index, ensure_ascii=False, sort_keys=True, indent=2)+'\n').encode()


def _check_file(path, expected):
    require(not path.is_symlink() and path.is_file() and path.stat().st_size == expected['size']
            and sha(path) == expected['sha256'], 'missing or changed target file: '+str(path))


def _verify_files(root, index):
    for sub in ('stored', 'decoded', 'tags'):
        folder = root/sub
        if sub == 'tags' and not any('tags' in row for row in index['targets']):
            continue
        require(not folder.is_symlink() and folder.is_dir(), 'expected a target directory: '+sub)
    for row in index['targets']:
        _check_file(root/row['stored'], row)
        if tags := row.get('tags'):
            _check_file(root/tags['path'], tags)


def export_targets(triage, out):
    out = Path(out).absolute()
    require(not out.exists() and not out.is_symlink(), 'output already exists')
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent, prefix='.atlas-targets-') as tmp:
        root = Path(tmp)/'files'
        root.mkdir(mode=0o700)
        (root/'stored').mkdir()
        (root/'decoded').mkdir()
        index = _index(triage, root)
        data = _serialized(index)
        (root/'targets.json').write_bytes(data)
        _verify_files(root, index)
        _check_file(root/'targets.json', dict(size=len(data), sha256=digest(data)))
        require(not out.exists() and not out.is_symlink(), 'output already exists')
        root.rename(out)
    return dict(status='EXTRACTED', out=str(out), source_sha256=index['source_sha256'],
                index=str(out/'targets.json'), index_sha256=digest(data), targets=len(index['targets']),
                tag_tables=sum('tags' in item for item in index['targets']))


def supplied_payloads(triage, directory):
    """Use only names generated here, including when a workspace is self-consistently tampered with."""
    root = Path(directory)
    require(not root.is_symlink() and root.is_dir(), 'expected a target directory')
    index = _index(triage)
    data = _serialized(index)
    path = root/'targets.json'
    require(not path.is_symlink() and path.is_file() and path.stat().st_size == len(data)
            and sha(path) == digest(data), 'targets.json differs from this input or extraction. Run extract --targets again')
    _verify_files(root, index)
    names = {Path(row['decoded']).name: row['artifact'] for row in index['targets']}
    selected = {}
    for path in (root/'decoded').iterdir():
        require(path.name in names and not path.is_symlink() and path.is_file(),
                'unknown or unsafe file under decoded/: '+path.name)
        selected[names[path.name]] = path
    require(selected, 'no decoded files supplied. Write one or more files listed in targets.json under decoded/')
    return [(r, selected[r['id']]) for r in triage['artifacts'] if r['id'] in selected]
