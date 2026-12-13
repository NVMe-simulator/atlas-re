"""Resume a writable Ghidra session without resetting the search, edits or draft."""
import re
import tempfile

from pathlib import Path

from ..common import read_json, sha, write_json
from ..model import require


MUTATIONS = {'rename', 'define_struct', 'annotate_pointer', 'set_return_type', 'create_function'}


def save_ready(backend, changed=None):
    """Persist only changed programs. Switch manifests after all packs succeed."""
    from java.io import File

    root = backend.work/'live'
    root.mkdir(exist_ok=True)
    path = root/'programs.json'
    programs = read_json(path)['programs'] if changed else {}
    records = {r['id']: r for r in backend.triage['modules']}
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        for mid, api in backend.programs.items():
            if changed and mid != changed:
                continue
            program = api.getCurrentProgram()
            program.save('Atlas session checkpoint', backend.monitor)
            packed = Path(tmp)/(mid+'.gzf')
            program.getDomainFile().packFile(File(str(packed)), backend.monitor)
            checksum = sha(packed)
            packed.replace(root/(checksum+'.gzf'))
            programs[mid] = dict(packed=checksum, binary=records[mid]['sha256'],
                                 load_status=backend.selected[mid]['load_status'])
    require(set(programs) == set(backend.programs), 'live module set changed')
    aliases = [[mid, addr, sorted(names)] for (mid, addr), names in sorted(backend.observed_names.items())]
    write_json(path, dict(programs=programs, map_sha256=backend.map_sha, aliases=aliases,
                          source_sha256=backend.triage['artifacts'][0]['sha256']))
    keep = {f"{p['packed']}.gzf" for p in programs.values()}
    for old in root.glob('*.gzf'):
        if old.name not in keep and re.fullmatch(r'[0-9a-f]{64}\.gzf', old.name):
            old.unlink(missing_ok=True)
    backend.live_checkpoint = True


def _open_saved(backend, mid, record, saved):
    from ghidra.program.flatapi import FlatProgramAPI
    from java.io import File

    require(record['sha256'] == saved['binary'] and re.fullmatch('[a-f0-9]{64}', saved['packed']),
            'live module identity changed')
    packed = backend.work/'live'/(saved['packed']+'.gzf')
    require(sha(packed) == saved['packed'], 'live program changed: '+mid)
    project = backend.stack.enter_context(backend.pg.open_project(backend.project_root, mid+'_final', create=True))
    project.getProjectData().getRootFolder().createFile('firmware', File(str(packed)), backend.monitor)
    prog = backend.stack.enter_context(backend.pg.program_context(project, '/firmware'))
    return FlatProgramAPI(prog), saved['load_status']


def _reopen_legacy(backend, record, layout):
    """For pre-checkpoint sessions, import only the previously selected map."""
    from ..mapping.load_map import normalize

    analysis = record['analysis']
    candidate = None
    status = analysis['load_status']
    if analysis['format'] == 'raw':
        candidate = normalize(dict(layout, isa=layout['language'].split(':')[0]), record['size'])
        status = 'user_override' if status == 'user_override' else 'inferred'
    ctx, api = backend.open(record, '_final', candidate)
    backend.stack.callback(ctx.__exit__, None, None, None)
    return api, status


def _compare_legacy(backend):
    """Refuse to replace any old evidence if a previous edit cannot be reconstructed."""
    previous = backend.evidence
    with tempfile.TemporaryDirectory(dir=backend.project_root) as tmp:
        try:
            backend.evidence = Path(tmp)
            for mid, addr in sorted(backend.requested):
                backend.function(mid, addr)
            expected = {p.name: sha(p) for p in previous.iterdir() if p.suffix in ('.asm', '.c')}
            actual = {p.name: sha(p) for p in backend.evidence.iterdir()}
            changed = sorted(name for name in set(actual) | set(expected) if actual.get(name) != expected.get(name))
            for name in changed:
                # A failed decompilation had no C lines to cite. Require the exact
                # same header and ASM even if this more recent attempt succeeded.
                old, new = previous/name, backend.evidence/name
                if name.endswith('.c') and old.is_file() and new.is_file():
                    header, _, body = old.read_text().partition('\n')
                    if body == '/* decompilation unavailable */\n' and new.read_text().startswith(header+'\n'):
                        continue
                raise ValueError(f'older session evidence differs on re-import: {name}, original files preserved')
        finally:
            backend.evidence = previous
            backend.page_cache = None


def restore_ready(backend, meta):
    work = backend.work
    require(sha(meta['source']) == meta['source_sha256'] == backend.triage['artifacts'][0]['sha256'],
            'live session input changed')
    backend.map_path = work/'load-map.json'
    backend.map_sha = sha(backend.map_path)
    require(backend.map_sha == meta['load_map_sha256'], 'confirmed load map changed')
    maps = read_json(backend.map_path)
    audit = read_json(work/'search-audit.json')
    require(set(maps) == set(meta['modules']) == set(audit['function_counts']), 'live module set changed')
    records = {r['id']: r for r in backend.triage['modules']}
    path = work/'live/programs.json'
    manifest = read_json(path) if path.is_file() else None
    if manifest is not None:
        require(manifest['source_sha256'] == meta['source_sha256'] and manifest['map_sha256'] == backend.map_sha
                and manifest['programs'].keys() == maps.keys(), 'live checkpoint mismatch')
        backend.observed_names = {(mid, addr): set(names) for mid, addr, names in manifest['aliases']}
    else:
        require(not meta.get('live_checkpoint') and not meta.get('revision_count'),
                'missing live checkpoint for edited session')
    for mid, layout in maps.items():
        record = records[mid]
        require(sha(record['path']) == record['sha256'], 'live module changed: '+mid)
        if manifest is not None:
            api, status = _open_saved(backend, mid, record, manifest['programs'][mid])
        else:
            api, status = _reopen_legacy(backend, record, layout)
        program = api.getCurrentProgram()
        require(str(program.getLanguageID()) == layout['language'] and
                int(program.getFunctionManager().getFunctionCount()) == audit['function_counts'][mid],
                'restored language or function count differs: '+mid)
        backend.programs[mid] = api
        backend.selected[mid] = dict(layout, format=record['analysis']['format'], load_status=status,
                                     base=int(program.getImageBase().getOffset()),
                                     regions=[dict(r, start=r['va'], size=r['memory_size']) for r in layout['regions']])
    backend.search_calls = audit['calls']
    backend.active_pass = audit['active_pass']
    backend.requested = {(e['module'], e['opened_address']) for e in audit['calls'] if e.get('opened_address')}
    if manifest is None:
        _compare_legacy(backend)
        save_ready(backend)
    backend.live_checkpoint = True
