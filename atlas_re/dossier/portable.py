"""Path-independent projection of frozen evidence and its source-byte checks."""
import json
import re
import shutil
from bisect import bisect_right
from pathlib import Path

from ..common import canonical, digest, write_json
from ..analysis.inventory_archive import validate_data_windows, verify_static_data, write_static_data
from ..model import require
from .catalog import PACK, read_catalog


MODULE = re.compile(r'm[0-9]+')
ENTRY = re.compile(r'0x(?:0|[1-9a-f][0-9a-f]*)')
FILE = re.compile(r'(m[0-9]+)_fn_(0|[1-9a-f][0-9a-f]*)\.(asm|c)')
HASH = re.compile(r'[0-9a-f]{64}')
INSTRUCTION = re.compile(r'^(0x[0-9a-fA-F]+): ((?:[0-9a-f]{2})+)  \S.*$')


def confirmed_map(export):
    """Only callers with an explicitly trusted export may follow its paths."""
    version = export['schema_version']
    require(type(version) is int and version in (1, 2), 'export schema_version')
    if 'static_data_version' in export:
        require(type(export['static_data_version']) is int and export['static_data_version'] == 1,
                'unsupported static data version')
    require(all(('static_data_version' in export) == ('static_data' in m) for m in export['modules'].values()),
            'incomplete static data inventory')
    if version == 2:
        raw = Path(export['load_map_path']).read_bytes()
        require(digest(raw) == export['load_map_sha256'], 'confirmed load map changed')
        return json.loads(raw)
    return None


def fields(row, keys):
    return {k: row[k] for k in keys.split() if k in row}


def module_record(module):
    out = fields(module, 'sha256 size language base endian load_status')
    out['regions'] = [fields(r, 'start end space name initialized read write execute kind')
                      for r in module['regions']]
    out['backed'] = [fields(r, 'start end file_offset sha256') for r in module['backed']]
    out['functions'] = {a: fields(f, 'name aliases ranges') for a, f in module['functions'].items()}
    out['references'] = [fields(r, 'from to via type') for r in module.get('references', [])]
    out['data_objects'] = [fields(d, 'start end type space') for d in module.get('data_objects', [])]
    if 'static_data' in module:
        # A content-derived index. verify_static_data independently reconstructs all fields.
        index = module['static_data']
        out['static_data'] = fields(index, 'address_space path size sha256')
        out['static_data']['spans'] = [fields(s, 'start end file_offset archive_offset') for s in index['spans']]
        out['static_data']['gaps'] = [fields(g, 'space start end reason') for g in index['gaps']]
    if 'inventory_asm_gaps' in module:
        out['inventory_asm_gaps'] = module['inventory_asm_gaps']
    if 'data_windows' in module:
        out['data_windows'] = [fields(w, 'address file_offset bytes sha256') for w in module['data_windows']]
    return out


def map_record(load_map):
    if load_map is None:
        return None
    result = {}
    for mid, layout in load_map.items():
        result[mid] = fields(layout, 'language entry_points isa_mode entry_modes')
        result[mid]['regions'] = [fields(r, 'file_offset file_size va memory_size kind permissions')
                                   for r in layout['regions']]
        if 'peer' in layout:
            peer = layout['peer']
            result[mid]['peer'] = dict(module=peer['module'], calls=[
                fields(call, 'site mode target target_mode thunk_target') for call in peer['calls']])
    return result


def projection(export, source_sha256, load_map, cited, version):
    modules = {mid: module_record(m) for mid, m in export['modules'].items()}
    evidence = {}
    archived, inspected, cited_functions = set(), set(), set()
    for name, info in export['evidence'].items():
        match = FILE.fullmatch(name)
        require(match and (info['module'], info['address']) == (match[1], '0x' + match[2]),
                'invalid evidence name or owner: ' + name)
        owner = (info['module'], info['address'])
        require(owner[1] in modules.get(owner[0], {}).get('functions', {}), 'evidence function absent')
        archived.add(owner)
        if info.get('inspection') != 'inventory':
            inspected.add(owner)
        if name in cited:
            cited_functions.add(owner)
        evidence[name] = dict(fields(info, 'module address sha256 lines decompiled inspection'),
                              directory='evidence' if name in cited else 'catalog')
    require(cited <= evidence.keys(), 'cited files missing from frozen evidence')
    counts = dict(recognized_functions=sum(len(m['functions']) for m in modules.values()),
                  archived_functions=len(archived), inspected_functions_with_files=len(inspected),
                  inventory_only_functions=len(archived - inspected), cited_functions=len(cited_functions),
                  archived_files=len(evidence), cited_files=len(cited))
    result = dict(schema_version=1, frozen_schema_version=version, source_sha256=source_sha256,
                  report_contract=export.get('report_contract', 1), load_map=map_record(load_map),
                  load_map_sha256=export.get('load_map_sha256'), modules=modules, evidence=evidence, counts=counts)
    if 'inventory_asm_version' in export:
        result['inventory_asm_version'] = export['inventory_asm_version']
    if 'static_data_version' in export:
        result['static_data_version'] = export['static_data_version']
    if 'static_inventory' in export:
        require(export['static_inventory'] is True, 'invalid static inventory marker')
        result['static_inventory'] = True
    return result


def stage_provenance(root, export, source_sha256, evidence_dir, *, artifacts=None):
    """The renderer has already populated evidence/ with exactly the reviewed citations."""
    cited = {p.name for p in (root / 'evidence').iterdir()}
    (root / 'catalog').mkdir()
    snapshot = export if export is not None else {'modules': {}, 'evidence': {}}
    layout = confirmed_map(export) if export is not None else None
    require(snapshot.get('source_sha256', source_sha256) == source_sha256, 'export input mismatch')
    manifest = projection(snapshot, source_sha256, layout, cited, snapshot.get('schema_version'))
    if artifacts:
        manifest['artifact_coverage_version'] = 2
        manifest['artifacts'] = artifacts
    for name in manifest['evidence'].keys() - cited:
        shutil.copyfile(frozen_file(evidence_dir, name), root / 'catalog' / name)
    for mid, module in snapshot['modules'].items():
        if 'static_data' in module:
            write_static_data(root, mid, module)
    write_json(root / 'provenance.json', manifest)


def frozen_file(folder, name):
    require(FILE.fullmatch(name), 'invalid frozen evidence filename: ' + name)
    path = Path(folder) / name
    require(not path.parent.is_symlink() and not path.is_symlink() and path.is_file(),
            'missing or unsafe frozen evidence: ' + name)
    return path


def intervals(spans):
    """Merge touching spans once. Return a searchable list of starts and exclusive ends."""
    starts, ends = [], []
    for lo, hi in sorted(spans):
        require(type(lo) is int and type(hi) is int and 0 <= lo < hi, 'invalid address interval')
        if starts and lo <= ends[-1]:
            ends[-1] = max(ends[-1], hi)
        else:
            starts.append(lo)
            ends.append(hi)
    return starts, ends


def contains(index, lo, hi):
    starts, ends = index
    i = bisect_right(starts, lo) - 1
    return i >= 0 and lo < hi <= ends[i]


def number(value):
    return type(value) is int and value >= 0


def verify_geometry(module, layout=None):
    size = module['size']
    require(number(size) and HASH.fullmatch(module['sha256']), 'invalid module identity')
    require(number(module['base']) and module['endian'] in ('little', 'big'), 'invalid module geometry')
    regions = intervals((r['start'], r['end']) for r in module['regions'])
    primary = module.get('static_data', {}).get('address_space')
    initialized = intervals((r['start'], r['end']) for r in module['regions'] if r.get('initialized', True)
                            and (primary is None or r.get('space') == primary))
    if layout is not None:
        require(layout['language'] == module['language'] and layout['isa_mode'] in ('default', 'arm', 'thumb'),
                'load map language or ISA mode')
        for r in layout['regions']:
            off, length, va, memory = (r[k] for k in ('file_offset', 'file_size', 'va', 'memory_size'))
            require(all(number(n) for n in (off, length, va, memory)) and length <= memory and memory > 0
                    and off + length <= size and re.fullmatch(r'r?w?x?', r['permissions']), 'invalid load segment')
        require(all(number(pc) and any(r['va'] <= pc < r['va'] + r['memory_size'] for r in layout['regions'])
                    for pc in layout['entry_points']), 'load map entry outside segment')
        require(all(a in {str(e) for e in layout['entry_points']} and mode in ('arm', 'thumb')
                    for a, mode in layout.get('entry_modes', {}).items()), 'invalid per-entry mode')
    for r in module['backed']:
        lo, hi, off = r['start'], r['end'], r['file_offset']
        require(number(lo) and number(hi) and number(off) and lo < hi and off + hi - lo <= size,
                'backing range outside binary')
        require(HASH.fullmatch(r['sha256']) and contains(initialized, lo, hi), 'backing outside Ghidra map')
        if layout is not None:
            require(any(s['va'] <= lo < hi <= s['va'] + s['file_size']
                        and s['file_offset'] + lo - s['va'] == off for s in layout['regions']),
                    'backing differs from confirmed load map')
    previous_end = previous_delta = None
    for r in sorted(module['backed'], key=lambda row: row['start']):
        delta = r['file_offset'] - r['start']
        if previous_end is not None and r['start'] < previous_end:
            require(delta == previous_delta, 'ambiguous source backing')
        previous_end = max(previous_end or 0, r['end'])
        previous_delta = delta
    backed = intervals((r['start'], r['end']) for r in module['backed'])
    gaps = module.get('inventory_asm_gaps', {})
    require(isinstance(gaps, dict) and gaps.keys() <= module['functions'].keys()
            and all(isinstance(s, str) and s for s in gaps.values()), 'invalid inventory ASM gaps')
    for entry, f in module['functions'].items():
        require(ENTRY.fullmatch(entry) and isinstance(f['name'], str) and f['name'], 'invalid function identity')
        address = int(entry, 16)
        ranges = intervals(f['ranges'])
        require(not f['ranges'] or contains(ranges, address, address + 1), 'entry outside function body: ' + entry)
        require(all(contains(regions, lo, hi) for lo, hi in f['ranges']), 'function body outside Ghidra map')
        require(not f['ranges'] or entry in gaps or contains(backed, address, address + 1),
                'function not file-backed: ' + entry)
        require(isinstance(f.get('aliases', []), list) and all(isinstance(a, str) for a in f.get('aliases', [])),
                'invalid function aliases')


def verify_metadata(manifest):
    version = manifest['frozen_schema_version']
    require(version is None or type(version) is int and version in (1, 2), 'unsupported frozen schema')
    require(HASH.fullmatch(manifest['source_sha256']), 'invalid input hash')
    require(type(manifest['report_contract']) is int and manifest['report_contract'] in (1, 2), 'unknown report contract')
    if version is None:
        require(not manifest['modules'] and not manifest['evidence'], 'blocked dossier contains frozen code')
    if 'static_data_version' in manifest:
        require(type(manifest['static_data_version']) is int and manifest['static_data_version'] == 1
                and version is not None, 'unsupported static data version')
    layout = manifest['load_map']
    if version == 2:
        require(isinstance(layout, dict) and layout.keys() == manifest['modules'].keys()
                and HASH.fullmatch(manifest['load_map_sha256']), 'confirmed load map/module identity')
    else:
        require(layout is None and manifest['load_map_sha256'] is None, 'unexpected load map')
    for mid, m in manifest['modules'].items():
        require(MODULE.fullmatch(mid), 'invalid frozen module name')
        require(('static_data_version' in manifest) == ('static_data' in m), 'incomplete static data inventory')
        verify_geometry(m, layout[mid] if layout is not None else None)
        if layout and 'peer' in layout[mid]:
            from ..analysis.linked_calls import verify_peer
            verify_peer(manifest, mid)
        owners = intervals(span for f in m['functions'].values() for span in f['ranges'])
        for r in m['references']:
            require(all(number(r[k]) for k in ('from', 'to')) and number(r.get('via', 0))
                    and contains(owners, r['from'], r['from'] + 1), 'reference source has no function owner')
        for d in m['data_objects']:
            require(number(d['start']) and number(d['end']) and d['start'] < d['end'], 'invalid data object')
    for name, info in manifest['evidence'].items():
        require(HASH.fullmatch(info['sha256']) and number(info['lines']) and info['lines'] > 0,
                'invalid frozen evidence metadata')
        if 'decompiled' in info:
            require(name.endswith('.c') and type(info['decompiled']) is bool, 'invalid decompiler status')
        if 'inspection' in info:
            require(info['inspection'] == 'inventory' and (name.endswith('.asm') or
                    info.get('decompiled') is True and name[:-2]+'.asm' in manifest['evidence']),
                    'invalid inventory listing')


def validate_provenance(root, manifest, trusted, source_sha256, blocked):
    """Rebuild the allowlisted projection. An embedded record never supplies a local path."""
    cited = {p.name for p in (root / 'evidence').glob('*')}
    snapshot = trusted if trusted is not None else manifest
    if trusted is not None:
        layout, version = confirmed_map(trusted), trusted['schema_version']
    else:
        layout, version = manifest['load_map'], manifest['frozen_schema_version']
    require(blocked == (version is None), 'dossier status differs from frozen provenance')
    require(snapshot['source_sha256'] == source_sha256, 'export input differs from dossier')
    expected = projection(snapshot, source_sha256, layout, cited, version)
    if 'artifacts' in manifest:
        from .artifacts import verify_records
        verify_records(manifest['artifacts'], manifest['modules'], source_sha256)
        expected['artifacts'] = manifest['artifacts']
    if 'artifact_coverage_version' in manifest:
        coverage_version = manifest['artifact_coverage_version']
        require(type(coverage_version) is int and coverage_version in (1, 2) and 'artifacts' in manifest,
                'artifact coverage version')
        expected['artifact_coverage_version'] = coverage_version
    require(canonical(expected) == canonical(manifest), 'provenance differs from frozen metadata or archive counts')
    verify_metadata(manifest)
    sidecars = {f'{mid}_data.bin' for mid, m in manifest['modules'].items() if m.get('static_data', {}).get('size')}
    packed = read_catalog(root)
    expected_names = manifest['evidence'].keys() - cited
    if packed is not None:
        require(packed.keys() == expected_names, 'compressed catalog differs from frozen archive')
        expected_names = {Path(PACK).name}
    require({p.name for p in (root / 'catalog').glob('*')} == expected_names | sidecars,
            'uncited catalog files differ from frozen archive')
    return packed


def module_bytes(mid, module, binaries, full_check):
    binary = Path(binaries[mid] if mid in binaries else module['binary'])
    require(binary.is_file(), 'binary unavailable: ' + mid + '; supply --binary module=path')
    data = binary.read_bytes()
    if full_check:
        require(len(data) == module['size'] and digest(data) == module['sha256'], 'binary identity mismatch: ' + mid)
        for r in module['backed']:
            off, length = r['file_offset'], r['end'] - r['start']
            require(digest(memoryview(data)[off:off + length]) == r['sha256'], 'backing bytes mismatch')
    return data


def verify_file(path, info, module, data, missing_refs, content=None):
    if content is None:
        content = path.read_bytes()
    require(digest(content) == info['sha256'], 'evidence differs from frozen Ghidra export: ' + path.name)
    lines = content.decode('utf-8').splitlines()
    require(len(lines) == info['lines'] and lines, 'evidence line count')
    match = FILE.fullmatch(path.name)
    require(match and (info['module'], info['address']) == (match[1], '0x' + match[2]), 'evidence owner mismatch')
    f = module['functions'][info['address']]
    require(lines[0] == f"// module: {info['module']}; entry: {info['address']}; function: {f['name']}",
            'evidence header/owner mismatch: ' + path.name)
    if path.suffix == '.c':
        return 0
    body = intervals(f['ranges'])
    previous_end = 0
    for line in lines[1:]:
        ins = INSTRUCTION.fullmatch(line)
        require(ins is not None, 'bad ASM line: ' + path.name)
        pc, raw = int(ins[1], 16), bytes.fromhex(ins[2])
        end = pc + len(raw)
        require(pc >= previous_end and contains(body, pc, end), 'ASM outside function body or out of order')
        previous_end = end
        backing = next((r for r in module['backed'] if r['start'] <= pc and end <= r['end']), None)
        require(backing is not None, 'ASM outside source backing')
        if data is not None:
            off = backing['file_offset'] + pc - backing['start']
            require(data[off:off + len(raw)] == raw, 'ASM bytes differ from binary: ' + path.name)
        missing_refs.discard(pc)
    return len(lines) - 1


def verify_archive(root, export, trusted, binaries, cited, portable, full_check, packed=None):
    """Verify every archived file, retaining at most one module binary at a time."""
    names = export['evidence'] if portable else cited
    by_module = {mid: [] for mid in export['modules']}
    hashes = {}
    count = 0
    for name in names:
        info = export['evidence'].get(name)
        require(FILE.fullmatch(name) and info is not None, 'invalid or missing frozen evidence: ' + name)
        require(info['module'] in by_module, 'evidence refers to absent module')
        by_module[info['module']].append(name)
    for mid, files in by_module.items():
        module = export['modules'][mid]
        data = None
        if trusted is not None and (full_check or files):
            data = module_bytes(mid, trusted['modules'][mid], binaries or {}, full_check)
        if 'data_windows' in module:
            validate_data_windows(module, data)
        if 'static_data' in module and (portable or full_check):
            path = verify_static_data(mid, module, data, root if portable else None)
            if path and portable:
                hashes[path] = module['static_data']['sha256']
        missing_refs = set()
        if portable:
            bodies = intervals(span for name in files if name.endswith('.asm')
                               for span in module['functions'][export['evidence'][name]['address']]['ranges'])
            missing_refs = {r['from'] for r in module['references'] if contains(bodies, r['from'], r['from'] + 1)}
        for name in files:
            info = export['evidence'][name]
            directory = 'evidence' if name in cited else 'catalog'
            path = root / directory / name
            if packed is not None and directory == 'catalog':
                count += verify_file(path, info, module, data, missing_refs, packed[name].encode('utf-8'))
            else:
                count += verify_file(path, info, module, data, missing_refs)
                hashes[f'{directory}/{name}'] = info['sha256']
        require(not missing_refs, 'reference source missing from archived ASM: ' + mid)
    return count, hashes
