"""Deterministic output contract, evidence integrity, anchors, functions and address backing."""
import argparse
import json
import re
from pathlib import Path
import yaml
from .common import RESOURCES, SUBSYSTEMS, canonical, contained, read_json
from .analysis.inventory_archive import validate_data_windows, verify_static_data
from .model import constant, require, SIZES
from .dossier.evidence import check_ref
from .dossier.portable import confirmed_map, module_bytes, validate_provenance, verify_archive, verify_geometry
from .dossier.pseudocode import logic_issues, notes

HEX = re.compile(r'(?<![A-Za-z0-9_])(?:(m\d+):)?0x([0-9a-fA-F]+)\b')
LINK = re.compile(r'(?P<path>(?:\.\./)?evidence/[^\s)\]<>;,]+)')
BANNED = ['В данном файле описан', 'Следует отметить', 'Важно отметить', 'Таким образом,', 'играет ключевую роль']


class UniqueLoader(yaml.SafeLoader):
    pass


def mapping(loader, node, deep=False):
    out = {}
    for key, value in node.value:
        k = loader.construct_object(key, deep=deep)
        if k in out:
            raise ValueError('duplicate YAML key: ' + str(k))
        out[k] = loader.construct_object(value, deep=deep)
    return out

UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)


def exists(export, module, address):
    candidates = [module] if module else list(export.get('modules', {}))
    hits = []
    for mid in candidates:
        m = export.get('modules', {}).get(mid)
        if not m: continue
        primary = m.get('static_data', {}).get('address_space')
        if any(r['start'] <= address < r['end'] and (primary is None or r.get('space') == primary)
               for r in m['regions']):
            hits.append(mid)
    return hits


def verify_export(export, binaries=None):
    layout = confirmed_map(export)
    for mid, m in export['modules'].items():
        verify_geometry(m, layout[mid] if layout is not None else None)
        data = module_bytes(mid, m, binaries or {}, full_check=True)
        if 'data_windows' in m:
            validate_data_windows(m, data)
        if 'static_data' in m:
            verify_static_data(mid, m, data)
    return True


def data_target_matches(module, target, address):
    if target == address:
        return True
    space = module.get('static_data', {}).get('address_space')
    owners = [d for d in module.get('data_objects', []) if d['start'] <= address < d['end']
              and (space is None or d.get('space') == space)]
    if owners:
        owner = min(owners, key=lambda d: d['end'] - d['start'])
        if owner['start'] <= target <= address: return True
    return any(r['start'] == target and target <= address < r['end']
               for r in module['regions'] if r.get('initialized', False) and
               (space is None or r.get('space') == space))


def verify_structs(text):
    """The renderer emits a restricted, packed fixed-width C layout; validate it without a compiler."""
    structs = re.findall(r'typedef struct \{(.*?)\}\s+([A-Za-z_][A-Za-z_0-9]*);', text, re.S)
    names = set()
    if structs:
        require('#pragma pack(push, 1)' in text and '#pragma pack(pop)' in text, 'packed layout required')
    for body, name in structs:
        require(name not in names, 'duplicate struct'); names.add(name)
        off = 0; fields = set()
        for line in body.splitlines():
            code = line.split('//', 1)[0].strip()
            if not code:
                continue
            field = re.fullmatch(r'(u?int(?:8|16|32|64)_t)\s+([A-Za-z_][A-Za-z_0-9]*)(?:\[([1-9][0-9]*)\])?;', code)
            require(field is not None, 'unsupported or invalid C field: ' + code)
            typ, fname, count = field[1], field[2], int(field[3] or 1)
            require(fname not in fields, 'duplicate struct field'); fields.add(fname)
            if fname.startswith('unk_0x'):
                require(typ == 'uint8_t' and int(fname[6:], 16) == off, 'unknown field offset mismatch')
            else:
                require('evidence/' in line, 'named field without proof')
            assertion = f'_Static_assert(offsetof({name}, {fname}) == {off}, "offset");'
            require(assertion in text, 'missing or incorrect offset assertion')
            off += SIZES[typ] * count
        require(f'_Static_assert(sizeof({name}) == {off}, "size");' in text, 'missing or incorrect size assertion')
    remaining = re.sub(r'typedef struct \{.*?\}\s+[A-Za-z_][A-Za-z_0-9]*;', '', text, flags=re.S)
    remaining = re.sub(r'//[^\n]*', '', remaining)
    remaining = re.sub(r'^\s*#(?:pragma|include)[^\n]*', '', remaining, flags=re.M)
    remaining = re.sub(r'_Static_assert\([^;]*;', '', remaining)
    require(not remaining.strip(), 'unexpected C outside struct declarations')


def _check_proof_rows(text, export):
    asm_rows = 0
    for row in text.splitlines():
        if not row.startswith('|'):
            continue
        refs = [m['path'].rstrip('`"\'').split('evidence/', 1)[1] for m in LINK.finditer(row)]
        if not refs:
            continue
        at = re.search(r'`(m\d+):(0x[0-9a-fA-F]+)`\s+`([^`]+)`', row)
        require(at is not None, 'proof row needs module:address and function')
        m = export['modules'].get(at[1], {})
        a = int(at[2], 0)
        owners = set()
        has_asm = False
        for ref in refs:
            name = check_ref(ref, export)
            e = export['evidence'][name]
            require(e['module'] == at[1], 'proof evidence belongs to another module')
            owners.add(e['address'])
            f = m.get('functions', {}).get(e['address'])
            require(f and f['name'] == at[3] and any(lo <= a < hi for lo, hi in f['ranges']),
                    'proof function/address mismatch')
            if name.endswith('.asm'):
                has_asm = True
        require(len(owners) == 1, 'proof evidence belongs to another function')
        if has_asm:
            asm_rows += 1
    return asm_rows


def _check_logic(text, export, types, evidence_dir):
    if export.get('report_contract', 1) < 2:
        return
    logic = text.split(' Логика\n', 1)[1].split(' Пруфы\n', 1)[0]
    block = re.search(r'^```c\n(.*?)^```$', logic, re.M | re.S)
    require(block is not None, 'C block missing under Логика')
    refs = {m['path'].split('evidence/', 1)[1] for line in text.split(' Пруфы\n', 1)[1].splitlines()
            if line.startswith('|') for m in LINK.finditer(line) if '.asm#' in m['path']}
    code = block[1]
    errors = logic_issues(code, refs, types, evidence_dir)
    require(not errors, ' '.join(errors))
    targets = {m['path'].split('evidence/', 1)[1] for m in LINK.finditer(logic[:block.start()])}
    require(all(note['ref'] in targets for note in notes(code)), 'missing clickable callee ASM link')


def _validate_other_md(text, export, types=(), evidence_dir=None):
    top = re.match(r'^\*\*Статус:\*\* (verified|inferred|hypothesis|not_found|hardware_asic)\b', text)
    require(top is not None, 'other.md status missing')
    sections = re.split(r'^## ', text, flags=re.M)[1:]
    require(bool(sections), 'other.md missing sections')
    if len(sections) == 1 and sections[0].startswith('Находки'):
        require(top[1] in {'not_found', 'hypothesis', 'hardware_asic'}, 'other.md empty findings cannot be verified/inferred')
        return
    require(top[1] != 'not_found', 'other.md not_found cannot contain findings')
    section_statuses = []
    for sec in sections:
        st = re.search(r'^\*\*Категория:\*\* [A-Za-z0-9_]+ \| \*\*Статус:\*\* (verified|inferred|hypothesis|hardware_asic)\b', sec, re.M)
        require(st is not None, 'other.md finding status missing')
        section_statuses.append(st[1])
        require(re.findall(r'^### (.+)$', sec, re.M) == ['Суть', 'Логика', 'Пруфы'], 'other.md finding heading/order mismatch')
        require(len(re.findall(r'^```c$', sec, re.M)) == 1 and len(re.findall(r'^```$', sec, re.M)) == 1,
                'one C block required per finding in other.md')
        _check_logic(sec, export, types, evidence_dir)
        summary = sec.split('### Суть')[1].split('### Логика')[0]
        n = len(re.findall(r'^- ', summary, re.M))
        require(2 <= n <= 7, 'other.md finding bullet count')
        proofs_part = sec.split('### Пруфы', 1)[1]
        asm_rows = _check_proof_rows(proofs_part, export)
        if st[1] in {'verified', 'inferred', 'hardware_asic'}:
            require(asm_rows >= 1, 'unsupported finding in other.md: ' + sec.splitlines()[0])
    rank = {'hypothesis': 0, 'inferred': 1, 'hardware_asic': 1, 'verified': 2}
    require(rank[top[1]] <= min(rank[s] for s in section_statuses), 'other.md aggregate status exceeds finding status')
    require(top[1] != 'hardware_asic' or all(s == 'hardware_asic' for s in section_statuses),
            'other.md hardware_asic requires hardware findings')


def _inventory_only(root, manifest):
    """Keep automatic listings separate from authored sections, constants and proofs."""
    from .dossier.render import struct_header
    require(manifest['modules'] and manifest.get('inventory_asm_version') and manifest['evidence']
            and all(info.get('inspection') == 'inventory' and info['directory'] == 'catalog'
                    for info in manifest['evidence'].values()), 'static inventory requires automatic listings only')
    require(not (root/'mechanisms.json').exists(), 'static inventory contains mechanisms')
    templates = RESOURCES/'templates'
    empty = (templates/'subsystem.md').read_bytes()
    require((root/'other.md').read_bytes() == (templates/'other.md').read_bytes()
            and all((root/'subsystems'/f'{name}.md').read_bytes() == empty for name in SUBSYSTEMS),
            'static inventory contains a semantic section')
    require((root/'structs.h').read_text(encoding='utf-8') == struct_header([]),
            'static inventory contains structures')
    require(yaml.load((root/'constants.yaml').read_text(encoding='utf-8'), Loader=UniqueLoader)
            == {'schema_version': 1, 'constants': []}, 'static inventory contains constants')


def validate(folder, export=None, binaries=None, *, check_export=True):
    require(not Path(folder).is_symlink(), 'symlinks forbidden: ' + str(folder))
    root = Path(folder).resolve()
    trusted = export
    base_expected = {'README.md', 'structs.h', 'constants.yaml', 'unknowns.md', 'subsystems', 'evidence'}
    require(root.is_dir(), 'output directory missing')
    actual_top = {p.name for p in root.iterdir()}
    if actual_top == {'README.md', 'replay', 'simulator.json'} and trusted is None and not binaries:
        from .simulation.replay_bundle import validate_replay_only
        return validate_replay_only(root)
    portable = 'provenance.json' in actual_top
    directories = {'subsystems', 'evidence'}
    if portable:
        # Git and several archive writers omit empty directories. The two
        # file sets must still match the manifest and all citations below.
        base_expected.remove('evidence')
        base_expected.update({'provenance.json', 'simulator.json', 'other.md'})
        directories.add('catalog')
    optional = {'mechanisms.json', 'catalog', 'evidence'} if portable else {'simulator.json', 'other.md', 'mechanisms.json'}
    if portable and 'replay' in actual_top:
        optional.add('replay')
        directories.add('replay')
    if portable:
        optional.update({'experiments.json', 'reading.json'})
        if 'experiments.json' in actual_top:
            optional.add('traces.json')
    require(base_expected <= actual_top <= base_expected | optional, 'top-level structure mismatch')
    for p in root.rglob('*'):
        require(not p.is_symlink(), 'symlinks forbidden: ' + str(p))
        require(p.is_dir() if p.parent == root and p.name in directories else p.is_file(),
                'unexpected directory or special file: ' + str(p))
    require({p.name for p in (root / 'subsystems').iterdir()} == {s + '.md' for s in SUBSYSTEMS}, 'subsystem files mismatch')
    docs = [*root.glob('*.md'), root / 'structs.h', root / 'constants.yaml', *(root / 'subsystems').iterdir()]
    readme = (root / 'README.md').read_text(encoding='utf-8')
    require(('experiments.json' in actual_top) == ('[experiments.json](experiments.json)' in readme),
            'README experiments link mismatch')
    require(('traces.json' in actual_top) == ('[traces.json](traces.json)' in readme),
            'README traces link mismatch')
    require(('mechanisms.json' in actual_top) == ('[mechanisms.json](mechanisms.json)' in readme),
            'README mechanism file mismatch')
    statuses = re.findall(r'^\*\*Статус:\*\* (.+)$', readme, re.M)
    require(len(statuses) == 1, 'dossier status missing or ambiguous')
    blocked = statuses[0].startswith('BLOCKED: ')
    require(blocked or statuses[0] in ('PARTIAL', 'COMPLETE', 'STATIC_ONLY'), 'invalid dossier status')
    static = statuses[0] == 'STATIC_ONLY'
    require(portable or not static, 'static inventory requires portable provenance')
    source = re.search(r'^\| SHA-256 \| `([a-f0-9]{64})` \|$', readme, re.M)
    require(source, 'dossier input hash missing')
    require(trusted is not None or not binaries, '--binary requires a trusted --export')
    packed = None
    if portable:
        manifest = read_json(root / 'provenance.json')
        packed = validate_provenance(root, manifest, trusted, source[1], blocked)
        require(static == (manifest.get('static_inventory') is True), 'inventory mode differs from provenance')
        if static:
            _inventory_only(root, manifest)
        from .simulation.replay_bundle import LINK as replay_link, check_bundle
        require(('replay' in actual_top) == (replay_link in readme), 'README replay link mismatch')
        if 'replay' in actual_top:
            require(not blocked, 'unexpected replay in blocked dossier')
            check_bundle(root, source[1], manifest.get('artifacts', []))
        export = manifest
    elif trusted is None:
        require(blocked, 'legacy non-blocked report needs trusted export')
        export = {'modules': {}, 'evidence': {}}
    elif check_export:
        require(trusted['source_sha256'] == source[1], 'export input differs from dossier')
        layout = confirmed_map(trusted)
        for mid, m in trusted['modules'].items():
            verify_geometry(m, layout[mid] if layout is not None else None)
    types = re.findall(r'^} (\w+);$', (root / 'structs.h').read_text(), re.M)
    sources = {}
    if 'reading.json' in actual_top:
        require(portable and not blocked and not static, 'reading.json requires a reviewed dossier')
        from .dossier.reading import check_pages, source_pages
        sources = source_pages(root)
    cited = set(); checked_addresses = 0
    if 'mechanisms.json' in actual_top:
        from .dossier.mechanisms import validate_mechanisms
        cited.update(validate_mechanisms(root, export, types, sources))
    for p in docs:
        text = sources.get(p.relative_to(root).as_posix())
        if text is None:
            text = p.read_text(encoding='utf-8')
        for phrase in BANNED:
            require(phrase.lower() not in text.lower(), 'style: ' + phrase)
        for match in LINK.finditer(text):
            token = match['path'].rstrip('`"\'')
            rel = token.split('#', 1)[0]
            target = contained(root, str((p.parent / rel).relative_to(root)))
            require(target.parent == root / 'evidence' and target.is_file(), 'broken evidence link: ' + token)
            check_ref(target.name + ('#' + token.split('#', 1)[1] if '#' in token else ''), export)
            cited.add(target.name)
        stripped = re.sub(r'\b(?:literal|offset)\(0x[0-9a-fA-F]+\)', '', text)
        if p.parent.name == 'subsystems' or p.name == 'other.md':
            stripped = re.sub(r'^```c\s*\n.*?^```\s*$',
                              lambda block: ' '.join(m[0] for m in HEX.finditer(block[0]) if m[1]),
                              stripped, flags=re.M | re.S)
        for match in HEX.finditer(stripped if p.name != 'constants.yaml' else ''):
            module, a = match[1], int(match[2], 16)
            hits = exists(export, module, a)
            require(len(hits) == 1, f'{p.name}: absent or ambiguous address {match[0]}')
            checked_addresses += 1
        if p.parent.name == 'subsystems':
            status = re.match(r'^\*\*Статус:\*\* (verified|inferred|hypothesis|not_found|hardware_asic)\b', text)
            require(status is not None, 'subsystem status missing: ' + p.name)
            require(re.findall(r'^## (.+)$', text, re.M) == ['Суть', 'Логика', 'Пруфы'], 'subsystem heading/order mismatch')
            require(len(re.findall(r'^```c$', text, re.M)) == 1 and len(re.findall(r'^```$', text, re.M)) == 1, 'one C block required')
            _check_logic(text, export, types, root / 'evidence')
            summary = text.split('## Суть')[1].split('## Логика')[0]
            n = len(re.findall(r'^- ', summary, re.M))
            asm_rows = _check_proof_rows(text.split('## Пруфы')[1], export)
            minimum = 1 if status[1] == 'hypothesis' and asm_rows else 3
            require(minimum <= n <= 7 if status[1] not in {'not_found', 'hardware_asic'} else n <= 3, 'summary bullet count')
            if status[1] in {'verified', 'inferred'}:
                require('evidence/' in text, 'unsupported subsystem conclusion')
        elif p.name == 'other.md':
            _validate_other_md(text, export, types, root / 'evidence')
    if sources:
        check_pages(root, types)
    header = (root / 'structs.h').read_text()
    verify_structs(header)
    functions_by_name = {}
    for mid, module_data in export['modules'].items():
        for entry, function in module_data['functions'].items():
            functions_by_name.setdefault(function['name'], []).append((mid, entry))
    for chunk in re.split(r'^// R: ', header, flags=re.M)[1:]:
        roles, _, rest = chunk.partition('\n')
        reader, separator, writer = roles.partition('; W: ')
        require(bool(separator), 'invalid reader/writer declaration')
        notes, struct, _ = rest.partition('typedef struct {')
        proven = {}
        for mid, address, name, refs in re.findall(r'^// (m\d+):(0x[0-9a-fA-F]+) (.+?); (.*)$', notes, re.M):
            functions = export['modules'].get(mid, {}).get('functions', {})
            location = int(address, 16)
            entries = [entry for entry, f in functions.items() if f['name'] == name and
                       any(lo <= location < hi for lo, hi in f['ranges'])]
            require(len(entries) == 1, 'struct proof function/address mismatch')
            for ref in refs.split():
                filename = check_ref(ref.removeprefix('evidence/'), export)
                evidence = export['evidence'][filename]
                require((evidence['module'], evidence['address']) == (mid, entries[0]),
                        'struct proof evidence belongs to another function')
            require('.asm#L' in refs, 'struct proof requires ASM')
            proven.setdefault(name, set()).add((mid, entries[0]))
        for name in (n.strip() for n in (reader + ',' + writer).split(',') if n.strip()):
            qualified = re.fullmatch(r'(m\d+):(0x[0-9a-fA-F]+)', name)
            if qualified:
                functions = export['modules'].get(qualified[1], {}).get('functions', {})
                require(hex(int(qualified[2], 16)) in functions, 'reader/writer is not a function entry: ' + name)
            else:
                matches = proven.get(name) or functions_by_name.get(name, [])
                require(len(matches) == 1, 'reader/writer missing or ambiguous; use module:entry: ' + name)
        require(struct and proven, 'struct proofs missing')
    data = yaml.load((root / 'constants.yaml').read_text(), Loader=UniqueLoader)
    require(isinstance(data, dict) and set(data) == {'schema_version', 'constants'} and type(data['schema_version']) is int and data['schema_version'] == 1, 'constants schema')
    require(isinstance(data['constants'], list), 'constants must be a list')
    names = set()
    for c in data['constants']:
        normalized = dict(c, evidence=[e.removeprefix('evidence/') for e in c['evidence']])
        constant(normalized)
        require(c['name'] not in names, 'duplicate constant')
        names.add(c['name'])
        for field in ('name', 'unit', 'address'):
            for match in HEX.finditer(str(c[field])):
                require(len(exists(export, c['module'], int(match[2], 16))) == 1, 'constant contains invalid address')
        require(len(exists(export, c['module'], int(c['address'], 0))) == 1, 'constant address unavailable')
        for ref in normalized['evidence']:
            e = export['evidence'].get(ref.split('#')[0])
            require(e and e['module'] == c['module'], 'constant evidence module mismatch')
            f = export['modules'][c['module']]['functions'].get(e['address'])
            if c['origin'] == 'data':
                address = int(c['address'], 0); m = export['modules'][c['module']]
                require(any(r['start'] <= address < r['end'] for r in m['backed']), 'constant data not file-backed')
                require(f and any(data_target_matches(m, r['to'], address) and any(lo <= r['from'] < hi for lo, hi in f['ranges']) for r in m.get('references', [])), 'constant data lacks a real reference from its evidence function')
            else:
                require(f and any(lo <= int(c['address'], 0) < hi for lo, hi in f['ranges']), 'constant must cite its defining function')
    actual = {p.name for p in (root / 'evidence').glob('*')}
    require(actual == cited, 'uncited or missing evidence: ' + str(actual ^ cited))
    instructions, hashes = verify_archive(root, export, trusted, binaries, cited, portable, check_export, packed)
    if 'simulator.json' in actual_top:
        from .dossier.handoff import simulator_index
        require(canonical(read_json(root/'simulator.json')) == canonical(simulator_index(root, evidence_hashes=hashes)),
                'simulator handoff differs from published dossier')
    source_backed = trusted is not None and check_export and bool(trusted['modules'])
    mode = ('blocked_dossier' if blocked else 'source_backed' if source_backed else
            'dossier_integrity' if portable else 'report_structure')
    result = dict(ok=True, verification=mode, checked_module_binaries=len(export['modules']) if source_backed else 0,
                  input_hash_checked=False, behavioral_equivalence='not_tested', asm_instructions=instructions,
                  addresses=checked_addresses, evidence_files=len(actual), constants=len(names))
    if portable:
        result['counts'] = manifest['counts']
        if manifest.get('static_data_version') == 1:
            result['static_data_bytes'] = sum(m['static_data']['size'] for m in export['modules'].values())
    return result


def main():
    p = argparse.ArgumentParser(); p.add_argument('folder'); p.add_argument('--export', dest='export_path')
    p.add_argument('--binary', action='append', default=[], metavar='MODULE=PATH')
    a = p.parse_args()
    try:
        binaries = dict(item.split('=', 1) for item in a.binary)
        print(json.dumps(validate(a.folder, read_json(a.export_path) if a.export_path else None, binaries), ensure_ascii=False))
        return 0
    except (ValueError, KeyError, TypeError, OSError, yaml.YAMLError) as e:
        print(json.dumps({'ok': False, 'error': str(e)}, ensure_ascii=False)); return 2

if __name__ == '__main__':
    raise SystemExit(main())
