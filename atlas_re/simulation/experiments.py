"""Bounded state-transition tests using only the verified contents of a published dossier."""
from dataclasses import dataclass, field, replace
import json
from pathlib import Path
import re

from ..common import RESOURCES, canonical, digest
from ..dossier.lookup import Archive, Evidence
from ..model import require
from ..dossier.portable import INSTRUCTION


LANGUAGES = {
    'ARM:LE:32:v7', 'ARM:LE:32:v8', 'ARM:LE:32:Cortex', 'ARCompact:LE:32:default',
    'RISCV:LE:32:default', 'RISCV:LE:64:default',
    'AARCH64:LE:64:v8A', 'AARCH64:BE:64:v8A',
    'MIPS:LE:32:default', 'MIPS:BE:32:default',
}


def _unique(items):
    result = {}
    for key, value in items:
        require(key not in result, 'duplicate experiment field: '+str(key))
        result[key] = value
    return result


def _object(obj, fields, label):
    require(isinstance(obj, dict) and obj.keys() <= set(fields), 'invalid fields in '+label)
    return obj


def number(value):
    if isinstance(value, str) and re.fullmatch(r'0x[0-9a-fA-F]{1,16}|[0-9]{1,20}', value):
        value = int(value, 16 if value.startswith('0x') else 10)
    require(type(value) is int and 0 <= value < 1 << 64, 'expected unsigned decimal or hexadecimal integer')
    return value


def _hex(value):
    require(isinstance(value, str) and re.fullmatch(r'(?:[0-9a-fA-F]{2}){1,4096}', value),
            'expected between 1 and 4096 bytes in hexadecimal')
    return value.lower()


def _mapping(data, parse_key, parse_value, *, limit=64):
    require(isinstance(data, dict) and len(data) <= limit, f'expected a map of up to {limit} entries')
    return _unique((parse_key(k), parse_value(v)) for k, v in data.items())


def _reg(name):
    require(isinstance(name, str) and re.fullmatch('[a-zA-Z][a-zA-Z_0-9]{0,30}', name), 'invalid register name')
    return name


def _state(data, *, register_limit=64):
    return dict(registers=_mapping(data.get('registers', {}), _reg, number, limit=register_limit),
                memory=_mapping(data.get('memory', {}), lambda a: hex(number(a)), _hex))


def _expectations(data, *, register_limit=64):
    _object(data, ('registers', 'memory', 'events'), 'expect')
    result = _state(data, register_limit=register_limit)
    if 'events' in data:
        events = data['events']
        require(isinstance(events, list) and len(events) <= 4096, 'invalid memory event list')
        result['events'] = []
        for e in events:
            require(isinstance(e, dict) and e.keys() == {'op', 'address', 'hex'}
                    and e['op'] in ('read', 'write'), 'invalid memory event')
            result['events'].append(dict(op=e['op'], address=hex(number(e['address'])), hex=_hex(e['hex'])))
    return result


def _cases(spec):
    rows = spec['cases']
    require(isinstance(rows, list) and 1 <= len(rows) <= 64, 'expected 1 to 64 cases')
    defaults = _state(spec)
    watch = spec.get('watch', [])
    require(isinstance(watch, list) and len(watch) <= 64 and len({_reg(k) for k in watch}) == len(watch),
            'expected a list of unique register names in watch')
    result = []
    for case in rows:
        _object(case, ('name', 'registers', 'memory', 'expect'), 'case')
        name = case.get('name')
        require(isinstance(name, str) and 0 < len(name.strip()) <= 128 and name not in {r['name'] for r in result},
                'missing or repeated case name')
        init = {k: defaults[k] | v for k, v in _state(case).items()}
        expected = _expectations(case.get('expect', {}))
        result.append(dict(name=name, inputs=init, expect=expected, watch=watch))
    return result


@dataclass(frozen=True)
class Code:
    module: str
    language: str
    entry: int
    end: int
    raw: bytes
    instructions: dict
    claims: list
    helpers: dict = field(default_factory=dict)
    sources: dict = field(default_factory=dict)


def listing(archive, mid, entry, end):
    """Reject missing instructions, conflicting overlaps and cuts in the middle of an instruction."""
    modules = archive.manifest.get('modules', {})
    require(mid in modules, 'unknown module')
    language = modules[mid]['language']
    require(language in LANGUAGES, 'unsupported experiment language: '+language)
    entry, end = number(entry), number(end)
    require(0 < end-entry <= 4096, 'select a contiguous instruction range of 1..4096 bytes')
    instructions = {}
    claims = {}
    for pos in range(entry, end, 256):
        lookup = archive.lookup(mid, pos, min(256, end-pos))
        for claim in lookup['mechanisms_citing_these_functions']:
            claims[claim['id']] = claim
        for part in lookup['fragments']:
            if part['origin'] != 'instruction':
                continue
            row = INSTRUCTION.fullmatch(part['instruction'])
            addr, value = int(row[1], 16), row[2]
            require(addr not in instructions or instructions[addr]['hex'] == value, 'inconsistent ASM at '+hex(addr))
            instructions[addr] = dict(hex=value, ref=part['ref'], instruction=part['instruction'])
    raw = bytearray()
    for addr, row in sorted(instructions.items()):
        require(addr == entry+len(raw), 'instruction gap or overlap at '+hex(entry+len(raw)))
        raw.extend(bytes.fromhex(row['hex']))
    require(entry+len(raw) == end, 'end is outside ASM or splits an instruction')
    return Code(mid, language, entry, end, bytes(raw), instructions, list(claims.values()))


def template(folder, module, entry, end, helpers=(), tables=()):
    archive = Archive(folder)
    code = listing(archive, module, entry, end)
    sha = archive.manifest['modules'][module]['sha256']
    mode = 'default'
    registers = {}
    if code.language.startswith('ARM:'):
        registers = dict(NG=0, ZR=0, CY=0, OV=0)
        if (archive.manifest.get('load_map', {}).get(module, {}).get('isa_mode') == 'thumb'
                or any(len(r['hex']) == 4 for r in code.instructions.values())):
            mode = 'thumb'
    spec = dict(schema_version=1, source_sha256=archive.manifest['source_sha256'], module_sha256=sha,
                code_sha256=digest(code.raw), entry=hex(code.entry), end=hex(code.end), isa_mode=mode,
                max_steps=256, registers=registers, memory={}, tables={}, watch=[],
                cases=[dict(name='first', registers={}, memory={}, expect={})])
    if sum(m['sha256'] == sha for m in archive.manifest['modules'].values()) > 1:
        spec['module'] = module
    def owner(mid):
        banks = archive.manifest['modules']
        require(mid in banks, 'unknown module: '+mid)
        bank = banks[mid]['sha256']
        pin = dict(module_sha256=bank)
        if sum(m['sha256'] == bank for m in banks.values()) > 1:
            pin['module'] = mid
        return pin

    def coordinate(start):
        if isinstance(start, str) and ':' in start:
            return start.split(':', 1)
        return module, start

    if helpers:
        spec['helpers'] = []
        for start, stop in helpers:
            mid, start = coordinate(start)
            sub = listing(archive, mid, start, stop)
            row = dict(entry=hex(sub.entry), end=hex(sub.end), code_sha256=digest(sub.raw))
            if mid != module:
                row.update(owner(mid))
            spec['helpers'].append(row)
    external = {}
    for location, length in tables:
        mid, start = coordinate(location)
        target = spec['tables'] if mid == module else external.setdefault(mid, {})
        address = hex(number(start))
        require(address not in target, 'duplicate table address')
        target[address] = number(length)
    if external:
        spec['table_sources'] = [dict(owner(mid), tables=rows) for mid, rows in external.items()]
    if helpers or tables:
        _plan(archive, spec)
    return spec


def _validate_memory(regions, limit):
    cursor = total = 0
    for start, data in sorted(regions):
        require(cursor <= start and start+len(data) <= limit, 'memory ranges overlap or exceed address space at '+hex(start))
        cursor = start+len(data)
        total += len(data)
    require(total <= 65536, 'too many bytes in experiment')


def _read_file(path):
    require(not path.is_symlink() and path.is_file() and path.stat().st_size <= 1 << 20,
            'expected a local JSON test file of at most 1 MiB')
    try:
        value = json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=_unique)
    except RecursionError:
        raise ValueError('experiment JSON too deeply nested') from None
    if isinstance(value, dict) and 'experiments' in value:
        require(value.keys() == {'schema_version', 'experiments'} and type(value['schema_version']) is int
                and value['schema_version'] == 1 and isinstance(value['experiments'], list)
                and value['experiments'], 'invalid experiment collection')
        return value['experiments']
    return [value]


def read_specs(path):
    path = Path(path)
    require(not path.is_symlink(), 'expected an experiment file or directory')
    files = sorted(path.glob('*.json')) if path.is_dir() else [path]
    require(1 <= len(files) <= 16, 'expected 1..16 JSON experiment files')
    specs = []
    for file in files:
        specs.extend(_read_file(file))
    require(1 <= len(specs) <= 16 and len(_bundle(specs)) <= 1 << 20,
            'expected at most 16 experiments and 1 MiB in total')
    fields = {'schema_version', 'source_sha256', 'module_sha256', 'code_sha256', 'entry', 'end', 'cases'}
    total = 0
    for spec in specs:
        _object(spec, fields | {'module', 'registers', 'memory', 'tables', 'table_sources', 'watch',
                                'helpers', 'max_steps', 'isa_mode'},
                'experiment')
        require(fields <= spec.keys() and type(spec['schema_version']) is int and spec['schema_version'] == 1,
                'expected version 1 with all experiment identities and boundaries')
        for key in ('source_sha256', 'module_sha256', 'code_sha256'):
            require(isinstance(spec[key], str) and re.fullmatch('[a-f0-9]{64}', spec[key]), 'invalid '+key)
        if 'module' in spec:
            require(isinstance(spec['module'], str) and re.fullmatch('m[0-9]+', spec['module']), 'invalid module')
        steps = spec.get('max_steps', 256)
        require(type(steps) is int and 1 <= steps <= 1024, 'expected 1 to 1024 steps per case')
        total += len(_cases(spec))
    require(total <= 128 and len({digest(canonical(s)) for s in specs}) == len(specs),
            'duplicate experiment or more than 128 cases')
    return specs


def _bundle(specs):
    try:
        return canonical(dict(schema_version=1, experiments=specs))+b'\n'
    except RecursionError:
        raise ValueError('experiment JSON too deeply nested') from None


def registered(source_sha256):
    require(re.fullmatch('[a-f0-9]{64}', source_sha256), 'invalid experiment source SHA-256')
    directory = RESOURCES/'experiments'/source_sha256
    if not directory.is_dir():
        return []
    specs = read_specs(directory)
    require(all(spec['source_sha256'] == source_sha256 for spec in specs), 'misplaced experiment file')
    return specs


def _module(spec, manifest):
    require(manifest.get('source_sha256') == spec['source_sha256'], 'experiment source SHA-256 mismatch')
    modules = [mid for mid, bank in manifest.get('modules', {}).items()
               if spec['module_sha256'] == bank['sha256'] and spec.get('module', mid) == mid]
    require(len(modules) == 1, 'experiment module missing or ambiguous')
    return modules[0]


def _tables(spec):
    result = _mapping(spec.get('tables', {}), number, number)
    require(all(1 <= count <= 256 for count in result.values()), 'table length must be 1..256')
    return result


def _helpers(spec, mid, manifest):
    """Resolve banks by digest. A module number only disambiguates identical copies."""
    spans = spec.get('helpers', [])
    require(isinstance(spans, list) and len(spans) <= 16, 'expected at most 16 helper ranges')
    required = {'entry', 'end', 'code_sha256'}
    for row in spans:
        _object(row, required | {'module_sha256', 'module', 'tables'}, 'helper')
        require(required <= row.keys(), 'missing helper fields')
        require('module' not in row or 'module_sha256' in row, 'helper module requires SHA-256')
        target = mid
        if 'module_sha256' in row:
            target = _module(dict(row, source_sha256=spec['source_sha256']), manifest)
        yield target, row


def _table_sources(spec, mid, manifest):
    """Include only selected resident data, without granting executable ranges."""
    rows = spec.get('table_sources', [])
    require(isinstance(rows, list) and len(rows) <= 16, 'expected at most 16 table sources')
    seen = {mid}
    for row in rows:
        _object(row, ('module_sha256', 'module', 'tables'), 'table source')
        require('module_sha256' in row and _tables(row), 'expected a module SHA-256 and tables')
        target = _module(dict(row, source_sha256=spec['source_sha256']), manifest)
        require(target not in seen, 'duplicate table source')
        seen.add(target)
        yield target, row


def _include_helpers(archive, code, spans):
    """Keep control flow inside the exact union of the selected ASM listings."""
    helpers = {}
    sources = {}
    banks = archive.manifest['modules']
    selected = {code.module}
    instructions = dict(code.instructions)
    claims = {r['id']: r for r in code.claims}
    for mid, row in spans:
        if mid not in selected:
            require(banks[mid]['language'] == code.language, 'helper ISA differs from the main program')
            require(all(a['end'] <= b['start'] or b['end'] <= a['start']
                        for other in selected for a in banks[mid]['regions'] for b in banks[other]['regions']),
                    'cannot combine overlapping program maps in one experiment')
            selected.add(mid)
        sub = listing(archive, mid, row['entry'], row['end'])
        require(row['code_sha256'] == digest(sub.raw), 'helper instruction SHA-256 mismatch')
        require(sub.entry not in helpers and not sub.entry <= code.end < sub.end, 'duplicate helper or ambiguous stop')
        helpers[sub.entry] = sub.raw
        sources[sub.entry] = mid
        instructions.update(sub.instructions)
        claims.update((r['id'], r) for r in sub.claims)
    return replace(code, helpers=helpers, sources=sources, instructions=instructions, claims=list(claims.values()))


def _table_requests(mid, spec, helpers):
    seen = set()
    for owner, row in [(mid, spec), *helpers]:
        for at, size in _tables(row).items():
            require(at not in seen and len(seen) < 64, 'duplicate table address or more than 64 tables')
            seen.add(at)
            yield owner, at, size


def read_tables(specs, triage, meta, read_memory, *, expected=None):
    """Ask the live worker to preserve the same file-backed bytes as an analyst's read_memory."""
    manifest = dict(source_sha256=meta['source_sha256'],
                    modules={r['id']: r for r in triage['artifacts'] if r['id'] in meta['modules']})
    requested = set()
    for spec in specs:
        mid = _module(spec, manifest)
        extras = [*_helpers(spec, mid, manifest), *_table_sources(spec, mid, manifest)]
        requested.update(_table_requests(mid, spec, extras))
    for mid, a, size in sorted(requested):
        response = read_memory(module=mid, address=hex(a), size=size)
        require(len(response['bytes']) == 2*size, 'incomplete table read at '+hex(a))
        if expected is not None:
            require(bytes.fromhex(response['bytes']) == expected.get((mid, a, size)),
                    'loaded table differs from reference at '+mid+':'+hex(a))
    if expected is not None:
        require(requested == set(expected), 'table binding changed during transfer')


def _plan(archive, spec):
    cases = _cases(spec)
    mid = _module(spec, archive.manifest)
    code = listing(archive, mid, spec['entry'], spec['end'])
    require(spec['code_sha256'] == digest(code.raw), 'experiment instruction SHA-256 mismatch')
    helpers = list(_helpers(spec, mid, archive.manifest))
    code = _include_helpers(archive, code, helpers)
    sources = list(_table_sources(spec, mid, archive.manifest))
    # A resident image may cover an entire RAM window, including overlays.
    # Only import read-only data outside every selected executable bank.
    banks = archive.manifest['modules']
    programs = {mid, *code.sources.values()}
    for owner, row in sources:
        require(banks[owner]['language'] == code.language, 'table source ISA differs from the main program')
        require(all(a+n <= r['start'] or a >= r['end'] for a, n in _tables(row).items()
                    for bank in programs if bank != owner for r in banks[bank]['regions']),
                'external table overlaps a selected program map')
    mode = spec.get('isa_mode', 'default')
    require(mode == 'default' or mode == 'thumb' and code.language.startswith('ARM:'), 'invalid ISA mode')
    tables = {}
    for owner, at, size in _table_requests(mid, spec, helpers+sources):
        item = archive.lookup(owner, at, size)
        require(item['bytes'], 'missing archived data at '+hex(at))
        tables[at] = bytes.fromhex(item['bytes'])
    limit = 1 << int(code.language.split(':')[2])
    readonly = [(code.entry, code.raw), *code.helpers.items(), *tables.items()]
    owners = programs | {bank for bank, _ in sources}
    backed = [r for bank in owners for r in banks[bank]['backed']]
    for case in cases:
        mutable = [(number(k), bytes.fromhex(v)) for k, v in case['inputs']['memory'].items()]
        _validate_memory(readonly+mutable, limit)
        for start, data in mutable:
            require(not any(r['start'] < start+len(data) and start < r['end'] for r in backed),
                    'use tables to read archived bytes at '+hex(start))
        for addr, raw in case['expect']['memory'].items():
            require(any(a <= number(addr) and number(addr)+len(raw)//2 <= a+len(data) for a, data in mutable),
                    'expected memory outside declared RAM')
    return spec, code, tables, cases, spec.get('max_steps', 256), mode


def _status(rows):
    statuses = {row['status'] for row in rows}
    return next(s for s in ('INCOMPLETE', 'MISMATCH', 'OBSERVED', 'PASSED') if s in statuses)


def _execute(archive, spec):
    plan = _plan(archive, spec)
    _, code, tables, cases, steps, mode = plan
    from .experiment_engine import Engine
    engine = Engine(code, tables, mode)
    outcomes = [engine.run(case, steps) for case in cases]
    return describe(archive, plan, outcomes)


def describe(archive, plan, outcomes):
    spec, code, tables, _, steps, mode = plan
    return dict(schema_version=1, status=_status(outcomes), scope='archived_instruction_range',
                source_sha256=spec['source_sha256'], module_sha256=spec['module_sha256'], module=code.module,
                experiment_sha256=digest(canonical(spec)), code_sha256=digest(code.raw),
                language=code.language, isa_mode=mode, entry=hex(code.entry), end=hex(code.end),
                helpers=[dict(row, module=code.sources[number(row['entry'])]) if 'module_sha256' in row else row
                         for row in spec.get('helpers', [])],
                table_sources=[dict(row, module=mid) for mid, row in _table_sources(spec, code.module, archive.manifest)],
                max_steps=steps, tables={hex(k): v.hex() for k, v in tables.items()},
                instructions={hex(a): row for a, row in sorted(code.instructions.items())},
                mechanisms_citing_these_functions=code.claims, cases=outcomes)


def run_experiments(archive, specs):
    results = [_execute(archive, spec) for spec in specs]
    return dict(schema_version=1, status=_status(results), scope='archived_instruction_ranges',
                validation=archive.verification, source_sha256=archive.manifest['source_sha256'],
                experiments=results, total_cases=sum(len(r['cases']) for r in results))


def experiment_index(root, manifest):
    archive = Evidence(root, manifest, {'verification': 'checking_structure'})
    specs = read_specs(root/'experiments.json')
    index = dict(path='experiments.json', ranges=len(specs), cases=sum(len(s['cases']) for s in specs),
                 scope='archived_instruction_ranges')
    if (root/'traces.json').is_file():
        from .recording import recording_index
        index['recording'] = recording_index(archive, specs)
    else:
        for spec in specs:
            _plan(archive, spec)
    return index


def stage_experiments(root, specs):
    target = root/'experiments.json'
    if not target.exists():
        with (root/'README.md').open('a', encoding='utf-8') as readme:
            readme.write('\n## Проверка отдельных переходов\n\n'
                         'В [experiments.json](experiments.json) сохранены входы и условия опытов. '
                         'Команда `atlas-re replay DIR` запускает их на опубликованных инструкциях. '
                         'Вывод относится только к этим входам и диапазонам.\n')
    target.write_bytes(_bundle(specs))


def experiment(folder, path, out=None, *, reuse_tests=None):
    """Check user cases, optionally packaging the inputs in a new self-contained dossier."""
    import shutil
    import tempfile
    from ..common import write_json
    from ..dossier.handoff import simulator_index
    from ..validator import validate
    require(not (path and reuse_tests), 'select only one experiment source')
    archive = Archive(folder)
    transfer = None
    if reuse_tests:
        from .reuse_tests import from_archive
        transfer = from_archive(reuse_tests, archive)
    if not transfer and not path:
        path = archive.root/'experiments.json'
        require(path.is_file(), 'no instruction experiments in this dossier, supply --cases or --reuse-tests')
    specs = transfer.specs if transfer else read_specs(path)
    result = run_experiments(archive, specs)
    if transfer:
        result['transfer'] = transfer.report
    if out is None:
        return result
    out = Path(out).absolute()
    require(not out.exists() and not out.is_symlink() and not out.resolve().is_relative_to(archive.root.resolve()),
            'choose a new output directory outside the dossier')
    if reuse_tests:
        require(not out.resolve().is_relative_to(Path(reuse_tests).resolve()), 'output inside reference dossier')
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent, prefix='.atlas-tests-') as name:
        target = Path(name)/'copy'
        shutil.copytree(archive.root, target, symlinks=True)
        stage_experiments(target, specs)
        from .recording import stage_recording
        stage_recording(target, result)
        write_json(target/'simulator.json', simulator_index(target))
        result['validation'] = validate(target)
        require(not out.exists() and not out.is_symlink(), 'output already exists')
        target.rename(out)
    return dict(result, out=str(out), index=str(out/'simulator.json'))
