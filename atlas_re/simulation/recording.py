"""Store completed instruction replays and verify their bindings without starting a JVM.

A structural check cannot prove the path a processor took or authenticate a
register value. The ordinary replay command executes again and compares the
entire result, including watched registers and the order of memory accesses.
"""
from bisect import bisect_left
import json

from ..common import canonical, digest, sha
from .experiments import _expectations, _plan, _status, _unique, describe, number
from ..model import require


LIMIT = 64 << 20
SCOPE = 'recorded_instruction_ranges'
NOTE = ('\nВ [traces.json](traces.json) сохранены шаги, регистры и обращения к памяти. '
        'Команда `atlas-re replay DIR --recorded` читает эту запись без исполнения. '
        'Для независимой сверки повторите `atlas-re replay DIR`.\n')


def _document(root, report):
    return dict(schema_version=1, scope=SCOPE, engine='Ghidra PcodeEmulator',
                source_sha256=report['source_sha256'], experiments_sha256=sha(root/'experiments.json'),
                experiments=report['experiments'], total_cases=report['total_cases'], status=report['status'])


def stage_recording(root, report):
    """Update only a private copy. Never retain a previous trace for new or failed cases."""
    path = root/'traces.json'
    readme = root/'README.md'
    text = readme.read_text(encoding='utf-8')
    if path.exists():
        path.unlink()
        require(NOTE in text, 'unexpected traces documentation')
        text = text.replace(NOTE, '')
    if report['status'] in ('PASSED', 'OBSERVED'):
        raw = canonical(_document(root, report))+b'\n'
        require(len(raw) <= LIMIT, 'recording exceeds 64 MiB, split the experiments')
        path.write_bytes(raw)
        text += NOTE
    readme.write_text(text, encoding='utf-8')


def record_registered(root, specs):
    """Run only the built-in tests for this exact source during publication.

    Standalone validation below rederives every binding after staging. A
    missing emulator or failed replay still leaves a usable static catalog.
    """
    from ..common import read_json
    from .experiments import run_experiments
    from ..dossier.lookup import Evidence
    archive = Evidence(root, read_json(root/'provenance.json'), {'verification': 'staging'})
    try:
        report = run_experiments(archive, specs)
    except RuntimeError as exc:
        return dict(status='INCOMPLETE', reason=str(exc)[:512])
    if report['status'] in ('PASSED', 'OBSERVED'):
        stage_recording(root, report)
        return dict(status=report['status'], cases=report['total_cases'], path='traces.json')
    failed = next(case for exp in report['experiments'] for case in exp['cases']
                  if case['status'] == report['status'])
    return dict(status=report['status'], case=failed['name'],
                reason=failed.get('reason') or ', '.join(failed.get('mismatches', [])))


def _load(root):
    path = root/'traces.json'
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= LIMIT,
            'missing or oversized traces.json, use replay DIR --out NEW_DIR to create a recording')
    try:
        value = json.loads(path.read_bytes(), object_pairs_hook=_unique)
    except RecursionError as exc:
        raise ValueError('invalid recording nesting') from exc
    require(isinstance(value, dict) and isinstance(value.get('experiments'), list), 'expected a recording')
    return value


def _memory(rom, case, observed):
    ram = {number(addr):bytearray.fromhex(v) for addr, v in case['inputs']['memory'].items()}
    readable = {**rom, **ram}

    def locate(areas, addr, size):
        for start, data in areas.items():
            if start <= addr and addr+size <= start+len(data):
                return data, slice(addr-start, addr-start+size)
        raise ValueError('access outside declared memory in recording at '+hex(addr))

    for event in observed['events']:
        address, raw = number(event['address']), bytes.fromhex(event['hex'])
        write = event['op'] == 'write'
        data, part = locate(ram if write else readable, address, len(raw))
        if write:
            data[part] = raw
        else:
            require(data[part] == raw, 'recorded read disagrees with prior memory at '+hex(address))
    for address, expected in case['expect']['memory'].items():
        data, part = locate(ram, number(address), len(expected)//2)
        require(data[part].hex() == observed['memory'][address], 'recorded final memory differs at '+address)


def _path(code, case, steps, count):
    trace = case.get('trace')
    require(isinstance(trace, list) and 1 <= len(trace) <= steps and trace[0] == hex(code.entry)
            and all(isinstance(pc, str) and pc == hex(number(pc)) and number(pc) in code.instructions
                    for pc in trace) and case.get('stop') == hex(code.end), 'invalid recorded instruction path')
    events = case.get('event_steps')
    require(isinstance(events, list) and len(events) == count
            and all(type(i) is int and 0 <= i < len(trace) for i in events)
            and sorted(events) == events, 'invalid memory event step in recording')
    barriers = []
    for step, pc in enumerate(trace):
        row = code.instructions[number(pc)]
        mnemonic = row['instruction'].split()[2].lower()
        if code.language.startswith(('ARM:', 'AARCH64:')) and mnemonic in ('dmb', 'dsb', 'isb'):
            from .experiment_engine import _DMB_SY
            require(code.language.startswith('ARM:LE:32:') and mnemonic == 'dmb' and row['hex'] in _DMB_SY
                    and step not in events, 'unsupported barrier in recording')
            barriers.append(dict(instruction=pc, kind='dmb_sy', after_events=bisect_left(events, step),
                                 scope='single_thread_immediate_memory'))
    require(canonical(case.get('barriers')) == canonical(barriers), 'invalid barriers in recording')
    return dict(trace=trace, stop=hex(code.end), barriers=barriers, event_steps=events)


def _outcome(code, rom, case, recorded, steps):
    require(isinstance(recorded, dict), 'invalid recorded case')
    observed = _expectations(recorded.get('observed'), register_limit=128)
    expected = case['expect']
    require('events' in observed and observed['registers'].keys() == set(case['watch']) | expected['registers'].keys()
            and observed['memory'] == expected['memory']
            and all(observed['registers'][key] == value for key, value in expected['registers'].items())
            and ('events' not in expected or observed['events'] == expected['events']),
            'recording differs from experiment expectations')
    path = _path(code, recorded, steps, len(observed['events']))
    _memory(rom, case, observed)
    asserted = bool(expected['registers'] or expected['memory'] or 'events' in expected)
    return dict(case, **path, observed=observed, status='PASSED' if asserted else 'OBSERVED')


def recording_index(archive, specs):
    doc = _load(archive.root)
    require(len(specs) == len(doc['experiments']), 'wrong recording experiment count')
    experiments, cases = [], []
    for spec, entry in zip(specs, doc['experiments'], strict=True):
        plan = _plan(archive, spec)
        _, code, tables, inputs, steps, _ = plan
        require(isinstance(entry, dict) and isinstance(entry.get('cases'), list)
                and len(inputs) == len(entry['cases']), 'wrong recorded case count')
        rom = {code.entry: code.raw, **code.helpers, **tables}
        outcomes = [_outcome(code, rom, case, record, steps)
                    for case, record in zip(inputs, entry['cases'], strict=True)]
        cases.extend(outcomes)
        experiments.append(describe(archive, plan, outcomes))
    checked = dict(source_sha256=archive.manifest['source_sha256'], status=_status(experiments),
                   experiments=experiments, total_cases=len(cases))
    require(canonical(doc) == canonical(_document(archive.root, checked)),
            'recording differs from the archived instructions, data or cases')
    return dict(path='traces.json', status=checked['status'], scope=SCOPE, steps=sum(len(c['trace']) for c in cases),
                events=sum(len(c['event_steps']) for c in cases), barriers=sum(len(c['barriers']) for c in cases))


def recorded(folder):
    from ..dossier.lookup import Archive
    archive = Archive(folder)
    document = _load(archive.root)
    return dict(document, scope='archived_instruction_ranges', execution='recorded', validation=archive.verification)


def compare_recording(archive, report):
    """The normal path still executes and compares every result, including unasserted outputs."""
    expected = _load(archive.root)
    actual = _document(archive.root, report)
    stored = digest(canonical(expected))
    fresh = digest(canonical(actual))
    check = dict(status='IDENTICAL' if stored == fresh else 'DIFFERENT',
                 recorded_sha256=stored, fresh_sha256=fresh)
    if stored != fresh:
        for old, new in zip(expected['experiments'], actual['experiments'], strict=True):
            for a, b in zip(old['cases'], new['cases'], strict=True):
                if canonical(a) != canonical(b):
                    fields = [k for k in sorted(a.keys() | b.keys()) if canonical(a.get(k)) != canonical(b.get(k))]
                    check['first_difference'] = dict(module=old['module'], entry=old['entry'], name=a['name'],
                                                     fields=fields)
                    break
            if 'first_difference' in check:
                break
        if report['status'] != 'INCOMPLETE':
            report['status'] = 'MISMATCH'
    return dict(report, recording_comparison=check)
