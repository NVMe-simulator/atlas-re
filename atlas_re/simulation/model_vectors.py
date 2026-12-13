"""Exchange synthetic cases with a simulator, keeping replay results out of its inputs."""
from itertools import zip_longest
import json
from pathlib import Path

from ..common import canonical, digest
from .experiments import _expectations, _unique, number
from ..model import require


def _report(replay):
    evidence = replay.get('instruction_tests', replay)
    require(evidence.get('scope') == 'archived_instruction_ranges' and evidence.get('total_cases', 0) > 0,
            'model comparison needs archived instruction experiments or --cases')
    require(evidence['status'] in ('PASSED', 'OBSERVED'), 'model comparison needs a completed instruction replay')
    return evidence


def _measure(case):
    actual = case['observed']
    # Unrequested emulator reads need not be reproduced in a high-level
    # simulator. If no final state was selected, compare the bus trace.
    registers = sorted(actual['registers'])
    memory = {address: len(value)//2 for address, value in actual['memory'].items()}
    events = 'events' in case['expect'] or not (registers or memory)
    return dict(registers=registers, memory=memory, events=events)


def _initial_state(inputs):
    # Keep unsigned 64-bit values intact in simulators using binary64 JSON numbers.
    registers = {k: v if v < 1 << 53 else hex(v) for k, v in inputs['registers'].items()}
    return dict(registers=registers, memory=dict(inputs['memory']))


def model_inputs(replay):
    evidence = _report(replay)
    fields = ('module_sha256', 'code_sha256', 'language', 'isa_mode', 'entry', 'end', 'tables')
    experiments = []
    total = 0
    for exp in evidence['experiments']:
        program = {k: exp[k] for k in fields}
        program['helpers'] = [
            dict(module_sha256=h.get('module_sha256', exp['module_sha256']), code_sha256=h['code_sha256'],
                 entry=hex(number(h['entry'])), end=hex(number(h['end']))) for h in exp['helpers']
        ]
        identity = digest(canonical(program))
        cases = []
        for case in exp['cases']:
            # Only the public challenge contributes to the ID, including its
            # position so that two identical input states remain distinct.
            row = dict(inputs=_initial_state(case['inputs']), measure=_measure(case))
            key = digest(canonical([evidence['source_sha256'], identity, total, row]))
            cases.append(dict(id=key, **row))
            total += 1
        experiments.append(dict(program, cases=cases))
    require(total == evidence['total_cases'], 'invalid replay case count')
    doc = dict(schema_version=1, scope='model_inputs', source_sha256=evidence['source_sha256'],
               experiments=experiments, total_cases=total)
    doc['vectors_sha256'] = digest(canonical(doc))
    return doc


def read_predictions(file):
    path = Path(file)
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= 64 << 20,
            'expected a model result JSON file up to 64 MiB')
    try:
        return json.loads(path.read_bytes(), object_pairs_hook=_unique)
    except RecursionError as exc:
        raise ValueError('invalid model result nesting') from exc


def _difference(case, actual):
    """Report one point of divergence per case, including memory event order."""
    reference = case['observed']
    # Up to 64 explicit expectations and 64 additional watched registers.
    got = _expectations(actual, register_limit=128)
    for field in ('registers', 'memory'):
        left, right = reference[field], got[field]
        for item in sorted(left.keys() | right.keys()):
            if left.get(item) != right.get(item):
                return dict(field=field, key=item, replay=left.get(item), model=right.get(item))
    if _measure(case)['events']:
        if 'events' not in got:
            return dict(field='events', reason='missing event list')
        for i, (left, right) in enumerate(zip_longest(reference['events'], got['events'])):
            if left != right:
                return dict(field='events', index=i, replay=left, model=right)
    elif 'events' in got:
        return dict(field='events', reason='unrequested event list')


def compare_model(replay, prediction):
    evidence = _report(replay)
    sent = model_inputs(replay)
    require(isinstance(prediction, dict) and prediction.keys() == {'schema_version', 'vectors_sha256', 'results'}
            and type(prediction['schema_version']) is int and prediction['schema_version'] == 1
            and isinstance(prediction['results'], dict), 'invalid model results document')
    require(prediction['vectors_sha256'] == sent['vectors_sha256'], 'model result belongs to different inputs')
    cases = {sample['id']: (exp, case)
             for exp, program in zip(evidence['experiments'], sent['experiments'], strict=True)
             for case, sample in zip(exp['cases'], program['cases'], strict=True)}
    results = prediction['results']
    require(results.keys() <= cases.keys(), 'model returned unknown case ids')
    missed = []
    for key, (exp, case) in cases.items():
        diff = _difference(case, results[key]) if key in results else dict(field='case', reason='missing result')
        if diff:
            if (diff['field'] == 'events' and 'index' in diff
                    and diff['index'] < len(case.get('event_steps', []))):
                step = case['event_steps'][diff['index']]
                pc = case['trace'][step]
                diff['instruction'] = dict(step=step, pc=pc, asm=exp['instructions'][pc]['ref'])
            missed.append(dict(id=key, module=exp['module'], entry=exp['entry'], name=case['name'], **diff))
    return dict(schema_version=1, scope='model_comparison', source_sha256=sent['source_sha256'],
                execution=evidence.get('execution', 'fresh'),
                vectors_sha256=sent['vectors_sha256'], status='MISMATCH' if missed else 'PASSED',
                reference=evidence['status'], total_cases=len(cases), passed=len(cases)-len(missed),
                mismatch_count=len(missed), mismatches=missed[:24], omitted=max(0, len(missed)-24))
