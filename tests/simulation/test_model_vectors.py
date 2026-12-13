"""Black-box exchange between simulators and the instruction replay."""
from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from atlas_re.common import canonical, digest, read_json
from atlas_re.simulation.model_vectors import compare_model, model_inputs, read_predictions
from atlas_re.run import main
from support import validate_schema


def replay():
    spec = read_json(Path(__file__).resolve().parents[2]/'examples/experiments/arm.json')
    registers = dict(spec['registers'], r0=255)
    output = dict(registers={'r0': 1}, memory={}, events=[])
    case = dict(inputs=dict(registers=registers, memory={}), expect=spec['cases'][0]['expect'],
                name='hidden name', trace=['0x1000'], observed=output, status='PASSED')
    exp = dict(spec, module='m000', language='ARM:LE:32:v8', tables={}, helpers=[],
               cases=[case], experiment_sha256=digest(canonical(spec)))
    return dict(status='PASSED', scope='archived_instruction_ranges', source_sha256=exp['source_sha256'],
                experiments=[exp], total_cases=1)


def prediction(vectors):
    return dict(schema_version=1, vectors_sha256=vectors['vectors_sha256'],
                results={row['id']: dict(registers={'r0': 1}, events=[])
                         for exp in vectors['experiments'] for row in exp['cases']})


class Vectors(unittest.TestCase):
    def setUp(self):
        self.replay = replay()
        self.exp = self.replay['experiments'][0]
        self.case = self.exp['cases'][0]
        self.vectors = model_inputs(self.replay)
        self.model = prediction(self.vectors)
        self.id = next(iter(self.model['results']))
        self.result = self.model['results'][self.id]

    def test_roundtrip(self):
        validate_schema('model-io', self.vectors)
        validate_schema('model-io', self.model)
        sent = dict(self.vectors)
        checksum = sent.pop('vectors_sha256')
        self.assertEqual(digest(canonical(sent)), checksum)
        combined = dict(status='REPLAYED', instruction_tests=self.replay)
        self.assertEqual(model_inputs(combined), self.vectors)
        result = compare_model(combined, self.model)
        self.assertEqual((result['status'], result['passed'], result['total_cases']), ('PASSED', 1, 1))
        self.assertEqual(result['mismatches'], [])

    def test_inputs_stable_under_changes_to_labels_answers_and_trace(self):
        self.exp['experiment_sha256'] = '8'*64
        self.case.update(name='changed label', trace=[], expect={'registers': {'r0': 0x1234}, 'events': []})
        self.case['observed']['registers']['r0'] = 0x1234
        self.case['observed']['events'].append(dict(op='read', address='0x12', hex='55'))
        self.assertEqual(self.vectors, model_inputs(self.replay))
        self.assertNotIn('hidden name', json.dumps(self.vectors))
        self.assertEqual(self.vectors['experiments'][0]['cases'][0], dict(
            id=self.id, inputs=self.case['inputs'], measure=dict(registers=['r0'], memory={}, events=True)))
        self.case['inputs']['registers']['r0'] += 1
        self.assertNotEqual(self.vectors, model_inputs(self.replay))
        with self.assertRaisesRegex(ValueError, 'different inputs'):
            compare_model(self.replay, self.model)

    def test_helper_digest_table_and_wide_integers(self):
        self.exp['tables'] = {'0x3000': '1234'}
        self.exp['helpers'] = [dict(module_sha256='1'*64, code_sha256='2'*64, module='m009', entry=8192, end=8196)]
        self.case['inputs']['registers'].update(x0=2**53-1, x1=2**53, x2=2**64-1)
        vectors = model_inputs(self.replay)
        validate_schema('model-io', vectors)
        program = vectors['experiments'][0]
        self.assertEqual(program['helpers'], [dict(module_sha256='1'*64, code_sha256='2'*64,
                                                    entry='0x2000', end='0x2004')])
        self.assertEqual(program['tables'], self.exp['tables'])
        regs = program['cases'][0]['inputs']['registers']
        self.assertEqual((regs['x0'], regs['x1'], regs['x2']), (2**53-1, '0x20000000000000', '0xffffffffffffffff'))
        self.exp['helpers'][0]['code_sha256'] = '3'*64
        self.assertNotEqual(vectors['vectors_sha256'], model_inputs(self.replay)['vectors_sha256'])

    def test_unscored_reference_and_memory(self):
        self.replay['status'] = 'OBSERVED'
        self.case['expect'] = {}
        self.case['observed']['memory'] = {'0x2000': 'abcd'}
        self.case['observed']['events'] = [dict(op='read', address='0x2000', hex='abcd')]
        vectors = model_inputs(self.replay)
        validate_schema('model-io', vectors)
        self.assertEqual(vectors['experiments'][0]['cases'][0]['measure'],
                         dict(registers=['r0'], memory={'0x2000': 2}, events=False))
        model = prediction(vectors)
        result = next(iter(model['results'].values()))
        result.update(registers={'r0': '0x1'}, memory={'8192': 'ABCD'})
        self.assertEqual(compare_model(self.replay, model)['mismatches'][0]['reason'], 'unrequested event list')
        del result['events']
        self.assertEqual(compare_model(self.replay, model)['reference'], 'OBSERVED')
        self.assertEqual(compare_model(self.replay, model)['status'], 'PASSED')
        result['memory'] = {'0x2000': 'abee'}
        diff = compare_model(self.replay, model)['mismatches'][0]
        self.assertEqual([diff[k] for k in ('field', 'key', 'replay', 'model')], ['memory', '0x2000', 'abcd', 'abee'])

    def test_bus_order_and_length_without_final_values(self):
        self.exp['instructions'] = {'0x1000': {'ref':'f.asm#L2'}, '0x1004': {'ref':'f.asm#L3'}}
        self.case.update(trace=['0x1000','0x1004'], event_steps=[0,1])
        events = [dict(op=op, address='0x2000', hex=value) for op, value in [('read', 'ff'), ('write', 'ef')]]
        self.case.update(expect={}, observed=dict(registers={}, memory={}, events=events))
        vectors = model_inputs(self.replay)
        model = prediction(vectors)
        self.assertTrue(vectors['experiments'][0]['cases'][0]['measure']['events'])
        row = next(iter(model['results'].values()))
        row.clear()
        compare = lambda: compare_model(self.replay, model)
        self.assertEqual(compare()['mismatches'][0]['reason'], 'missing event list')
        row['events'] = events
        self.assertEqual(compare()['status'], 'PASSED')
        for seq, i in ((events[::-1], 0), (events[:-1], 1), (events+events, 2)):
            row['events'] = seq
            diff = compare()['mismatches'][0]
            self.assertEqual((diff['field'], diff['index']), ('events', i))
            if i < len(events):
                self.assertEqual(diff['instruction'], dict(step=i, pc=self.case['trace'][i], asm=f'f.asm#L{i+2}'))
            else:
                self.assertNotIn('instruction', diff)

    def test_duplicate_inputs_coverage_and_details_limit(self):
        self.exp['cases'] = [dict(deepcopy(self.case), name=str(i)) for i in range(27)]
        self.replay['total_cases'] = 27
        vectors = model_inputs(self.replay)
        model = prediction(vectors)
        self.assertEqual(len(model['results']), 27)
        model['results'] = {self.id: {'registers': {'r0': 2}}}
        diff = compare_model(self.replay, model)
        self.assertEqual((diff['status'], diff['passed'], diff['mismatch_count']), ('MISMATCH', 0, 27))
        self.assertEqual((len(diff['mismatches']), diff['omitted']), (24, 3))
        self.assertEqual(diff['mismatches'][0], dict(id=self.id, module='m000', entry='0x1000', name='0',
                                                     field='registers', key='r0', replay=1, model=2))
        self.assertEqual(diff['mismatches'][1]['reason'], 'missing result')

    def test_reject_bad_evidence_and_unrecognized_results(self):
        for report in ({}, {'scope': 'driver'}, dict(self.replay, total_cases=2),
                       dict(self.replay, status='MISMATCH'), dict(self.replay, status='INCOMPLETE')):
            with self.assertRaises(ValueError):
                model_inputs(report)
        for doc in (None, {}, dict(self.model, schema_version=True), dict(self.model, wrong='key'),
                    dict(self.model, results=None), dict(self.model, results={'f'*64: self.result})):
            with self.assertRaises(ValueError):
                compare_model(self.replay, doc)
        for bad in (None, [], {'unused': True}, {'registers': {'r0': True}},
                    {'registers': {'r0': 1 << 64}}, {'memory': {'12': 'aa', '0xc': 'aa'}}, {'events': ['bad']}):
            with self.assertRaises(ValueError):
                compare_model(self.replay, dict(self.model, results={self.id: bad}))

    @patch.dict(os.environ, ATLAS_NATIVE='1')
    def test_cli_and_safe_result_file(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)/'simulation output.json'
            path.write_text('{"r":1,"r":2}')
            with self.assertRaisesRegex(ValueError, 'duplicate'):
                read_predictions(path)
            link = path.with_name('link')
            link.symlink_to(path)
            with self.assertRaisesRegex(ValueError, 'JSON file'):
                read_predictions(link)
            with patch('atlas_re.simulation.experiments.experiment', return_value=self.replay):
                def cli(status, *args):
                    with redirect_stdout(io.StringIO()) as out:
                        code = main(['replay', 'dossier', '--cases', 'test.json', *args])
                    self.assertEqual(code, status, out.getvalue())
                    return json.loads(out.getvalue())

                self.assertEqual(cli(0, '--model-inputs'), self.vectors)
                self.assertEqual(cli(1, '--check-model', str(path))['status'], 'ERROR')
                path.write_text(json.dumps(self.model))
                self.assertEqual(cli(0, '--check-model', str(path))['status'], 'PASSED')
                self.result['registers']['r0'] = 0
                path.write_text(json.dumps(self.model))
                self.assertEqual(cli(2, '--check-model', str(path))['status'], 'MISMATCH')
                self.replay['status'] = 'INCOMPLETE'
                self.assertEqual(cli(2, '--model-inputs')['status'], 'INCOMPLETE')
                self.assertEqual(cli(1, '--model-inputs', '--out', 'other')['status'], 'ERROR')
