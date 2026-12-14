"""A saved replay is inspectable offline. Re-execution is the independent check."""
from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from atlas_re.cli.contributor import refresh_dossier
from atlas_re.common import read_json, write_json
from atlas_re.simulation.experiments import Code, experiment
from atlas_re.dossier.handoff import simulator_index
from atlas_re.simulation.model_vectors import compare_model, model_inputs
from atlas_re.simulation.recording import _memory, _path, recorded
from atlas_re.simulation.replay_runner import replay_dossier
from atlas_re.run import main
from atlas_re.validator import validate
from examples import read_dossier
from support import mov_one, validate_schema


EXAMPLES = Path(__file__).resolve().parents[2]/'examples'
ARM = EXAMPLES/'device_fixture'


class TestRecording(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.spec = self.root/'spec.json'
        self.folder = self.root/'captured'
        self.trace = self.folder/'traces.json'
        self.index = self.folder/'simulator.json'
        self.doc = read_json(EXAMPLES/'experiments/arm.json')
        self.engine = patch('atlas_re.simulation.experiment_engine.Engine')
        self.addCleanup(self.engine.stop)
        self.run = self.engine.start().return_value.run
        self.run.side_effect = mov_one

    def capture(self):
        write_json(self.spec, self.doc)
        return experiment(ARM, self.spec, self.folder)

    def test_packed_catalog_preserves_trace_references_and_vectors_without_rerunning(self):
        self.capture()
        destination = self.root/'packed'
        before = recorded(self.folder)
        self.run.reset_mock()
        result = refresh_dossier(self.folder, destination)
        self.assertTrue(result['packed'])
        after = recorded(destination)
        self.assertEqual(model_inputs(before), model_inputs(after))
        self.assertEqual((self.folder/'traces.json').read_bytes(), (destination/'traces.json').read_bytes())
        index, _ = read_dossier.load(destination)
        self.assertEqual(read_dossier.trace(destination, index, 'm000', 0x1000, 'mov')['steps'][0]['asm'],
                         'catalog/m000_fn_1000.asm#L2')
        self.run.assert_not_called()

    def test_round_trip_no_jvm_and_no_answers_in_model_inputs(self):
        result = self.capture()
        index = read_json(self.index)
        validate_schema('simulator', index)
        validate_schema('traces', read_json(self.trace))
        self.assertIn('traces.json', index['sha256'])
        self.assertEqual(index['experiments']['recording'], dict(path='traces.json', scope='recorded_instruction_ranges',
                         steps=1, events=0, barriers=0, status='PASSED'))
        offline = recorded(self.folder)
        sample = read_dossier.trace(self.folder, index, 'm000', 0x1000, 'mov')
        self.assertEqual(sample['steps'][0]['asm'], 'catalog/m000_fn_1000.asm#L2')
        self.assertEqual(sample['registers']['r0'], 1)
        with self.assertRaisesRegex(ValueError, 'no unique'):
            read_dossier.trace(self.folder, index, 'm001', 0x1000, 'mov')
        self.assertEqual(offline['execution'], 'recorded')
        self.assertEqual(offline['experiments'], result['experiments'])
        model = model_inputs(offline)
        self.assertEqual(model, model_inputs(result))
        case = model['experiments'][0]['cases'][0]
        self.assertEqual(set(case), {'id', 'inputs', 'measure'})
        response = dict(schema_version=1, vectors_sha256=model['vectors_sha256'],
                        results={case['id']:dict(registers={'r0': 1}, events=[])})
        checked = compare_model(offline, response)
        self.assertEqual((checked['execution'], checked['status']), ('recorded', 'PASSED'))
        self.run.assert_called_once()
        new = replay_dossier(self.folder)
        self.assertEqual(new['recording_comparison']['status'], 'IDENTICAL')
        self.assertEqual(self.run.call_count, 2)

    def test_fresh_check_catches_a_rehashed_unasserted_register(self):
        self.doc['watch'] = ['r0']
        del self.doc['cases'][0]['expect']
        self.assertEqual(self.capture()['status'], 'OBSERVED')
        traces = read_json(self.trace)
        traces['experiments'][0]['cases'][0]['observed']['registers']['r0'] = 2
        write_json(self.trace, traces)
        with self.assertRaisesRegex(ValueError, 'simulator'):
            validate(self.folder)
        # Reconstructing the index can check structure but cannot prove a watched value.
        write_json(self.index, simulator_index(self.folder))
        self.assertTrue(validate(self.folder)['ok'])
        result = replay_dossier(self.folder)
        self.assertEqual(result['status'], 'MISMATCH')
        comparison = result['recording_comparison']
        self.assertEqual(comparison['status'], 'DIFFERENT')
        self.assertEqual(comparison['first_difference']['fields'], ['observed'])

    def test_reject_wrong_input_asm_table_status_and_expectation(self):
        self.doc['tables'] = {'0x1004': 4}
        self.capture()
        original = read_json(self.trace)
        for key, edit in [
            ('source', lambda d,e,c: d.update(source_sha256='0'*64)),
            ('hash', lambda d,e,c: d.update(experiments_sha256='0'*64)),
            ('count', lambda d,e,c: d.update(total_cases=True)),
            ('case', lambda d,e,c: c.update(name='other')),
            ('result', lambda d,e,c: c['observed']['registers'].update(r0=0)),
            ('path', lambda d,e,c: c.update(trace=['0x1004'])),
            ('stop', lambda d,e,c: c.update(stop='0x1008')),
            ('events', lambda d,e,c: c.update(event_steps=[0])),
            ('barrier', lambda d,e,c: c.update(barriers=[{}])),
            ('input', lambda d,e,c: c['inputs']['registers'].update(r0=0)),
            ('ASM', lambda d,e,c: e['instructions']['0x1000'].update(ref='arbitrary')),
            ('ROM', lambda d,e,c: e['tables'].update({'0x1004':'12345678'})),
            ('status', lambda d,e,c: d.update(status='MISMATCH')),
        ]:
            with self.subTest(key=key):
                doc = deepcopy(original)
                entry = doc['experiments'][0]
                edit(doc,entry,entry['cases'][0])
                write_json(self.trace, doc)
                with self.assertRaises(ValueError):
                    simulator_index(self.folder)

    def test_second_copy_refreshes_traces_and_removes_stale_results_on_failure(self):
        self.capture()
        out = self.root/'copy'
        experiment(self.folder, None, out)
        self.assertEqual((out/'traces.json').read_bytes(), self.trace.read_bytes())
        self.run.side_effect = lambda *a: dict(status='INCOMPLETE')
        failed = self.root/'failed'
        self.assertEqual(experiment(out, self.spec, failed)['status'], 'INCOMPLETE')
        self.assertFalse((failed/'traces.json').exists())
        self.assertNotIn('recording', read_json(failed/'simulator.json')['experiments'])
        self.assertTrue(validate(failed)['ok'])
        with self.assertRaisesRegex(ValueError, 'missing'):
            recorded(failed)
        self.assertTrue(self.trace.is_file())

    def test_registered_runner_reports_failures_without_claiming_a_recording(self):
        from atlas_re.simulation.recording import record_registered
        import shutil
        target = self.root/'publication'
        shutil.copytree(ARM, target)
        from atlas_re.simulation.experiments import stage_experiments
        stage_experiments(target, [self.doc])
        self.run.side_effect = RuntimeError('missing Ghidra')
        self.assertEqual(record_registered(target, [self.doc]), dict(status='INCOMPLETE', reason='missing Ghidra'))
        self.run.side_effect = lambda *a: dict(status='MISMATCH', name='mov', mismatches=['registers'])
        self.assertEqual(record_registered(target, [self.doc]),
                         dict(status='MISMATCH', case='mov', reason='registers'))
        self.assertFalse((target/'traces.json').exists())
        self.run.side_effect = mov_one
        self.assertEqual(record_registered(target, [self.doc])['status'], 'PASSED')
        write_json(target/'simulator.json', simulator_index(target))
        self.assertTrue(validate(target)['ok'])

    def test_cli_offline_never_calls_engine_or_docker_with_dependencies(self):
        self.capture()
        with patch.dict(os.environ, ATLAS_NATIVE='0'), patch('atlas_re.run.ghidra_dir', return_value=None), \
                patch('atlas_re.cli.launcher.run_isolated') as docker:
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(['replay', str(self.folder), '--recorded']), 0)
            self.assertEqual(json.loads(out.getvalue())['execution'], 'recorded')
            docker.assert_not_called()
        self.run.assert_called_once()
        for flags in (['--recorded','--out','bad'], ['--template','m000','0x1000','0x1004','--out','bad']):
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(['replay',str(self.folder),*flags]), 1)


class TestRecordedMemory(unittest.TestCase):
    def test_update_readonly_and_address_bounds(self):
        rom = {0x1000:b'\x11\x22'}
        case = dict(inputs=dict(memory={'0x2000':'abcd'}), expect=dict(memory={'0x2000':'ab22'}))
        events = [dict(op='read',address='0x1001',hex='22'), dict(op='write',address='0x2001',hex='22'),
                  dict(op='read', address='0x2000', hex='ab22')]
        observed = dict(events=events, memory={'0x2000':'ab22'})
        _memory(rom, case, observed)
        for i, patch_ in ((0,dict(op='write')), (0,dict(hex='23')), (1,dict(hex='abcd')), (2,dict(hex='abcd'))):
            data = deepcopy(observed)
            data['events'][i].update(patch_)
            with self.assertRaises(ValueError):
                _memory(rom, case, data)
        with self.assertRaisesRegex(ValueError, 'final memory'):
            _memory(rom, case, dict(observed, events=events[:1]))

    def test_barrier_and_event_step_order(self):
        rows = {0x10:dict(hex='001080e5', instruction='0x10: 001080e5 str'),
                0x14:dict(hex='5ff07ff5', instruction='0x14: 5ff07ff5 dmb sy'),
                0x18:dict(hex='001090e5', instruction='0x18: 001090e5 ldr')}
        cpu = Code('m000','ARM:LE:32:v8', 16, 28, b'', rows, [])
        barrier = dict(instruction='0x14', kind='dmb_sy', after_events=1, scope='single_thread_immediate_memory')
        case = dict(trace=['0x10','0x14','0x18'],stop='0x1c',barriers=[barrier],event_steps=[0,2])
        self.assertEqual(_path(cpu,case,3,2), case)
        for steps in ([1,2], [0,3], [0,0], [2,0], [False,2], [-1,2]):
            with self.assertRaises(ValueError):
                _path(cpu,dict(case,event_steps=steps),3,2)
