"""Batch UX, without downloads, Ghidra or a shared state pointer."""
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from contextlib import redirect_stdout, redirect_stderr

from atlas_re.cli.batch import _code_coverage, _coverage_pins, batch, compare
from atlas_re.common import digest, read_json
from atlas_re.dossier.handoff import asm_scope
from atlas_re.run import main
from support import elf


class BatchTests(unittest.TestCase):
    def test_replacing_a_stop_with_code_is_an_improvement_losing_just_the_stop_is_not(self):
        unknown = dict(module_sha256=[])
        stop = dict(assessment='possible_encryption', action='stop')
        for saved in (dict(unknown, expected_stop='possible_encryption'), dict(unknown, encryption=stop)):
            before = {'case': saved}
            after = {'case': dict(unknown, encryption=stop)}
            self.assertFalse(compare(before, after)['regressions'])
            after['case'] = dict(module_sha256=['bank'])
            self.assertFalse(compare(before, after)['regressions'])
            for row in (unknown, dict(unknown, encryption=stop | {'action': 'skip_affected'})):
                change = compare(before, {'case': row})
                self.assertEqual(change['lost_stops'], ['case'])
                self.assertEqual(change['regressions'], ['case'])

    def test_code_loss_in_one_bank_cannot_be_cancelled_by_growth_in_another(self):
        baseline = {'a': dict(asm_functions=1, asm_instructions=14, peer_calls=6),
                    'b': dict(asm_functions=2, asm_instructions=8, peer_calls=0)}
        after = {'a': dict(asm_functions=1, asm_instructions=14, peer_calls=5),
                 'b': dict(asm_functions=3, asm_instructions=17, peer_calls=2)}
        def cases(counts):
            return dict(source=dict(module_sha256=['a', 'b'], code_coverage=counts))
        delta = compare(cases(baseline), cases(after))
        self.assertEqual(delta['changes'], {})
        self.assertEqual(delta['regressions'], ['source'])
        self.assertEqual(delta['code_changes']['source']['a']['peer_calls'], dict(before=6, after=5))
        after['a']['peer_calls'] = 6
        self.assertFalse(compare(cases(baseline), cases(after))['regressions'])

    def test_fixture_counts_do_not_include_the_header_or_the_c_file(self):
        folder = Path(__file__).resolve().parents[2]/'examples/device_fixture'
        index = read_json(folder/'simulator.json')
        counts = _code_coverage(index, folder)
        self.assertEqual(counts[index['modules']['m000']['sha256']],
                         dict(asm_functions=1, asm_instructions=2, peer_calls=0))

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.inputs = self.root/'inputs'
        self.inputs.mkdir()
        (self.inputs/'a space.bin').write_bytes(elf())
        (self.inputs/'same.bin').write_bytes(elf())
        (self.inputs/'nested.bin').mkdir()
        (self.inputs/'link.bin').symlink_to('same.bin')
        (self.inputs/'skip.txt').write_bytes(b'ignored')
        self.out = self.root/'output'
        self.options = dict(inspect_only=True, pattern='*.bin')
        stream = redirect_stderr(io.StringIO())
        stream.__enter__()
        self.addCleanup(stream.__exit__, None, None, None)

    def test_group_by_digest_and_hold_previous_outputs_to_their_hash(self):
        result = batch(self.inputs, self.out, **self.options)
        self.assertEqual((result['files'], result['unique']), (2,1))
        self.assertEqual(result['totals']['with_candidates'], 1)
        self.assertNotIn('with_asm', result['totals'])
        self.assertRaises(ValueError, batch, self.inputs, self.out, **self.options)
        ledger = read_json(result['index'])
        row = ledger['cases'][digest(elf())]
        self.assertEqual(row['files'], ['a space.bin', 'same.bin'])
        self.assertEqual(row['module_sha256'], [digest(elf())])
        (self.inputs/'same.bin').rename(self.inputs/'other.bin')
        with patch('atlas_re.cli.batch.inspect_source') as run:
            again = batch(self.inputs, self.out, resume=True, **self.options)
            run.assert_not_called()
        self.assertEqual(again, result)
        (self.out/row['index']).write_text('{}')
        for _ in range(2):
            bad = batch(self.inputs, self.out, resume=True, **self.options)
            self.assertEqual(bad['totals']['errors'], 1)
        with self.assertRaisesRegex(ValueError, 'options'):
            batch(self.inputs, self.out, resume=True)

    def test_interrupt_resume_and_isolate_failure(self):
        (self.inputs/'broken.bin').write_bytes(b'')
        (self.inputs/'z.bin').write_bytes(b'opaque')
        from atlas_re.scan import inspect_source
        def stop_after_first(source, opts):
            if source.endswith('broken.bin'):
                raise KeyboardInterrupt
            return inspect_source(source, opts)
        with patch('atlas_re.cli.batch.inspect_source', side_effect=stop_after_first):
            self.assertRaises(KeyboardInterrupt, batch, self.inputs, self.out, **self.options)
        partial = read_json(self.out/'batch.json')
        self.assertFalse(partial['complete'])
        self.assertEqual(partial['cases'][digest(b'')]['status'], 'PENDING')
        first = partial['cases'][digest(elf())]
        with patch('atlas_re.cli.batch.inspect_source', wraps=inspect_source) as run:
            result = batch(self.inputs, self.out, resume=True, **self.options)
            self.assertEqual(run.call_count, 2)
        self.assertEqual(result['totals']['errors'], 1)
        final = read_json(self.out/'batch.json')
        self.assertEqual(final['cases'][digest(elf())], first)
        self.assertEqual(final['cases'][digest(b'opaque')]['status'], 'INSPECTED')
        (self.inputs/'broken.bin').unlink()
        with self.assertRaisesRegex(ValueError, 'missing'):
            batch(self.inputs, self.out, resume=True, **self.options)

    def test_same_directory_or_changed_mode_rejected(self):
        self.assertRaises(ValueError, batch, self.inputs, self.inputs, **self.options)
        result = batch(self.inputs, self.out, **self.options)
        self.assertRaises(ValueError, batch, self.inputs, self.root/'new', baseline=result['index'])
        other = batch(self.inputs, self.root/'new', baseline=result['index'], **self.options)
        self.assertEqual(other['comparison']['changes'], {})
        before = {'source':dict(module_sha256=['a','b'])}
        after = {'source':dict(module_sha256=['a','c'])}
        changes = compare(before, after)
        self.assertEqual(changes['changes']['source'], dict(lost=['b'], gained=['c']))

    def test_static_diagnostic_validates_again_and_strict_exit(self):
        args = ['batch',str(self.inputs),'--out',str(self.out),'--match','*.txt','--require-code']
        for extra in ([], ['--resume']):
            stream = io.StringIO()
            with patch.dict('os.environ', ATLAS_NATIVE='1'), redirect_stdout(stream):
                self.assertEqual(main(args+extra), 2)
            result = json.loads(stream.getvalue())
            self.assertEqual(result['totals']['with_asm'], 0)
            case = read_json(result['index'])['cases'][digest(b'ignored')]
            self.assertTrue(case['status'].startswith('BLOCKED'))
            self.assertEqual(case['asm_instructions'],0)
            self.assertEqual(read_json(self.out/case['index'])['mode'], 'blocked')
        file = self.out/'baseline.json'
        data = read_json(file)
        item = data['cases'][digest(b'ignored')]
        self.assertEqual(item['code_coverage'], {})
        item['code_coverage']['a'*64] = dict(asm_functions=1, asm_instructions=2, peer_calls=-1)
        file.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, 'code coverage'):
            batch(self.inputs, self.root/'changed', baseline=file)

    def test_strict_gate_skips_known_loaders_and_modules_without_listings(self):
        index = dict(coverage=dict(code_scope={'boot': 'boot_loader'}),
                     modules=dict(boot=dict(asm_files=12), other=dict(asm_files=0)))
        args = ['scan', 'sample.bin', '--out', str(self.out)]
        for count in (0, 3):
            index['modules']['other']['asm_files'] = count
            result = dict(validation=dict(asm_instructions=100), **asm_scope(index))
            self.assertEqual(result['loader_only'], not count)
            self.assertEqual(result['asm_outside_known_loaders'], ['other'] if count else [])
            with (patch.dict('os.environ', ATLAS_NATIVE='1'), redirect_stdout(io.StringIO()),
                  patch('atlas_re.scan.scan', return_value=result)):
                self.assertEqual(main(args+['--require-code']), 0)
                self.assertEqual(main(args+['--require-firmware']), 0 if count else 2)

    def test_strict_gate_counts_diagnostic_batches(self):
        args = ['batch', str(self.inputs), '--match', '*.txt', '--out', str(self.out), '--require-firmware']
        with patch.dict('os.environ', ATLAS_NATIVE='1'), redirect_stdout(io.StringIO()):
            self.assertEqual(main(args+['--inspect-only']), 1)
            self.assertEqual(main(args), 2)
        self.assertEqual(read_json(self.out/'batch.json')['totals']['with_asm_outside_known_loaders'], 0)

    def test_baseline_catches_lost_data_even_for_inputs_without_code(self):
        baseline = batch(self.inputs, self.out, inspect_only=True, pattern='*.txt')['index']
        data = read_json(baseline)
        key = digest(b'ignored')
        data['cases'][key].update(containers=['test_format'], observation_sha256=['a'*64])
        Path(baseline).write_text(json.dumps(data))
        args = ['batch', str(self.inputs), '--out', str(self.root/'new'), '--match', '*.txt',
                '--inspect-only', '--baseline', baseline]
        stream = io.StringIO()
        with patch.dict('os.environ', ATLAS_NATIVE='1'), redirect_stdout(stream):
            self.assertEqual(main(args), 3)
        report = json.loads(stream.getvalue())['comparison']
        self.assertEqual(report['lost'], 0)
        self.assertEqual(report['regressions'], [key])
        self.assertEqual(report['coverage_changes'][key]['containers']['lost'], ['test_format'])
        self.assertEqual(report['coverage_changes'][key]['observation_sha256']['lost'], ['a'*64])

    def test_pins_follow_geometry_and_data_across_changed_ids(self):
        module = dict(sha256='b'*64, language='thumb', backed=[dict(va=4096, file_offset=128, size=8192)])
        obs = dict(artifact='m001', artifact_sha256='a'*64, file_offsets=[128], size=20)
        before = _coverage_pins(dict(observations=[obs], modules={'m001':module}), {})
        data = dict(observations=[dict(obs, artifact='m002')], modules={'m002':module})
        self.assertEqual(_coverage_pins(data, {}), before)
        limited = _coverage_pins(data, {'m002':'boot_loader'})
        self.assertNotEqual(limited['map_sha256'], before['map_sha256'])
        data['observations'][0]['size'] = 32
        module['backed'][0]['va'] = 0
        changed = _coverage_pins(data, {})
        self.assertNotEqual(before['observation_sha256'], changed['observation_sha256'])
        self.assertNotEqual(before['map_sha256'], changed['map_sha256'])

    def test_shareable_baseline_omits_local_names_and_detects_changed_proposals(self):
        result = batch(self.inputs, self.out, **self.options)
        baseline = self.out/'baseline.json'
        data = read_json(baseline)
        self.assertTrue(data['complete'])
        self.assertNotIn('a space.bin', baseline.read_text())
        self.assertNotIn(str(self.inputs), baseline.read_text())
        case = data['cases'][digest(elf())]
        self.assertNotIn('files', case)
        self.assertNotIn('index', case)
        self.assertEqual(len(case['candidate_sha256']), 1)
        index = read_json(result['index'])
        document = read_json(self.out/index['cases'][digest(elf())]['index'])
        candidate = document['artifacts'][0]['candidates'][0]
        self.assertEqual(candidate['regions'][0]['va'], 0x1000)
        self.assertIn('x', candidate['regions'][0]['permissions'])
        candidate['regions'][0]['va'] = 0x8000
        self.assertNotEqual(_coverage_pins(document, {})['candidate_sha256'], case['candidate_sha256'])
        check = batch(self.inputs, self.root/'fresh', baseline=baseline, **self.options)
        self.assertEqual(check['comparison']['regressions'], [])

    def test_integrity_pins_track_signed_bounds_and_each_checked_record(self):
        source = dict(id='m000', sha256='d'*64, parent=None, signed_ranges=[dict(offset=128, size=8192)],
                      transport_metadata=dict(descriptor_crc_count=2, header_crc_count=1))
        document = dict(observations=[], artifacts=[source])
        before = _coverage_pins(document, {})['integrity_sha256']
        self.assertEqual(len(before), 4)
        source['id'] = 'm003'
        self.assertEqual(_coverage_pins(document, {})['integrity_sha256'], before)
        source['signed_ranges'][0]['size'] -= 1
        self.assertNotEqual(_coverage_pins(document, {})['integrity_sha256'], before)
        source['transport_metadata']['descriptor_crc_count'] -= 1
        self.assertEqual(len(_coverage_pins(document, {})['integrity_sha256']), 3)
        source['transport_metadata'] = dict(prefix_sha256_count=2, group_sha256_count=3)
        self.assertEqual(len(_coverage_pins(document, {})['integrity_sha256']), 6)

    def test_pinned_extents_keep_offsets_and_aliases_without_discovery_ids(self):
        root = dict(id='m000', sha256='a'*64, parent=None)
        child = dict(id='m001', sha256='b'*64, parent='m000', size=64,
                     location=dict(kind='parent_file_extent', parent_file_offset=80))
        alias = dict(artifact='m001', location=dict(kind='parent_file_extent', parent_file_offset=16))
        root['member_aliases'] = [alias]
        before = _coverage_pins(dict(observations=[], artifacts=[root, child]), {})
        self.assertEqual(len(set(before['extent_sha256'])), 2)
        del root['member_aliases']
        repeated = dict(child, id='m003', location=alias['location'])
        after = dict(observations=[], artifacts=[root, child, repeated])
        self.assertEqual(_coverage_pins(after, {}), before)
        repeated['location']['parent_file_offset'] += 1
        self.assertNotEqual(_coverage_pins(after, {}), before)
