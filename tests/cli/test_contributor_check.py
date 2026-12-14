"""Contributor workflow tests run without starting a nested container."""
from contextlib import chdir, redirect_stdout, redirect_stderr
import io
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from atlas_re.cli.contributor import _snapshot
from atlas_re.run import main
from atlas_re.validator import validate


def invoke(*args):
    with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
        status = main(list(map(str, args)))
    return status, json.loads(out.getvalue())


class ResultsTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        self.source = self.work/'atlas-re/devices/model_rev'
        self.repo = self.work/'atlas-results'
        (self.repo/'.git').mkdir(parents=True)
        shutil.copytree(Path(__file__).resolve().parents[2]/'examples/device_fixture', self.source)

    def transfer(self):
        with chdir(self.work/'atlas-re'):
            return invoke('validate', 'devices/model_rev', '--to-results')

    def test_refresh_creates_a_new_copy_without_clobbering_inputs_or_unrelated_files(self):
        compact = self.source.with_name('offline')
        code, result = invoke('refresh', self.source, '--out', compact)
        self.assertEqual(code, 0, result)
        self.assertTrue(result['validation']['ok'] and result['packed'])
        self.assertEqual(result['mode'], 'static')
        redirect = self.source.with_name('redirect')
        redirect.symlink_to(compact, target_is_directory=True)
        for subdir in (self.source, compact, redirect, self.source/'nested'):
            with self.subTest(subdir=subdir):
                self.assertNotEqual(invoke('refresh', self.source, '--out', subdir)[0], 0)
        self.assertFalse((self.source/'nested').exists())
        self.assertTrue(validate(self.source)['ok'] and validate(compact)['ok'])
        compact_target = self.source.with_name('second')
        for extra in ('private.iso', '.hidden'):
            (self.source/extra).write_bytes(b'local')
            self.assertNotEqual(invoke('refresh', self.source, '--out', compact_target)[0], 0)
            (self.source/extra).unlink()
        (self.source/'extra').symlink_to(self.source/'README.md')
        self.assertNotEqual(invoke('refresh', self.source, '--out', compact_target)[0], 0)
        self.assertFalse(compact_target.exists())
        self.assertFalse(list(compact_target.parent.glob('.atlas-refresh-*')))

    def test_validate_to_results_copies_one_complete_self_contained_dossier(self):
        (self.source.parent/'private.iso').write_bytes(b'local')
        code, result = self.transfer()
        self.assertEqual(code, 0, result)
        target = self.repo/'devices/model_rev'
        self.assertEqual(Path(result['results']), target)
        self.assertEqual(result['mode'], 'static')
        self.assertEqual(sorted(self.repo.iterdir()), [self.repo/'.git', self.repo/'devices'])
        self.assertEqual(list(target.parent.iterdir()), [target])
        self.assertTrue(result['copied'])
        self.assertEqual(self.transfer(), (0, dict(result, copied=False)))
        shutil.rmtree(self.source)
        self.assertTrue(validate(target)['ok'])

    def test_validate_to_results_leaves_no_partial_or_unlisted_data(self):
        extra = self.source/'private.iso'
        extra.write_bytes(b'never copy')
        self.assertEqual(self.transfer()[0], 1)
        extra.unlink()
        extra.symlink_to(self.source/'README.md')
        self.assertEqual(self.transfer()[0], 1)
        extra.unlink()
        (self.source/'README.md').write_text('changed')
        self.assertEqual(self.transfer()[0], 1)
        self.assertEqual(list(self.repo.iterdir()), [self.repo/'.git'])

    def test_validate_to_results_refuses_missing_checkout_and_redirected_destinations(self):
        self.assertEqual(invoke('validate', self.source, '--to-results', self.work/'other')[0], 1)
        (self.repo/'devices').symlink_to(self.source.parent, target_is_directory=True)
        self.assertEqual(self.transfer()[0], 1)
        self.assertFalse((self.work/'other').exists())

    def test_validate_to_results_does_not_replace_changes_inside_the_destination(self):
        self.assertEqual(self.transfer()[0], 0)
        note = self.repo/'devices/model_rev/README.md'
        note.write_text('reviewer edits')
        code, result = self.transfer()
        self.assertEqual(code, 1)
        self.assertIn('overwrite', result['error'])
        self.assertEqual(note.read_text(), 'reviewer edits')


class ContributorTests(unittest.TestCase):
    def test_snapshot_contains_test_inputs_and_excludes_local_work(self):
        with tempfile.TemporaryDirectory() as name:
            target = Path(name)
            _snapshot(Path(__file__).resolve().parents[2], target)
            for path in ('tests/contributor_smoke.py', 'tests/discovery_smoke.py', 'tests/fixtures/discovery.elf',
                         'atlas_re/resources/templates/subsystem.md', 'atlas_re/resources/controllers.yaml',
                         'run.py', 'SKILL.md', '.codex/hooks.json',
                         'atlas_re/decoders/__init__.py', 'examples/decoder/family.py'):
                self.assertTrue((target/path).exists(), path)
            for path in ('devices', 'inputs', '.atlas-re', '.git', '.venv', 'tests/evidence', 'MX500_M3CR023_update.iso'):
                self.assertFalse((target/path).exists(), path)

    @patch.dict('os.environ', ATLAS_NATIVE='1')
    @patch('atlas_re.cli.contributor.subprocess.run')
    def test_selection_and_failed_stage(self, run):
        run.return_value = subprocess.CompletedProcess([], 0)
        code, result = invoke('check', '--quick', 'test_smi*.py')
        self.assertEqual(code, 0)
        self.assertEqual(result['passed'], ['profiles', 'unit'])
        self.assertEqual(run.call_args.args[0][-2:], ['-p', 'test_smi*.py'])
        self.assertEqual(invoke('check', '--example'), (0, dict(status='OK', passed=['decoder_example'])))
        self.assertEqual(invoke('check')[1]['passed'], ['profiles', 'unit', 'decoder_example', 'ghidra', 'discovery'])
        run.reset_mock()
        self.assertEqual(invoke('check', '--quick', 'test_no_such_test_9919.py')[0], 1)
        run.assert_not_called()
        run.return_value = subprocess.CompletedProcess([], 2)
        self.assertEqual(invoke('check'), (1, dict(status='ERROR', failed='profiles', passed=[])))
        self.assertEqual(run.call_count, 1)
