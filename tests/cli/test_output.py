"""Terminal summaries, machine-readable reports, exit codes and progress."""
import io
import json
import os
import shlex
import subprocess
import tempfile
import unittest
from contextlib import chdir, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from atlas_re.cli.inspection_summary import scan_summary, summary
from atlas_re.cli.progress import emit, worker_channel
from atlas_re.common import read_json
from atlas_re.run import main
from atlas_re.scan import inspect_source


class ScanOutput(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source = self.root/'opaque.bin'
        self.source.write_bytes(b'unknown'*128)
        self.enterContext(patch.dict(os.environ, ATLAS_NATIVE='1'))

    def run_scan(self, name, *flags, tty=False):
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            err.isatty = lambda: tty
            code = main([str(self.source), '--out', str(self.root/name), '--require-firmware', *flags])
            return code, out.getvalue(), err.getvalue()

    def test_strict_gate_and_paths_survive_summary_and_tty_detection(self):
        code, raw, quiet = self.run_scan('json')
        self.assertEqual((code, quiet), (2, ''))
        report = json.loads(raw)
        self.assertTrue(report['detached']['ok'])
        code, text, log = self.run_scan('text', '--summary', tty=True)
        self.assertEqual(code, 2)
        self.assertIn('[Atlas]', log)
        self.assertNotIn('[Atlas]', text)
        self.assertIn(report['source_sha256'], text)
        self.assertIn(str(self.root/'text/simulator.json'), text)
        self.assertIn('unknowns.md', text)
        self.assertIn('atlas-results', text)
        self.assertIn(f"./run.py validate {self.root/'text'} --to-results", text)
        self.assertNotIn('0/0', text)
        self.assertTrue(self.run_scan('forced', '--progress')[2])
        self.assertFalse(self.run_scan('quiet', '--no-progress', tty=True)[2])

    def test_handoff_command_uses_the_local_dossier_and_quotes_its_name(self):
        _, raw, _ = self.run_scan('original')
        report = json.loads(raw)
        index = read_json(report['index'])
        cases = [('devices/demo', 'devices/demo'), ("devices/SSD 'a' $x", "devices/SSD 'a' $x"),
                 ('-name', './-name'), ('controls\x1b[2J\n', 'DIR')]
        with chdir(self.root):
            for name, expected in cases:
                report['index'] = str(self.root/name/'simulator.json')
                line = scan_summary(report, index).splitlines()[-1]
                self.assertEqual(shlex.split(line), ['./run.py', 'validate', expected, '--to-results'])

    def test_docker_receives_json_mode_and_only_final_path_is_printed(self):
        # Prepare real output, then stand in for the Docker runtime.
        _, raw, _ = self.run_scan('before')
        def launch(argv, **kwargs):
            self.assertNotIn('--summary', argv)
            self.assertIn('--progress', argv)
            staging, = [v.removesuffix(':/publication') for v in argv if v.endswith(':/publication')]
            (self.root/'before').rename(Path(staging)/'dossier')
            return subprocess.CompletedProcess(argv, 2, stdout=raw)

        with (patch.dict(os.environ, ATLAS_NATIVE='0', ATLAS_IMAGE='atlas-test'),
              patch('atlas_re.run.ghidra_dir', return_value=None),
              patch('atlas_re.cli.launcher.subprocess.run', side_effect=launch)):
            code, text, _ = self.run_scan('after', '--summary', '--progress')
        self.assertEqual(code, 2)
        self.assertIn(str(self.root/'after/simulator.json'), text)
        self.assertNotIn(str(self.root/'before'), text)
        self.assertNotIn('/publication', text)

    def test_loader_only_and_tests_remain_explicit(self):
        _, raw, _ = self.run_scan('flags')
        result = json.loads(raw)
        index = read_json(result['index'])
        result.update(loader_only=True, experiment_cases=2, index='unsafe\x1b[2J\npath')
        result['validation'].update(instruction_tests={'status': 'INCOMPLETE'}, asm_instructions=100)
        index['coverage']['functions'].update(archived_functions=7, recognized_functions=8)
        text = scan_summary(result, index)
        for expected in ('7/8', 'INCOMPLETE', 'только в известных загрузчиках', 'unsafe?[2J?path'):
            self.assertIn(expected, text)

    @unittest.skipUnless(os.name == 'posix', 'only POSIX workers inherit progress descriptors')
    def test_descriptor_is_private_and_closed_after_start(self):
        with tempfile.TemporaryFile('w+') as dest, redirect_stderr(dest):
            with worker_channel(True) as fd:
                self.assertNotEqual(fd, dest.fileno())
                os.write(fd, b'm000')
            with self.assertRaises(OSError):
                os.fstat(fd)
            dest.seek(0)
            self.assertEqual(dest.read(), 'm000')
        emit(dest, 'closed')
        with redirect_stderr(io.StringIO()), worker_channel(True) as fd:
            self.assertIsNone(fd)


FIXTURE = Path(__file__).resolve().parents[2]/'examples/fixture.elf'


class InspectionSummary(unittest.TestCase):
    @patch.dict(os.environ, {}, clear=True)
    @patch('atlas_re.run.ghidra_dir', return_value=None)
    @patch('atlas_re.cli.launcher.run_isolated', return_value=0)
    def test_pip_install_can_inspect_without_compose_and_respects_forced_isolation(self, isolated, ghidra):
        with tempfile.TemporaryDirectory() as root:
            installed = str(Path(root)/'atlas_re/run.py')
            args = ['inspect', str(FIXTURE)]
            with patch('atlas_re.run.__file__', installed), redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(args), 0)
                self.assertEqual(json.loads(out.getvalue())['candidates'], ['m000'])
                self.assertEqual(main([*args, '--summary']), 0)
                self.assertIn('atlas-re inspect SOURCE', out.getvalue())
                isolated.assert_not_called()
                for env in ({'ATLAS_IMAGE': 'offline'}, {'ATLAS_NATIVE': '0'}):
                    with patch.dict(os.environ, env):
                        self.assertEqual(main(args), 0)
                self.assertEqual(main([*args, '--decoder', 'trusted-reader']), 0)
                self.assertEqual(main(['scan', str(FIXTURE)]), 0)
                self.assertEqual(isolated.call_count, 4)

    def test_only_human_mode_changes_stdout(self):
        def run(*extra):
            with patch.dict(os.environ, ATLAS_NATIVE='1'), redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(['inspect', str(FIXTURE), *extra]), 0)
            return out.getvalue()
        report = json.loads(run())
        message = run('--summary')
        self.assertEqual(message.strip(), summary(report))
        for expected in [report['source_sha256'], 'm000', '0x1000', 'require-firmware', 'Ghidra ещё']:
            self.assertIn(expected, message)
        self.assertNotIn('--member', message)

    def test_escaped_names_bounded_output_and_one_fragment_to_extract(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)/'input.zip'
            with ZipFile(source, 'w') as archive:
                for i in range(20):
                    archive.writestr(str(i)+'\x1b[2J\n\u202e'+'x'*500, bytes([i])*100)
            report = inspect_source(source, {})
            text = summary(report)
            self.assertLess(len(text.splitlines()), 23)
            self.assertNotIn('\x1b', text)
            self.assertNotIn('\u202e', text)
            self.assertNotIn('x'*64, text)
            self.assertIn('Ещё 14', text)
            self.assertIn('--member '+report['targets'][0]['artifact'], text)

    def test_companion_hint_and_boot_scope(self):
        report = inspect_source(FIXTURE, {})
        report['code_scope']['m000'] = 'boot_loader'
        self.assertIn('только известные загрузчики', summary(report))
        report['candidates'] = []
        record, = report['artifacts']
        record['transport_metadata'] = dict(required_peer='v001_resident')
        report['targets'] = [dict(artifact='m000', name='isolated', size=65536, needs='companion')]
        message = summary(report)
        self.assertIn('V001', message)
        self.assertIn('банки этого выпуска', message)
        self.assertNotIn('--require-firmware', message)
