"""CLI setup diagnostics never pull an image or ask for a firmware input."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

from atlas_re.cli.doctor import diagnose
from atlas_re.cli.launcher import image_name
from atlas_re.run import main


def result(text='', code=0):
    return subprocess.CompletedProcess([], code, stdout=text, stderr='')


class DoctorTests(unittest.TestCase):
    def test_from_checkout_with_standard_library_alone(self):
        path = Path(__file__).resolve().parents[2]/'run.py'
        proc = subprocess.run([sys.executable, '-S', str(path), '--help'], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn('[scan] SOURCE', proc.stdout)
        self.assertIn('examples/fixture.elf', proc.stdout)
        self.assertIn('validate', proc.stdout)
        self.assertNotIn('{new-decoder,', proc.stdout)

    @patch.dict('os.environ', ATLAS_NATIVE='1')
    def test_native_missing_ghidra(self):
        with patch('atlas_re.run.ghidra_dir', return_value=None), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(['doctor']), 1)
        report = json.loads(out.getvalue())
        self.assertIn('Ghidra 12.2', report['runtime']['missing'])
        self.assertIn('ATLAS_NATIVE=0', report['next'])

    @patch.dict('os.environ', ATLAS_IMAGE='')
    @patch('atlas_re.cli.doctor.shutil.which', return_value='/usr/bin/docker')
    @patch('atlas_re.cli.doctor.image_name', return_value='atlas-local')
    @patch('atlas_re.cli.doctor._command')
    def test_image_missing_and_engine_unreachable(self, command, name, which):
        command.side_effect = [result('2.0'), result('29.0'), result(code=1)]
        out = diagnose(None, isolated=True)
        self.assertEqual(out['status'], 'NEEDS_BUILD')
        self.assertIn('compose build', out['next'])
        self.assertEqual(command.call_count, 3)
        command.side_effect = [result('2.0'), result(code=1)]
        out = diagnose(None, isolated=True)
        self.assertEqual(out['status'], 'ERROR')
        self.assertIn('docker version', out['next'])
        which.return_value = None
        self.assertEqual(diagnose(None, isolated=True)['status'], 'ERROR')

    @patch.dict('os.environ', ATLAS_IMAGE='my-offline-image')
    @patch('atlas_re.cli.doctor.shutil.which', return_value='/usr/bin/docker')
    @patch('atlas_re.cli.doctor._command')
    def test_runtime_checks_without_compose_or_automatic_downloads(self, command, which):
        command.side_effect = [result('29.0'), result('sha256:0123'), result('{"runtime":{"missing":[]}}')]
        out = diagnose(None, isolated=True)
        self.assertEqual((out['status'], out['image']), ('OK', 'my-offline-image'))
        argv = command.call_args.args[0]
        self.assertIn('--pull=never', argv)
        self.assertEqual(argv[argv.index('--network')+1], 'none')
        self.assertEqual([x for x in argv if x.endswith(':ro')], [str(Path(__file__).resolve().parents[2])
                                                                 +'/atlas_re:/repo/atlas_re:ro'])
        self.assertNotIn('compose', str(command.call_args_list))
        command.side_effect = [result('29.0'), result('id'), result('invalid image', 1)]
        self.assertEqual(diagnose(None, isolated=True)['status'], 'ERROR')

    @patch.dict('os.environ', ATLAS_IMAGE='--wrong')
    def test_image_is_not_an_option(self):
        with self.assertRaisesRegex(ValueError, 'ATLAS_IMAGE'):
            image_name(Path.cwd())

    @patch.dict('os.environ', ATLAS_NATIVE='0')
    @patch('atlas_re.cli.launcher.run_isolated', return_value=0)
    def test_scan_shorthand_accepts_options_first(self, run):
        self.assertEqual(main(['--out', 'new', '--require-code', 'example.bin']), 0)
        args = run.call_args.args[0]
        self.assertEqual((args.command, args.source, args.out, args.require_code), ('scan', 'example.bin', 'new', True))
