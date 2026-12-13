"""Worker limits, failure recovery and loopback RPC."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, call, patch

from atlas_re.common import command
from atlas_re.ghidra_worker import Backend
from atlas_re.workflow.backend import rpc, worker_environment


class WorkerTests(unittest.TestCase):
    def test_java_memory_defaults_and_explicit_configuration(self):
        for env, expected in (({}, '-Xmx1g'), ({'JAVA_TOOL_OPTIONS': '-Xmx2g'}, '-Xmx2g'),
                              ({'JAVA_TOOL_OPTIONS': '-Xmx2g', 'ATLAS_JAVA_OPTIONS': '-Xmx3g'}, '-Xmx3g')):
            with self.subTest(env=env), patch.dict(os.environ, env, clear=True):
                self.assertIn(expected, worker_environment()['JAVA_TOOL_OPTIONS'])
                self.assertEqual(os.environ, env)

    def setUp(self):
        self.module = dict(id='m005', name='bank', analysis=dict(format='elf'))
        self.b = Backend.__new__(Backend)
        self.b.config = {}
        self.b.probes = []
        self.b.open = Mock()

    def test_retries_only_the_timed_out_module_from_scratch(self):
        self.b.open.side_effect = [TimeoutError(), 'recovered']
        self.assertEqual(self.b.analyze(self.module, 'selected'), 'recovered')
        self.assertEqual(self.b.open.call_args_list, [call(self.module, '_final', 'selected'),
                                                      call(self.module, '_retry', 'selected', timeout=360)])
        self.assertEqual(self.b.probes[0]['reason'], 'timeout_retry')

    def test_cancellation_cannot_silently_remove_a_bank_from_publication(self):
        self.b.triage = dict(modules=[self.module])
        self.b.programs = {'m001': 'already open'}
        self.b.languages = lambda: []
        self.b.open.side_effect = TimeoutError()
        with tempfile.TemporaryDirectory() as name:
            self.b.work = Path(name)
            with self.assertRaisesRegex(TimeoutError, 'm005'):
                self.b.prepare()
        self.assertEqual(self.b.open.call_count, 2)

    def test_respect_explicit_timeout_and_other_errors(self):
        self.b.config = dict(analysis_timeout=3)
        self.b.open.side_effect = TimeoutError()
        self.assertRaises(TimeoutError, self.b.analyze, self.module)
        self.b.open.assert_called_once()
        self.b.config = {}
        self.b.open.side_effect = ValueError('invalid map')
        self.assertRaises(ValueError, self.b.analyze, self.module)
        self.assertEqual(self.b.open.call_count, 2)


class TransportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)


    def test_timeout(self):
        with self.assertRaises(TimeoutError):
            command([sys.executable, '-c', 'import time; time.sleep(20)'], self.root, timeout=.1)

    def test_command_output_budget(self):
        with self.assertRaisesRegex(ValueError, 'output limit'):
            command([sys.executable, '-c', "print('x'*100000)"], self.root, max_bytes=100)

    def test_rpc_rejects_nonlocal(self):
        with self.assertRaisesRegex(ValueError, 'loopback'):
            rpc({'url': 'https://example.com', 'token': 'private'}, 'inventory')
