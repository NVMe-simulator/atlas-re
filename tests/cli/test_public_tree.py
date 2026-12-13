import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from scripts.check_public_tree import check

ROOT = Path(__file__).resolve().parents[2]


class PublicTreeTests(unittest.TestCase):
    def test_detects_replay_bytes_in_exports_and_nested_reports(self):
        record = {'evidence': {'code': {'member_offset': 0, 'size': 2, 'hex': '00ff'}}}
        for content in (record, {'results': [record]}):
            with self.subTest(content=content):
                self.assertEqual(check('renamed.json', json.dumps(content).encode()),
                                 'embedded firmware bytes in JSON')
        del record['evidence']['code']['hex']
        self.assertIsNone(check('recipe.json', json.dumps(record).encode()))
        self.assertIsNone(check('scenario.json', b'{"memory": [{"address": 1, "hex": "00ff"}]}'))
        self.assertIsNotNone(check('broken.json', b'{"broken":'))

    def test_rejects_private_paths_and_modified_fixture(self):
        self.assertIn('atlas-results', check('reports/model_rev/simulator.json', b'{}'))
        self.assertIsNone(check('examples/device_fixture/simulator.json', b'{}'))
        self.assertIsNotNone(check('atlas-results/README.md', b'local clone'))
        for path in ('update.iso','sample.cab','.atlas-re/current','data/secret.pem','inputs/wrapped.fw',
                     'devices/personal/provenance.json', 'tests/evidence/local.md', 'releases/notes.txt'):
            self.assertIsNotNone(check(path,b'public text'))
        approvals = b'[mcp_servers.atlas_rw.tools.function]\napproval_mode = "approve"'
        self.assertIsNotNone(check('.codex/config.toml', approvals))
        self.assertIsNotNone(check('examples/fixture.elf',b'wrong'))
        self.assertIsNone(check('examples/fixture.elf',(ROOT/'examples/fixture.elf').read_bytes()))

    @unittest.skipUnless(shutil.which('git'), 'requires Git CLI')
    def test_history_catches_deleted_files_even_after_a_clean_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            def git(*args):
                return subprocess.check_output(['git', '-c', 'user.name=Test', '-c', 'user.email=test@example.com',
                                                '-c', 'commit.gpgsign=false', *args], cwd=tmp, text=True).strip()

            git('init', '-q')
            git('commit', '-qm', 'base', '--allow-empty')
            base = git('rev-parse', 'HEAD')
            path = Path(tmp)/'old.json'
            path.write_text('{"evidence":{"section":{"member_offset":10,"hex":"face"}}}')
            git('add', path.name)
            git('commit', '-qm', 'accident')
            bad = git('rev-parse', 'HEAD')
            git('rm', '-q', path.name)
            git('commit', '-qm', 'clean')
            cmd = [sys.executable, str(ROOT/'scripts/check_public_tree.py')]
            self.assertEqual(subprocess.run(cmd, cwd=tmp, capture_output=True).returncode, 0)
            proc = subprocess.run([*cmd, '--since', base], cwd=tmp, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 1)
            self.assertIn(bad[:12], proc.stderr)
            self.assertIn(path.name, proc.stderr)
            self.assertNotIn('face', proc.stderr.replace(bad[:12], ''))

    @unittest.skipUnless(shutil.which('git'), 'requires Git CLI')
    def test_checks_index_not_local_copy_and_does_not_echo_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(['git','init','-q',tmp],check=True)
            p=Path(tmp)/'report.md'; value='github_pat_'+'A'*60
            p.write_text(value);subprocess.run(['git','add',p.name],cwd=tmp,check=True)
            p.write_text('replacement in the working tree')
            cmd=[sys.executable,str(ROOT/'scripts/check_public_tree.py')]
            proc=subprocess.run(cmd,cwd=tmp,capture_output=True,text=True)
            self.assertEqual(proc.returncode,1);self.assertIn('credential pattern',proc.stderr)
            self.assertNotIn(value,proc.stderr+proc.stdout)
            subprocess.run(['git','add',p.name],cwd=tmp,check=True)
            self.assertEqual(subprocess.run(cmd,cwd=tmp,capture_output=True).returncode,0)
