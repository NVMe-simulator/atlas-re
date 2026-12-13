import asyncio
import contextlib
import io
import json
import os
import random
import sys
import tempfile
import threading
import tomllib
import unittest
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import yaml
from atlas_re.workflow.backend import GhidraSession
from atlas_re.common import SUBSYSTEMS, canonical, digest, read_json, write_json
from atlas_re.ghidra_worker import Backend
from atlas_re.mcp_bridge import Bridge
from atlas_re.run import main
from atlas_re.workflow.state import current
from atlas_re.validator import validate
from scripts.role_guard import decision
from scripts.sync import ROOT, generate
from support import CODE, elf, export_for, make_verdict, sample, unknown


class Lifecycle(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.state = self.root / '.atlas-re/current'
        self.out = self.root / 'devices/disk'
        self.image = self.root / 'fixture.elf'
        self.image.write_bytes(elf())
        self.enterContext(patch.dict(os.environ, ATLAS_NATIVE='1'))
        self.enterContext(patch('atlas_re.workflow.navigation.utc_now', return_value=datetime(2026, 12, 10, tzinfo=timezone.utc)))
        self.enterContext(patch.object(GhidraSession, 'start', autospec=True, side_effect=self.start))
        self.rpc = self.enterContext(patch('atlas_re.flow.rpc', side_effect=self.call_worker))

    def start(self, worker):
        worker.session = {'modules': ['m000']}
        for filename in ('session.json', 'skeptic-session.json'):
            write_json(worker.work / filename, worker.session)
        return worker

    def call_worker(self, session, method):
        if method == 'shutdown':
            return {}
        self.assertEqual(method, 'freeze')
        work = session.parent
        triage = read_json(work / 'triage.json')
        module = triage['modules'][0]
        ex = export_for(work, module['path'], module['id'])
        ex['source_sha256'] = triage['artifacts'][0]['sha256']
        if module['analysis']['format'] == 'raw':
            item = ex['modules'][module['id']]
            item['backed'][0]['file_offset'] = 0
            item['load_status'] = 'user_override'
        write_json(work / 'ghidra-export.json', ex)
        return ex

    def cli(self, *args, error=False):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = main([*map(str, args), '--state', str(self.state)])
        result = json.loads(stdout.getvalue())
        self.assertEqual(rc == 0, not error, result)
        return result

    def prepare(self, *extra, source=None, error=False):
        return self.cli('prepare', source or self.image, '--out', self.out, *extra, error=error)

    def finish(self, with_gc=True):
        work, _ = current(self.state)
        reports = {k: unknown() for k in SUBSYSTEMS}
        if with_gc:
            reports['gc'] = sample()
        write_json(work / 'draft.json', reports)
        frozen = self.cli('freeze')
        self.assertEqual(frozen, self.cli('freeze'))
        self.assertEqual(set(read_json(work / 'skeptic_bundle.json')), {'draft', 'export', 'evidence'})
        draft = read_json(frozen['draft'])
        ex = read_json(frozen['export'])
        verdict = make_verdict(draft, ex)
        write_json(work / 'review-in.json', dict(verdict, draft_sha256='wrong'))
        self.cli('finalize', '--out', self.out, '--review', work / 'review-in.json', error=True)
        self.assertFalse(self.out.exists())
        write_json(work / 'review-in.json', verdict)
        result = self.cli('finalize', '--out', self.out, '--review', work / 'review-in.json')
        self.assertTrue(validate(self.out, ex)['ok'])
        self.assertTrue(result['validation']['ok'])
        self.assertEqual(current(self.state)[1]['phase'], 'DONE')
        self.assertEqual(self.cli('resume-plan')['next_action'], 'validate')
        self.rpc.assert_called_with(work / 'session.json', 'shutdown')
        return work

    def test_freeze_finalize_and_model(self):
        result = self.prepare('--controller', 'SM2258', '--model-name', 'Crucial MX500')
        self.assertEqual(result['status'], 'READY')
        self.assertEqual(result, self.prepare())
        work = self.finish()
        self.assertIn('Crucial MX500', (self.out / 'README.md').read_text())
        self.assertIn('SM2258', (self.out / 'README.md').read_text())
        self.assertEqual(read_json(work / 'before-skeptic-validation.json'), {})
        refs = read_json(work / 'draft-frozen.json')['gc']['proofs'][0]['evidence']
        self.assertIn('m000_fn_1000.c', refs)
        self.assertIn('m000_fn_1000.asm#L2-L3', refs)

    def test_opaque_blocked_same_contract(self):
        self.image.write_bytes(random.Random(27).randbytes(131072))
        result = self.prepare()
        self.assertEqual(result['status'], 'BLOCKED_REPRESENTATION_UNRESOLVED')
        self.assertEqual(result['diagnosis'], 'REPRESENTATION_UNRESOLVED')
        self.assertGreater(result['details']['artifacts'][0]['entropy'], 7.95)
        self.assertFalse(self.out.exists())
        self.cli('finalize', '--out', self.out, '--blocked')
        self.assertTrue(validate(self.out)['ok'])
        self.assertEqual({p.stem for p in (self.out / 'subsystems').glob('*.md')}, set(SUBSYSTEMS))
        self.assertEqual(list((self.out / 'evidence').iterdir()), [])
        self.rpc.assert_not_called()

    def test_url_retry_override_and_finalize(self):
        requests = []
        class Server(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass
            def do_GET(self):
                requests.append(self.path)
                if not self.headers.get('User-Agent', '').startswith('atlas-re/'):
                    self.send_error(403)
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(CODE + bytes(56))
        with ThreadingHTTPServer(('127.0.0.1', 0), Server) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            url = f'http://127.0.0.1:{server.server_port}/fw.bin'
            try:
                first = self.prepare(source=url)
                self.assertEqual(first['status'], 'BLOCKED_LOAD_MAP_UNRESOLVED')
                with patch('atlas_re.triage.Extractor.extract', side_effect=AssertionError('re-extracted')):
                    ready = self.prepare('--isa', 'arm', '--base', '0x1000', source=url)
            finally:
                server.shutdown()
                thread.join()
        self.assertEqual(requests, ['/fw.bin'])
        self.assertEqual(ready['status'], 'READY')
        self.assertEqual(Path(first['work']).parent, Path(ready['work']).parent)
        self.assertEqual(first['session_clock']['started_at_utc'], ready['session_clock']['started_at_utc'])
        self.assertEqual(first['session_clock']['deadline_utc'], ready['session_clock']['deadline_utc'])
        work = self.finish()
        self.assertIn(url, (self.out / 'README.md').read_text())
        self.assertEqual(read_json(work / 'accepted.json')['gc']['status'], 'inferred')

    def test_stage_one_blocked_retry_module_override(self):
        self.image.write_bytes(CODE + bytes(56))
        def blocked(worker):
            write_json(worker.work / 'probes.json', [{'candidate': {'base': 0}, 'accepted': False}])
            write_json(worker.work / 'blocked.json', {'reason': 'load_map_unresolved'})
            raise RuntimeError('probe failed')
        with patch.object(GhidraSession, 'start', new=blocked):
            first = self.prepare('--module-override', 'm000:arm:0')
        self.assertFalse(first['details']['probes'][0]['accepted'])
        ready = self.prepare('--module-override', 'm000:ARM:LE:32:v7:0x1000')
        self.assertEqual(ready['status'], 'READY')
        self.finish()

    def test_opaque_retry_decoded(self):
        self.image.write_bytes(random.Random(2).randbytes(131072))
        self.assertEqual(self.prepare('--isa', 'arm', '--base', '0x1000')['status'], 'BLOCKED_REPRESENTATION_UNRESOLVED')
        decoded = self.root / 'decoded.elf'
        decoded.write_bytes(elf())
        self.assertEqual(self.prepare('--decoded', decoded)['status'], 'READY')
        self.finish(with_gc=False)

    def test_publication_requires_snapshot_and_review(self):
        self.prepare()
        self.cli('freeze', error=True)
        self.cli('finalize', '--out', self.out, '--blocked', error=True)
        self.assertFalse(self.out.exists())
        other = self.root / 'different.elf'
        other.write_bytes(elf())
        self.prepare(source=other, error=True)

    def test_existing_out_not_overwritten(self):
        self.out.mkdir(parents=True)
        (self.out / 'mine').write_text('keep')
        self.prepare(error=True)
        self.assertEqual((self.out / 'mine').read_text(), 'keep')

    def test_override_option_errors(self):
        for bad in [('--isa', 'arm'), ('--module-override', 'm001:arm:0', '--module-override', 'm001:thumb:0'),
                    ('--module-override', 'm000:arm:0'), ('--key-file', 'no_decoder')]:
            with self.subTest(bad=bad):
                self.prepare(*bad, error=True)

    def test_skeptic_bounds_and_token(self):
        ready = self.prepare()
        work = Path(ready['work'])
        ro = Bridge(self.state, True)
        with self.assertRaisesRegex(ValueError, 'phase'):
            ro.call('inventory', {'module': 'm000'})
        write_json(work / 'draft.json', {k: unknown() for k in SUBSYSTEMS})
        self.cli('freeze')
        for path in ('meta.json', '../draft.json', 'evidence/../../session.json', str(work / 'session.json')):
            with self.subTest(path=path), self.assertRaises(ValueError):
                ro.call('read_artifact', {'path': path})
        with patch('atlas_re.mcp_bridge.rpc', return_value=[]) as mock:
            ro.call('inventory', {'module': 'm000'})
            mock.assert_called_once_with(work / 'skeptic-session.json', 'inventory', module='m000')
        self.assertEqual(ro.call('read_artifact', {'path': 'draft-frozen.json'})['sha256'],
                         current(self.state)[1]['draft_sha256'])
        with self.assertRaisesRegex(ValueError, 'phase'):
            Bridge(self.state, False).call('inventory', {'module': 'm000'})


class Stdio(unittest.TestCase):
    def test_live_pointer_without_reconnect(self):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / 'current'
            async def exercise():
                async with stdio_client(StdioServerParameters(command=sys.executable,
                        args=['-m', 'atlas_re.mcp_bridge', '--state', str(state), '--readonly'],
                        cwd=str(ROOT))) as (reader, writer):
                    async with ClientSession(reader, writer) as session:
                        await session.initialize()
                        self.assertNotIn('rename', {t.name for t in (await session.list_tools()).tools})
                        args = {'path': 'draft-frozen.json'}
                        self.assertTrue((await session.call_tool('read_artifact', args)).isError)
                        for i in range(2):
                            work = root / 'runs' / str(i)
                            write_json(work / 'draft-frozen.json', {'run': i})
                            write_json(work / 'meta.json', {'phase': 'FROZEN', 'draft_sha256': digest(canonical({'run': i}))})
                            write_json(state, {'work': str(work.relative_to(root))})
                            result = await session.call_tool('read_artifact', args)
                            self.assertFalse(result.isError, result)
                            self.assertEqual(json.loads(json.loads(result.content[0].text)['text'])['run'], i)
            asyncio.run(exercise())


class Profiles(unittest.TestCase):
    def test_sync_preserves_only_existing_matching_tool_preferences(self):
        from scripts.sync import tool_preferences
        cfg={'command':'docker','args':['old']}; old=dict(cfg,tools={'function':{'approval_mode':'approve'}})
        local={'mcp_servers':{'atlas_rw':old}}
        self.assertIn('tools.function',tool_preferences(local,'atlas_rw',cfg))
        self.assertEqual(tool_preferences(local,'atlas_ro',cfg),'')
        self.assertEqual(tool_preferences(local,'atlas_rw',dict(cfg,args=['new'])),'')
        self.assertEqual(tool_preferences({},'atlas_rw',cfg),'')

    def test_synchronization(self):
        for path, content in generate().items():
            self.assertEqual((ROOT / path).read_text(encoding='utf-8'), content, path)

    def test_five_mcp_configs(self):
        docker = generate()
        expected = json.loads(docker['.mcp.json'])['mcpServers']
        for f in ('.agents/mcp_config.json', '.kimi-code/mcp.json'):
            self.assertEqual(json.loads(docker[f])['mcpServers'], expected)
        codex = tomllib.loads(docker['.codex/config.toml'])
        for server, cfg in expected.items():
            self.assertEqual(cfg['command'], 'docker')
            self.assertEqual(cfg['args'].count('--readonly'), int(server == 'atlas_ro'))
            self.assertEqual(codex['mcp_servers'][server]['args'], cfg['args'])
            for version in (1, 2):
                oc = json.loads(generate(opencode=version)['opencode.json'])['mcp']
                servers = oc if version == 1 else oc['servers']
                self.assertEqual(servers[server]['command'], [cfg['command'], *cfg['args']])

    def test_role_permissions_and_sync_sources(self):
        for role, server in [('atlas-reverser', 'atlas_rw'), ('atlas-skeptic', 'atlas_ro')]:
            source = (ROOT / ('PROMPT_' + role.split('-')[1].upper() + '.md')).read_text()
            generated = generate()
            def header(path, version=1):
                _, front, body = generate(opencode=version)[path].split('---\n', 2)
                self.assertEqual(body.lstrip('\n'), source)
                return yaml.safe_load(front)
            for family in ['.claude', '.kimi-code']:
                cfg = header(f'{family}/agents/{role}.md')
                self.assertEqual(cfg['tools'], ['mcp__' + server + '__*'])
            agy = header(f'.agents/agents/{role}.md')
            self.assertEqual(agy['tools'], [])
            self.assertEqual([s['name'] for s in agy['mcpServers']], [server])
            oc = f'.opencode/agents/{role}.md'
            self.assertEqual(list(header(oc)['permission'].items()), [('*', 'deny'), (server + '_*', 'allow')])
            self.assertEqual([(r['action'], r['effect']) for r in header(oc, 2)['permissions']],
                             [('*', 'deny'), (server + '_*', 'allow')])
            cfg = tomllib.loads(generated[f'.codex/agents/{role}.toml'])
            self.assertFalse(cfg['features']['shell_tool'])
            self.assertEqual(cfg['developer_instructions'], source)
            for tool in ['Bash', 'apply_patch', 'mcp__external__read', 'mcp__atlas_rw__rename', 'mcp__atlas_ro__read_artifact']:
                rule = decision({'agent_type': role, 'tool_name': tool})
                self.assertEqual(bool(rule), not tool.startswith('mcp__' + server + '__'))
            opposite = 'atlas_rw' if server == 'atlas_ro' else 'atlas_ro'
            tool = 'mcp__' + opposite + '__inventory'
            event = dict(agent_type=role, tool_name=tool, tool_input={'module': '__atlas_role_probe__'})
            output = decision(event)['hookSpecificOutput']
            self.assertEqual(output['permissionDecision'], 'deny')
            self.assertIn(f'ATLAS_ROLE_GUARD {role} denied {tool}', output['permissionDecisionReason'])
        self.assertIn('PreToolUse', json.loads((ROOT / '.codex/hooks.json').read_text())['hooks'])

    def test_worker_freeze_permissions(self):
        b = object.__new__(Backend)
        b.frozen = False
        for method in ('freeze', 'shutdown', 'rename', 'annotate_pointer', 'python'):
            with self.subTest(method=method), self.assertRaises(ValueError):
                b.call(method, {}, readonly=True)
        b.frozen = True
        with self.assertRaisesRegex(ValueError, 'frozen'):
            b.call('annotate_pointer', {}, readonly=False)
