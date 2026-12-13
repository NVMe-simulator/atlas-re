import contextlib
import io
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from atlas_re.workflow.backend import GhidraSession
from atlas_re.workflow.candidates import command, ledger_path, ranked_leads
from atlas_re.workflow.checkpoint import resume_plan, restore_worker
from atlas_re.common import SUBSYSTEMS, canonical, digest, read_json, write_json
from atlas_re.flow import begin_pass, check_pass, finalize, freeze, prepare, revise
from atlas_re.ghidra_worker import Backend
from atlas_re.run import main
from atlas_re.workflow.state import current
from support import elf, export_for, make_verdict, sample, unknown


class NavigationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.image = self.root / 'input.elf'
        self.image.write_bytes(elf())
        self.out = self.root / 'device'
        self.state = self.root / 'current'
        self.now = datetime(2026, 12, 10, 12, tzinfo=timezone.utc)
        self.enterContext(patch.dict('os.environ', ATLAS_NATIVE='1'))
        self.enterContext(patch('atlas_re.workflow.navigation.utc_now', side_effect=lambda: self.now))
        def start(worker):
            self.now += timedelta(minutes=2)
            worker.session = dict(modules=['m000'], bounded_passes=True)
        self.enterContext(patch.object(GhidraSession, 'start', autospec=True, side_effect=start))
        self.enterContext(patch('atlas_re.flow.rpc', return_value={}))

    def prepare(self, **options):
        result = prepare(str(self.image), self.out, self.state, options)
        self.work = Path(result['work'])
        return result

    def test_prepare_time_includes_setup_and_deadline_is_advisory_after_resume(self):
        result = self.prepare()
        clock = result['session_clock']
        self.assertEqual(clock['budget_minutes'], 60)
        self.assertEqual(clock['elapsed_seconds'], 120)
        self.assertEqual(clock['remaining_seconds'], 58 * 60)
        self.assertEqual(clock['review_reserve_seconds'], 600)
        self.assertEqual(clock['analysis_remaining_seconds'], 48 * 60)
        self.assertEqual(result['progress']['remaining_sections'], [*SUBSYSTEMS, 'other'])
        self.assertIsNone(result['function_budget'])
        self.now += timedelta(hours=2)
        self.assertEqual(self.prepare(time_budget_minutes=60)['work'], result['work'])
        with self.assertRaises(ValueError):
            self.prepare(time_budget_minutes=30)
        task = begin_pass(self.state, 'gc')
        self.assertTrue(task['objectives'])
        self.assertIsNone(task['remaining_new_functions'])
        self.assertEqual(task['session_clock']['deadline_utc'], clock['deadline_utc'])
        self.assertEqual(task['session_clock']['remaining_seconds'], 0)
        self.assertEqual(current(self.state)[1]['phase'], 'READY')

    def test_cli_validates_positive_budget_options_before_start(self):
        for flag in ('--time-budget-minutes', '--function-budget'):
            for value in ('0', '-1'):
                with self.subTest(flag=flag, value=value), contextlib.redirect_stdout(io.StringIO()) as stdout:
                    rc = main(['prepare', str(self.image), '--state', str(self.state), flag, value])
                self.assertEqual(rc, 1)
                self.assertIn('must be positive', json.loads(stdout.getvalue())['error'])
                self.assertFalse(self.state.exists())
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            rc = main(['prepare', str(self.image), '--state', str(self.state), '--out', str(self.out),
                       '--time-budget-minutes', '15', '--function-budget', '2'])
        self.assertEqual(rc, 0)
        task = json.loads(stdout.getvalue())
        self.assertEqual((task['function_budget'], task['session_clock']['budget_minutes']), (2, 15))

    def test_checked_section_invalidated_on_edit_or_failed_recheck(self):
        self.prepare()
        draft = dict(gc=unknown(), scheduling=unknown())
        write_json(self.work / 'draft.json', draft)
        task = begin_pass(self.state, 'inventory')
        self.assertTrue(task['objectives'])
        self.assertEqual(task['progress']['unchecked_drafts'], ['gc', 'scheduling'])
        self.assertFalse(task['progress']['completed_sections'])
        self.assertEqual(check_pass(self.state, 'scheduling')['progress']['completed_sections'], ['scheduling'])
        draft['scheduling']['unknowns'].append('New question.')
        write_json(self.work / 'draft.json', draft)
        self.assertFalse(begin_pass(self.state, 'gc')['progress']['completed_sections'])
        self.assertEqual(check_pass(self.state, 'scheduling')['status'], 'OK')
        audit = dict(calls=[], function_counts={'m000': 256})
        write_json(self.work / 'search-audit.json', audit)
        result = check_pass(self.state, 'scheduling')
        self.assertEqual(result['status'], 'REFINEMENT_REQUIRED')
        self.assertFalse(result['progress']['completed_sections'])
        audit['calls'] = [dict(module='m000', method='function', opened_address=a, **{'pass': 'scheduling'})
                          for a in ('0x10', '0x20')]
        write_json(self.work / 'search-audit.json', audit)
        result = check_pass(self.state, 'scheduling')
        self.assertEqual(result['status'], 'PASS_LIMITED')
        self.assertEqual(result['progress']['completed_sections'], ['scheduling'])
        self.assertEqual(result['progress']['limited_sections'], ['scheduling'])

    def test_freeze_returns_newly_flagged_sections_to_the_lead(self):
        self.prepare()
        draft = {name: unknown() for name in SUBSYSTEMS}
        draft['other'] = dict(status='not_found', scope='fixture', findings=[], constants=[], structs=[], unknowns=[])
        write_json(self.work / 'draft.json', draft)
        self.assertEqual(check_pass(self.state, 'gc')['status'], 'OK')
        write_json(self.work / 'search-audit.json', dict(calls=[], function_counts={'m000': 256}))
        result = freeze(self.state)
        self.assertEqual(result['status'], 'REFINEMENT_REQUIRED')
        self.assertIn('gc', result['progress']['remaining_sections'])
        self.assertIn('gc', begin_pass(self.state, 'gc')['progress']['unchecked_drafts'])

    def test_partial_publication_reports_unsubmitted_sections(self):
        self.prepare()
        write_json(self.work / 'draft.json', {'gc': unknown()})
        export = export_for(self.work, self.image)
        with patch('atlas_re.flow.rpc', return_value=export):
            frozen = freeze(self.state, allow_limited=True)
        skipped = [name for name in (*SUBSYSTEMS, 'other') if name != 'gc']
        self.assertEqual(frozen['coverage']['unsubmitted_sections'], skipped)
        self.assertEqual(frozen['progress']['remaining_sections'], skipped)
        self.assertEqual(frozen['progress']['unchecked_drafts'], [])
        verdict = self.work/'verdict.json'
        write_json(verdict, make_verdict(read_json(frozen['draft']), export))
        done = finalize(self.state, self.out, verdict)
        self.assertEqual(done['coverage']['unsubmitted_sections'], skipped)
        self.assertEqual(read_json(self.out/'simulator.json')['coverage']['unsubmitted_sections'], skipped)
        self.assertIn('Разделы без представленного результата — ' + ', '.join(skipped),
                      (self.out/'README.md').read_text())
        self.now += timedelta(days=1)
        self.assertEqual(finalize(self.state, self.out, verdict)['session_clock'], done['session_clock'])

    def test_all_negative_freeze_explicitly_requests_a_local_operation(self):
        self.prepare()
        draft = {name: unknown() for name in SUBSYSTEMS}
        draft['other'] = dict(status='not_found', scope='sample', findings=[], constants=[], structs=[], unknowns=[])
        write_json(self.work / 'draft.json', draft)
        self.assertIn('reconstruction', freeze(self.state)['subsystems']['other'])
        with patch('atlas_re.flow.rpc', return_value=export_for(self.work, self.image)):
            result = freeze(self.state, allow_limited=True)
        self.assertEqual(result['status'], 'FROZEN')
        self.assertIn('C и ASM', ' '.join(read_json(result['draft'])['other']['unknowns']))

    def test_worker_free_openings_and_resumed_numeric_ceiling(self):
        self.prepare()
        backend = object.__new__(Backend)
        backend.work, backend.frozen, backend.active_pass, backend.search_calls = self.work, False, 'gc', []
        backend.function = lambda module, address: dict(address=hex(int(address, 0) & ~3))
        backend.write_search_audit = lambda: write_json(self.work / 'search-audit.json', dict(calls=backend.search_calls))
        def open_function(addr, *, readonly=False):
            return backend.call('function', dict(module='m000', address=hex(addr)), readonly=readonly)
        for i in range(32):
            open_function(i * 4)
        self.assertEqual(begin_pass(self.state, 'gc')['opened_functions'], 32)
        # Older READY workspaces can have the effective numeric ceiling only in meta.
        _, meta = current(self.state)
        del meta['session_clock']
        meta['function_budget'] = 32
        write_json(self.work / 'meta.json', meta)
        self.assertIsNone(self.prepare(function_budget=32)['session_clock'])
        with patch.object(backend, 'api') as api:
            api.return_value.toAddr.side_effect = lambda value: int(value, 16)
            manager = api.return_value.getCurrentProgram.return_value.getFunctionManager.return_value
            manager.getFunctionContaining.return_value.getEntryPoint.return_value.getOffset.return_value = 0
            self.assertEqual(open_function(2)['address'], '0x0')
            manager.getFunctionContaining.return_value.getEntryPoint.return_value.getOffset.return_value = 128
            with self.assertRaisesRegex(ValueError, 'budget reached'):
                open_function(128)
        self.assertEqual(begin_pass(self.state, 'gc', with_leads=True)['leads'], [])
        backend.active_pass = 'inventory'
        open_function(132)
        backend.active_pass, backend.frozen = 'gc', True
        with self.assertRaisesRegex(ValueError, 'frozen'):
            open_function(136)
        count = len(backend.search_calls)
        self.assertEqual(open_function(136, readonly=True)['address'], hex(136))
        self.assertEqual(len(backend.search_calls), count)

    def test_optional_leads_stay_compact_and_full_survey_keeps_all_candidates(self):
        self.prepare()
        rows = [dict(address=hex(i * 4), score=100 - i, reasons=[f'family {i}']) for i in range(32)]
        scan = lambda **kwargs: rows
        opened = {('m000', row['address']) for row in rows[:25]}
        leads = ranked_leads(self.work, ['m000'], 'gc', None, opened, scan=scan)
        self.assertEqual(len(leads), 6)
        self.assertTrue(all(('m000', row['address']) not in opened for row in leads))
        self.assertEqual(len(ranked_leads(self.work, ['m000'], 'gc', 2, opened, scan=scan)), 2)
        _, meta = current(self.state)
        for full, legacy, count in ((False, False, 6), (True, False, 32), (False, True, 32)):
            with self.subTest(full=full, legacy=legacy), patch('atlas_re.workflow.candidates.rpc', return_value=rows):
                meta.update(full_survey=full, candidate_passes=legacy)
                write_json(self.work / 'meta.json', meta)
                ledger_path(self.work, 'gc').unlink(missing_ok=True)
                task = command(self.state, 'gc', 'next-candidate')
                self.assertEqual(task['remaining'], count)

    def check_revised_limit(self, budget):
        self.prepare(function_budget=budget, time_budget_minutes=5)
        work, meta = current(self.state)
        draft = dict(gc=sample(), rain=unknown())
        export = export_for(work, self.image)
        verdict = make_verdict(draft, export)
        verdict['reviews'][0].update(needs_revision=True, follow_up='Which condition sets the result?')
        for key, value in [('verdict', verdict), ('draft', draft), ('draft-frozen', draft), ('ghidra-export', export)]:
            write_json(work / (key + '.json'), value)
        meta.update(phase='FROZEN', status='FROZEN', draft_sha256=verdict['draft_sha256'],
                    export_sha256=verdict['export_sha256'],
                    section_checks={k: dict(status='OK', draft_sha256=digest(canonical(v))) for k, v in draft.items()})
        write_json(work / 'meta.json', meta)
        write_json(work / 'search-audit.json', dict(calls=[
            dict(module='m000', opened_address=hex(i * 4), **{'pass': 'gc'}) for i in range(2)]))
        self.now += timedelta(minutes=10)
        before = (work / 'meta.json').read_bytes()
        self.assertEqual(resume_plan(self.state)['next_action'], 'revise')
        self.assertEqual(resume_plan(self.state)['session_clock']['remaining_seconds'], 0)
        with patch('atlas_re.workflow.backend.rpc', return_value=dict(frozen=True)):
            self.assertEqual(restore_worker(self.state)['status'], 'WORKER_ALREADY_LIVE')
        self.assertEqual(before, (work / 'meta.json').read_bytes())
        with patch('atlas_re.flow.rpc', side_effect=TimeoutError('uncertain worker response')), self.assertRaises(TimeoutError):
            revise(self.state, work / 'verdict.json')
        recovery = resume_plan(self.state)
        self.assertEqual(recovery['next_action'], 'continue_revise')
        self.assertEqual(recovery['session_clock']['deadline_utc'], meta['session_clock']['deadline_utc'])
        revised = revise(self.state, work / 'verdict.json')
        self.assertEqual(revised['progress']['completed_sections'], ['rain'])
        self.assertEqual(revised['session_clock']['started_at_utc'], meta['session_clock']['started_at_utc'])
        result = begin_pass(self.state, 'gc')
        self.assertEqual(result['remarks'][0]['follow_up'], verdict['reviews'][0]['follow_up'])
        return result

    def test_uncapped_revision_stays_uncapped(self):
        task = self.check_revised_limit(None)
        self.assertIsNone(task['function_budget'])
        self.assertIsNone(task['remaining_new_functions'])

    def test_explicit_revision_keeps_distinct_follow_up_allowance(self):
        task = self.check_revised_limit(4)
        self.assertEqual(task['function_budget'], 6)
        self.assertEqual(task['remaining_new_functions'], 4)
