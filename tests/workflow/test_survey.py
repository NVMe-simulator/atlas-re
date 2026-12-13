import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from atlas_re.common import SUBSYSTEMS, read_json, write_json
from atlas_re.flow import freeze
from atlas_re.workflow.survey import observations, survey
from support import unknown


class FunctionSurveyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.pointer = base / 'current'
        self.work = base / 'runs/a'
        write_json(self.pointer, dict(work='runs/a'))
        write_json(self.work / 'meta.json', dict(phase='READY', status='READY', modules=['m000', 'm001'],
                                                full_survey=True, candidate_passes=True, out='device'))
        self.calls = []
        self.rows = []
        for mid in ('m000', 'm001'):
            self.calls.append(dict(module=mid, opened_address='0x10', **{'pass': 'inventory'}))
            filename = f'{mid}_fn_10.asm'
            (self.work / 'evidence').mkdir(exist_ok=True)
            (self.work / 'evidence' / filename).write_text('header\n0x10: 00 nop\n')
            self.rows.append(dict(module=mid, address='0x10', observation='No register or memory effect.',
                                  sections=[], evidence=filename+'#L2'))
        write_json(self.work / 'search-audit.json', dict(calls=self.calls))
        self.path = self.work / 'batch.json'
        rpc = patch('atlas_re.workflow.survey.rpc', return_value=[dict(name='fn', address='0x10')])
        rpc.start()
        self.addCleanup(rpc.stop)

    def test_require_every_module_and_full_pages_with_atomic_retry(self):
        self.assertEqual(len(survey(self.pointer, size=1)['functions']), 1)
        self.calls[1].update(total_lines=9, first_line=1, next_offset=3)
        write_json(self.work / 'search-audit.json', dict(calls=self.calls))
        write_json(self.path, self.rows)
        with self.assertRaisesRegex(ValueError, 'offset=3'):
            survey(self.pointer, self.path)
        self.assertFalse(observations(self.work))
        self.calls.append(dict(self.calls[1], first_line=4, next_offset=None))
        write_json(self.work / 'search-audit.json', dict(calls=self.calls))
        self.assertEqual(survey(self.pointer, self.path)['inspected'], 2)
        self.assertEqual(survey(self.pointer, self.path)['status'], 'SURVEY_COMPLETE')

    def test_new_function_after_survey_reopens_freeze(self):
        write_json(self.path, self.rows)
        survey(self.pointer, self.path)
        draft = {name: unknown() for name in SUBSYSTEMS}
        draft['other'] = dict(status='not_found', scope='surveyed', constants=[], structs=[], unknowns=[], findings=[])
        write_json(self.work / 'draft.json', draft)
        for name in draft:
            write_json(self.work / f'candidate-queue-{name}.json',
                       dict(subsystem=name, pending=[], frontier=[], completed=[], traces=[]))
        entries = {f"{r['module']}:0x10": dict(module=r['module'], address='0x10') for r in self.rows}
        entries['m001:0x20'] = dict(module='m001', address='0x20')
        with patch('atlas_re.flow.function_entries', return_value=entries), patch('atlas_re.flow.rpc') as worker:
            pending = freeze(self.pointer)
        self.assertEqual(pending['subsystems']['inventory']['remaining'], 1)
        worker.assert_not_called()
        self.assertEqual(read_json(self.work / 'meta.json')['phase'], 'READY')
