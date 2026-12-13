import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from atlas_re.common import canonical, digest, write_json
from atlas_re.flow import begin_pass
from atlas_re.mcp_bridge import Bridge
from atlas_re.model import validate_review_entry
from atlas_re.workflow.recheck import complete_review, review_scope
from support import elf, export_for, make_verdict, sample, unknown


class RevisionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        binary = self.work / 'sample.elf'
        binary.write_bytes(elf())
        self.export = export_for(self.work, binary)
        self.reports = {'gc': sample(), 'host_and_cache': unknown(), 'rain': unknown()}
        self.verdict = make_verdict(self.reports, self.export)
        self.verdict['reviews'][0].update(needs_revision=True, follow_up='Which register holds the return value?')
        self.folder = self.work / 'revisions/r0'
        self.folder.mkdir(parents=True)
        for key, value in [('verdict', self.verdict), ('draft-frozen', self.reports), ('ghidra-export', self.export)]:
            write_json(self.folder / (key + '.json'), value)
        self.meta = dict(review_base=dict(snapshot=0, verdict_sha256=digest(canonical(self.verdict))))

    def test_scoped_review_includes_all_claims_of_changed_sections(self):
        reports = copy.deepcopy(self.reports)
        reports['rain']['unknowns'].append('New boundary.')
        scope = review_scope(self.work, self.meta, reports, self.export)
        self.assertEqual(scope['required_ids'], ['gc', 'gc.constant.gc_fixture_return', 'rain'])
        self.assertEqual(set(scope['sections']), {'gc', 'rain'})
        write_json(self.work / 'review-scope.json', scope)
        self.meta.update(draft_sha256=scope['draft_sha256'], export_sha256=scope['export_sha256'],
                         review_scope_sha256=digest(canonical(scope)))
        verdict = make_verdict(reports, self.export)
        verdict['reviews'] = [r for r in verdict['reviews'] if r['id'] in scope['required_ids']]
        verdict['review_scope_sha256'] = self.meta['review_scope_sha256']
        merged = complete_review(self.work, self.meta, reports, self.export, verdict)
        self.assertEqual(merged['carried_from']['ids'], ['host_and_cache'])
        self.assertEqual(merged['reviews'][-1], next(r for r in self.verdict['reviews'] if r['id'] == 'host_and_cache'))
        for invalid in [dict(verdict, reviews=verdict['reviews'][1:]),
                        dict(verdict, reviews=verdict['reviews'] + [verdict['reviews'][0]]),
                        dict(verdict, draft_sha256='wrong'), dict(verdict, review_scope_sha256='wrong')]:
            with self.assertRaises(ValueError):
                complete_review(self.work, self.meta, reports, self.export, invalid)
        write_json(self.folder / 'verdict.json', dict(self.verdict, reviews=[]))
        with self.assertRaisesRegex(ValueError, 'prior review changed'):
            complete_review(self.work, self.meta, reports, self.export, verdict)

    def test_export_changes_require_full_review(self):
        def scope(export):
            return review_scope(self.work, self.meta, self.reports, export)

        for field in ('base', 'references', 'functions'):
            changed = copy.deepcopy(self.export)
            module = changed['modules']['m000']
            if field == 'base':
                module['base'] += 4
            if field == 'references':
                module['references'] = [dict(to=4100, **{'from': 4096})]
            if field == 'functions':
                module['functions']['0x1000']['name'] = 'renamed'
            self.assertIsNone(scope(changed))
        changed = copy.deepcopy(self.export)
        changed['evidence']['m000_fn_1000.asm']['sha256'] = 'changed'
        self.assertIsNone(scope(changed))
        self.assertIsNone(review_scope(self.work, {}, self.reports, self.export))

    def test_new_references_must_belong_to_newly_cited_functions(self):
        module = self.export['modules']['m000']
        module['functions']['0x1010'] = dict(name='helper', aliases=[], ranges=[[4112, 4120]])
        # Re-pin the older snapshot with the new helper present but never opened.
        self.verdict['export_sha256'] = digest(canonical(self.export))
        self.meta['review_base']['verdict_sha256'] = digest(canonical(self.verdict))
        write_json(self.folder / 'verdict.json', self.verdict)
        write_json(self.folder / 'ghidra-export.json', self.export)
        changed = copy.deepcopy(self.export)
        helper = changed['modules']['m000']['functions']['0x1010']
        helper['aliases'].append('helper')
        refs = [dict(to=4096, **{'from': 4116})]
        changed['modules']['m000']['references'] = refs
        changed['evidence']['m000_fn_1010.asm'] = dict(module='m000', address='0x1010', lines=3, sha256='new')
        self.assertIsNotNone(review_scope(self.work, self.meta, self.reports, changed))
        refs.append(dict(to=4112, **{'from': 4096}))
        self.assertIsNone(review_scope(self.work, self.meta, self.reports, changed))

    def test_follow_up_needs_a_valid_asm_starting_point(self):
        row = self.verdict['reviews'][0]
        validate_review_entry(row, self.export)
        for patch_fields in [dict(follow_up=' '), dict(needs_revision=False), dict(evidence=[]),
                             dict(evidence=['m000_fn_1000.c#L2']), dict(evidence=['m000_fn_1000.asm#L90'])]:
            with self.assertRaises(ValueError):
                validate_review_entry(dict(row, **patch_fields), self.export)

    def test_default_pass_makes_no_scan_and_budget_counts_unique_entries(self):
        events = [dict(module='m000', opened_address='0x1000', **{'pass': name}) for name in ('gc', 'gc', 'rain')]
        write_json(self.work / 'search-audit.json', dict(calls=events))
        meta = dict(phase='READY', bounded_passes=True, modules=['m000'], function_budget=24)
        with patch('atlas_re.flow.current', return_value=(self.work, meta)), \
                patch('atlas_re.flow.rpc', return_value={}), patch('atlas_re.flow.ranked_leads') as leads:
            result = begin_pass('state', 'gc')
            self.assertEqual((result['function_budget'], result['opened_functions'], result['remaining_new_functions']),
                             (24, 1, 23))
            self.assertEqual(result['active_pass'], 'gc')
            self.assertTrue(result['objectives'])
            self.assertIsNone(result['session_clock'])
            leads.assert_not_called()
            leads.return_value = ['optional']
            self.assertEqual(begin_pass('state', 'gc', with_leads=True)['leads'], ['optional'])
        self.assertNotIn('subsystem_leads', Bridge('state', True).tools)
