import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from atlas_re.workflow.checkpoint import resume_plan
from atlas_re.common import canonical, digest, read_json, write_json
from atlas_re.mcp_bridge import Bridge
from atlas_re.model import claims, validate_verdict
from atlas_re.workflow.recheck import complete_review, review_scope
from atlas_re.workflow.review_pages import review_page
from atlas_re.workflow.state import current
from support import elf, export_for, make_verdict, sample, unknown


class ReviewPages(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.work = root / 'runs/attempt'
        self.work.mkdir(parents=True)
        self.pointer = root / 'current'
        write_json(self.pointer, dict(work='runs/attempt'))
        binary = root / 'fixture.elf'
        binary.write_bytes(elf())
        self.export = export_for(self.work, binary)
        self.reports = dict(gc=sample(), host_and_cache=unknown(), other=unknown())
        self.reports['gc']['mechanisms'] = [dict(id=f'op{i}', title=f'Operation {i}', **sample()) for i in range(3)]
        self.reports['gc']['hypotheses'] = [dict(id='possible', status='hypothesis', evidence=[])]
        self.reports['other']['findings'] = [dict(id='example', **sample())]
        self.meta = dict(phase='FROZEN', status='FROZEN', out=str(root/'published'),
                         draft_sha256=digest(canonical(self.reports)), export_sha256=digest(canonical(self.export)))
        for key, value in [('meta', self.meta), ('draft-frozen', self.reports), ('ghidra-export', self.export)]:
            write_json(self.work / (key + '.json'), value)
        self.reader = Bridge(self.pointer, readonly=True)
        self.expected = make_verdict(self.reports, self.export)

    def answer(self):
        page = self.reader.call('review_claim', {})
        keys = [r['id'] for r in page['required_ids']]
        rows = [r for r in self.expected['reviews'] if r['id'] in keys]
        return dict(self.expected, review_scope_sha256=page['review_scope_sha256'], reviews=rows)

    def test_exact_coverage_across_retries_and_frozen_context(self):
        step = review_page(self.pointer, 2)
        self.assertEqual(step['required_ids'], ['gc', 'gc.mechanism.op0'])
        context = self.reader.call('review_claim', {'id': 'gc.mechanism.op2'})
        self.assertFalse(context['review_required'])
        self.assertEqual(review_page(self.pointer), step)
        seen = []
        while step['status'] == 'REVIEW_PAGE':
            self.assertLessEqual(len(step['required_ids']), 2)
            self.assertEqual(resume_plan(self.pointer)['next_action'], 'review_page')
            seen.extend(step['required_ids'])
            verdict = self.answer()
            step = review_page(self.pointer, result=verdict)
            self.assertEqual(review_page(self.pointer, result=verdict), step)
        self.assertEqual(step['status'], 'REVIEW_COMPLETE')
        self.assertEqual(sorted(seen), sorted(claims(self.reports)))
        self.assertEqual(read_json(step['review']), self.expected)
        self.assertNotIn('review_scope_sha256', current(self.pointer)[1])
        self.assertEqual(resume_plan(self.pointer)['next_action'], 'finalize')
        Path(step['review']).unlink()
        self.assertEqual(resume_plan(self.pointer)['next_action'], 'review_page')
        self.assertEqual(review_page(self.pointer), step)
        self.assertEqual(read_json(step['review']), self.expected)

    def test_refuses_partial_or_cross_snapshot_verdict(self):
        with self.assertRaises(ValueError):
            review_page(self.pointer, 0)
        with self.assertRaises(ValueError):
            review_page(self.pointer, result=self.expected)
        scope = review_page(self.pointer, 2)
        with self.assertRaises(ValueError):
            review_page(self.pointer, 3)
        verdict = self.answer()
        rows = verdict['reviews']
        for invalid in [None, self.expected, dict(verdict, reviews=rows[:1]), dict(verdict, reviews=[rows[0]]*2),
                        dict(verdict, reviews=[rows[0], dict(rows[1], evidence=['m000_fn_1000.asm#L1'])]),
                        dict(verdict, draft_sha256='wrong'), dict(verdict, export_sha256='wrong'),
                        dict(verdict, review_scope_sha256='wrong')]:
            with self.assertRaises(ValueError):
                review_page(self.pointer, result=invalid)
            self.assertEqual(review_page(self.pointer), scope)
        with self.assertRaisesRegex(ValueError, 'paged review incomplete'):
            complete_review(self.work, current(self.pointer)[1], self.reports, self.export, self.expected)
        write_json(scope['review_scope'], {})
        with self.assertRaisesRegex(ValueError, 'active scope changed'):
            review_page(self.pointer, result=verdict)
        self.assertEqual(review_page(self.pointer), scope)
        review_page(self.pointer, result=verdict)
        receipt = current(self.pointer)[1]['review_pages']['receipts'][0]
        write_json(self.work/'review-pages'/(receipt+'.json'), {})
        with self.assertRaisesRegex(ValueError, 'receipt changed'):
            review_page(self.pointer)

    def test_lost_active_scope_after_commit_is_rebuilt_from_frozen_draft(self):
        review_page(self.pointer, 1)
        verdict = self.answer()
        def interrupted(path, value):
            if path.name == 'review-scope.json':
                raise OSError('interrupted')
            write_json(path, value)
        with patch('atlas_re.workflow.review_pages.write_json', side_effect=interrupted), self.assertRaises(OSError):
            review_page(self.pointer, result=verdict)
        self.assertEqual(resume_plan(self.pointer)['reviewed'], 1)
        self.assertEqual(review_page(self.pointer)['page'], 2)
        write_json(self.work / 'ghidra-export.json', {})
        with self.assertRaisesRegex(ValueError, 'snapshot changed'):
            review_page(self.pointer)

    def test_scoped_revision_preserves_only_prior_unchanged_review_ids(self):
        previous = make_verdict(self.reports, self.export)
        for row in previous['reviews']:
            row.update(needs_revision=row['id'] in ('gc.mechanism.op0', 'gc.mechanism.op2'), reason='First review')
        path = self.work/'revisions/r0'
        for key, value in [('verdict', previous), ('draft-frozen', self.reports), ('ghidra-export', self.export)]:
            write_json(path / (key + '.json'), value)
        self.meta['review_base'] = dict(snapshot=0, verdict_sha256=digest(canonical(previous)))
        original = review_scope(self.work, self.meta, self.reports, self.export)
        write_json(self.work/'review-scope.json', original)
        self.meta['review_scope_sha256'] = digest(canonical(original))
        write_json(self.work/'meta.json', self.meta)
        step = review_page(self.pointer, 1)
        self.assertEqual(step['pages'], 2)
        while step['status'] == 'REVIEW_PAGE':
            step = review_page(self.pointer, result=self.answer())
        self.assertEqual(step['carried'], len(self.expected['reviews'])-2)
        self.assertEqual(read_json(self.work/'review-scope.json'), original)
        meta = current(self.pointer)[1]
        self.assertEqual(meta['review_scope_sha256'], self.meta['review_scope_sha256'])
        raw = read_json(step['review'])
        full = complete_review(self.work, meta, self.reports, self.export, raw)
        validate_verdict(self.reports, full, self.export)
        self.assertEqual([r for r in full['reviews'] if r['reason'] == 'First review'],
                         [r for r in previous['reviews'] if not r['needs_revision']])
        self.assertEqual(resume_plan(self.pointer)['next_action'], 'finalize')
        raw['reviews'][0]['reason'] = 'edited after merge'
        with self.assertRaisesRegex(ValueError, 'verdict changed'):
            complete_review(self.work, meta, self.reports, self.export, raw)
