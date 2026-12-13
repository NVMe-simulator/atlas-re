import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from atlas_re.common import SUBSYSTEMS, write_json
from atlas_re.dossier.evidence import address_issues, normalize_after_freeze
from atlas_re.flow import _actionable_remarks, check_pass, freeze
from atlas_re.model import report
from atlas_re.dossier.pseudocode import logic_issues
from atlas_re.workflow.recovery import apply_reviews
from atlas_re.dossier.render import render
from atlas_re.validator import validate
from support import elf, export_for, make_verdict, sample, unknown

ASM = 'm000_fn_1000.asm#L2-L3'
COMMENT = '// Возвращает единицу. | ' + ASM
CODE_WITH_CALL = COMMENT + '\nunsigned get_one(void);\nreturn get_one();'


class ReportLogicTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.work = root / 'runs/a'
        self.work.mkdir(parents=True)
        self.binary = self.work / 'code.bin'
        self.binary.write_bytes(elf())
        self.export = export_for(self.work, self.binary)
        self.export['report_contract'] = 2
        self.unit = sample()
        self.unit['logic'] = CODE_WITH_CALL
        self.unit['hypotheses'] = [dict(id='result', status='hypothesis', interpretation='Может быть кодом успеха.',
                                        check='Проверить сравнение у вызывающей функции.', evidence=[ASM])]
        self.other = dict(status='verified', scope='scope', constants=[], structs=[], unknowns=[], findings=[
            dict(id='value', title='Возврат единицы', category='optimization', status='verified',
                 why_nonobvious='Постоянный результат.', summary=self.unit['summary'], logic=CODE_WITH_CALL,
                 proofs=self.unit['proofs'], hypotheses=copy.deepcopy(self.unit['hypotheses']))])
        self.pointer = root / 'current'
        write_json(self.pointer, dict(work='runs/a'))
        write_json(self.work / 'meta.json', dict(phase='READY', status='READY', out='unused'))

    def test_live_citations_precede_freeze_and_point_to_fields(self):
        # The C export is longer. Its line count must never validate an ASM anchor.
        self.unit['proofs'][0]['evidence'] = [ASM + '9']
        self.unit['constants'][0]['address'] = '0x3000'
        self.unit['hypotheses'] = []
        write_json(self.work/'draft.json', {'gc': self.unit})
        hits = check_pass(self.pointer,'gc')['details']['citations']
        self.assertIn('3 строк', hits['proofs[0]'][0]); self.assertIn('0x3000', hits['constants[0]'][0])
        self.unit['proofs'][0]['evidence'] = [ASM]
        self.unit['constants'][0]['origin'] = 'data'  # data PC need not be inside referencing routine
        write_json(self.work/'draft.json', {'gc': self.unit})
        self.assertNotIn('citations',check_pass(self.pointer,'gc').get('details',{}))

    def test_snapshot_memory_checks_whole_segment_and_never_guesses(self):
        from atlas_re.common import digest, canonical
        from atlas_re.mcp_bridge import frozen_memory
        write_json(self.work/'ghidra-export.json',self.export)
        meta = {'export_sha256':digest(canonical(self.export))}
        read = lambda pc: frozen_memory(self.work, meta, 'm000', pc, 2)
        self.assertEqual(read('0x1004')['bytes'], '1eff')
        self.assertIsNone(read('0x1007')); self.assertIsNone(read('0x80000000'))
        self.binary.write_bytes(self.binary.read_bytes()[:-1]+b'!')
        with self.assertRaisesRegex(ValueError,'hash'): read('0x1004')
        with self.assertRaisesRegex(ValueError,'hash'):
            frozen_memory(self.work, {'export_sha256':'invalid'}, 'm000', '0x1000')

    def test_resume_plans_reuse_only_matching_completed_review(self):
        from atlas_re.workflow.checkpoint import resume_plan
        from atlas_re.common import digest, canonical
        draft={'gc':self.unit}; verdict=make_verdict(draft,self.export)
        verdict['reviews'][0]['needs_revision']=True
        write_json(self.work/'draft-frozen.json',draft);write_json(self.work/'ghidra-export.json',self.export)
        meta=dict(phase='FROZEN',revision_count=1,out='unused',draft_sha256=digest(canonical(draft)),export_sha256=digest(canonical(self.export)))
        write_json(self.work/'meta.json',meta)
        self.assertEqual(resume_plan(self.pointer)['next_action'],'new_skeptic')
        write_json(self.work/'verdict.json',dict(verdict,export_sha256='stale'))
        self.assertEqual(resume_plan(self.pointer)['next_action'],'new_skeptic')
        write_json(self.work/'verdict.json',dict(verdict,reviews=[]))
        with self.assertRaisesRegex(ValueError,'missing/duplicate'):resume_plan(self.pointer)
        write_json(self.work/'verdict.json',verdict);self.assertEqual(resume_plan(self.pointer)['next_action'],'revise')
        write_json(self.work/'meta.json',dict(meta,revision_count=2));self.assertEqual(resume_plan(self.pointer)['next_action'],'finalize')

    def test_rejected_sibling_note_is_not_a_map_claim(self):
        from atlas_re.workflow.recovery import validate_reports
        from atlas_re.common import read_json
        reports={k:unknown() for k in SUBSYSTEMS}; reports.update(gc=self.unit,other=self.other)
        dropped=copy.deepcopy(self.other['findings'][0]);dropped.update(id='drop',hypotheses=[])
        self.other['findings'].append(dropped)
        verdict=make_verdict(reports,self.export)
        raw='Проверить m000:0x1000 и слот m000:0x81ea50.'
        for r in verdict['reviews']:
            if r['id'] in ('gc','other.finding.drop'):
                r.update(status='reject' if r['id'].endswith('drop') else 'inferred',
                         reason=raw,needs_revision=True,dataflow_checked=True)
        accepted=apply_reviews(reports,verdict,self.export,self.work)
        for key in ('gc','other'):
            note=next(n for n in accepted[key]['unknowns'] if 'Требует доработки' in n)
            self.assertIn('m000:0x1000',note);self.assertIn('hex(81ea50) [VA не подтверждён]',note)
        self.assertIn(raw,[r['reason'] for r in verdict['reviews']]); self.assertEqual(self.unit['unknowns'],[])
        validate_reports(accepted,self.binary,{},self.export,self.work/'evidence',self.work,'final')
        self.assertEqual(read_json(self.work/'final-validation.json'),{})
        self.assertEqual([f['id'] for f in accepted['other']['findings']],['value'])

    def test_fragment_and_call_contract(self):
        for code in ('/* no code */', 'unsigned f(void);', 'just prose', 'return get_one();',
                     'return get_one();\n' + CODE_WITH_CALL, CODE_WITH_CALL.replace(COMMENT, ''),
                     CODE_WITH_CALL.replace('1000.asm', '2000.asm'),
                     CODE_WITH_CALL.replace('get_one', 'FUN_ram_00002000')):
            with self.subTest(code=code):
                self.assertTrue(logic_issues(code, {ASM}))
        for code in (CODE_WITH_CALL, 'unsigned f(void) {return 1;} int g(void) {return f();}',
                     COMMENT + '\nint (*slot)(int);\nresult = (*slot)(index);',
                     'if (value < best) { best = value; index = i; }'):
            self.assertEqual(logic_issues(code, {ASM}), [])
        self.assertTrue(logic_issues('return 1;', set()))
        self.assertEqual(logic_issues('', set()), [])

    def test_refine_before_freeze_and_on_revision(self):
        draft = {name: unknown() for name in SUBSYSTEMS}
        draft.update(gc=self.unit, other=self.other)
        write_json(self.work / 'draft-frozen.json', draft)
        self.unit['logic'] = ''
        self.other['findings'][0]['logic'] = '/* unknown */'
        write_json(self.work / 'draft.json', draft)
        self.assertIn('value', check_pass(self.pointer, 'other')['details']['logic'])
        with patch('atlas_re.flow.rpc') as worker:
            pending = freeze(self.pointer, allow_limited=True)
            self.assertEqual(set(pending['subsystems']), {'gc', 'other'})
            worker.assert_not_called()
        write_json(self.work / 'meta.json', dict(phase='READY', status='READY', out='unused', revision_count=1))
        write_json(self.work / 'revision-notes.json', dict(remarks=[]))
        draft['gc'] = unknown()
        write_json(self.work / 'draft.json', draft)
        self.assertEqual(check_pass(self.pointer, 'gc')['details']['restore'], ['gc'])

    def test_hypothesis_refinement_keeps_the_local_observation(self):
        self.unit.update(status='hypothesis', hypotheses=[])
        write_json(self.work / 'draft.json', {'gc': self.unit})
        result = check_pass(self.pointer, 'gc')
        self.assertIn('gc', result['details']['hypotheses'])

    def test_independent_hypotheses_and_rendered_anchors(self):
        reports = {'gc': self.unit, 'other': self.other}
        for name, unit in reports.items():
            report(name, unit)
        reports = normalize_after_freeze(reports, self.export)
        self.assertEqual(reports['gc']['hypotheses'][0]['evidence'], [ASM])
        out = self.work / 'device'
        render(out, self.binary, {}, reports, self.export, self.work / 'evidence')
        self.assertTrue(validate(out, self.export)['ok'])
        page = out / 'subsystems/gc.md'
        text = page.read_text()
        anchor = f'[{ASM}](../evidence/{ASM})'
        self.assertIn('**Как проверить.**', text)
        self.assertIn(anchor, text.split('## Логика')[1].split('```c')[0])
        page.write_text(text.replace(CODE_WITH_CALL, '/* no code */'))
        with self.assertRaisesRegex(ValueError, 'локальн'):
            validate(out, self.export)
        page.write_text(text.replace('ASM объявлений: ' + anchor, ''))
        with self.assertRaisesRegex(ValueError, 'callee ASM'):
            validate(out, self.export)
        verdict = make_verdict(reports, self.export)
        for v in verdict['reviews']:
            if '.hypothesis.' in v['id']:
                v.update(status='reject', reason='Источник назначения не подтверждён.')
        for reviews in (verdict['reviews'], list(reversed(verdict['reviews']))):
            accepted = apply_reviews(reports, dict(verdict, reviews=reviews), self.export, self.work)
            for unit in (accepted['gc'], accepted['other']['findings'][0]):
                self.assertEqual((unit['logic'], unit['hypotheses'], unit['status']), (CODE_WITH_CALL, [], 'verified'))

    def test_open_interpretation_does_not_consume_a_revision(self):
        reports = {'gc': self.unit}
        verdict = make_verdict(reports, self.export)
        self.assertEqual(_actionable_remarks(verdict, reports), [])
        h = next(v for v in verdict['reviews'] if '.hypothesis.' in v['id'])
        h.update(needs_revision=True, reason='Сверить направление сравнения.')
        self.assertEqual(_actionable_remarks(verdict, reports), [h])

    def test_uncited_address_reports_correct_unit(self):
        write_json(self.work / 'load-map.json', {'m000': {'regions': [dict(va=4096, memory_size=8)]}})
        self.other['findings'][0]['summary'][0] = 'Чтение m001:0xbeef'
        self.assertEqual(address_issues(self.work, {'other': self.other}), {'other.value': ['m001:0xbeef']})
