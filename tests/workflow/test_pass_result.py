import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from atlas_re.common import SUBSYSTEMS, read_json, sha, write_json
from atlas_re.flow import begin_pass, freeze
from atlas_re.ghidra_worker import Backend
from atlas_re.mcp_bridge import Bridge
from atlas_re.workflow.pass_result import handoff, other_candidates, record_pass
from atlas_re.dossier.pseudocode import logic_issues
from atlas_re.run import main
from support import elf, export_for, sample


class PassResultTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.work = root / 'runs' / 'case'
        self.work.mkdir(parents=True)
        image = root / 'fixture.elf'
        image.write_bytes(elf())
        self.export = export_for(self.work, image)
        self.state = root / 'pointer'
        write_json(self.state, dict(work='runs/case'))
        write_json(self.work / 'meta.json', dict(phase='READY', status='READY', modules=['m000'],
                   bounded_passes=True, function_budget=None, source=str(image), source_sha256=sha(image),
                   out=str(root/'out')))
        write_json(self.work / 'triage.json', dict(opaque=[], modules=['m000']))
        self.report = sample()
        logic = self.report.pop('logic')
        proofs = self.report.pop('proofs')
        proofs[0]['evidence'] = 'm000_fn_1000.asm#L2-L3'
        self.report.update(primary_mechanism='pick', mechanisms=[dict(id='pick', title='Read a value',
            status='inferred', inputs=[], state=[], guard='Unconditional', effects=['Return one.'],
            widths='32 bit return', ordering='One return', consumer={'gap':'Caller outside scope'},
            example=dict(given='entry', expected='one', distinguishes='zero'), logic=logic, proofs=proofs)],
            other_findings=[dict(module='m000', address='0x1000', reason='inspect caller')])

    def test_submit_retry_and_replace_via_cli(self):
        with patch.dict(os.environ, ATLAS_NATIVE='1'), patch('sys.stdin', io.StringIO(json.dumps(self.report))), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(['record-pass','--result','-','--subsystem','gc','--state',str(self.state)]), 0)
        self.assertEqual(record_pass(self.state, 'gc', self.report)['status'], 'OK')
        row = read_json(self.work/'draft.json')['gc']
        self.assertEqual(row['primary_mechanism'], 'pick')
        self.assertEqual(row['logic'], row['mechanisms'][0]['logic'])
        self.assertEqual(row['proofs'][0]['evidence'], ['m000_fn_1000.asm#L2-L3'])
        self.assertEqual(other_candidates(self.work), self.report['other_findings'])
        self.assertEqual(handoff(self.work, 'other')['observations']['gc'][0]['module'], 'm000')
        self.assertEqual(record_pass(self.state, 'gc', sample())['status'],'REFINEMENT_REQUIRED')
        self.assertEqual(read_json(self.work/'draft.json')['gc'], row)
        self.report['other_findings'] = []
        record_pass(self.state,'gc',self.report)
        self.assertEqual(other_candidates(self.work), [])

    def test_explicit_partial_accepts_missing_chapters(self):
        record_pass(self.state, 'gc', self.report)
        with self.assertRaisesRegex(ValueError, 'eight subsystems'):
            freeze(self.state)
        with patch('atlas_re.flow.rpc', return_value=self.export):
            frozen = freeze(self.state, allow_limited=True)
        self.assertEqual(frozen['status'], 'FROZEN')
        skipped = [s for s in (*SUBSYSTEMS, 'other') if s != 'gc']
        self.assertEqual(read_json(self.work/'meta.json')['unsubmitted_sections'], skipped)
        self.assertEqual(frozen['progress']['completed_sections'], ['gc'])
        self.assertFalse(read_json(self.work/'draft-frozen.json')['rain']['proofs'])

    def test_another_pass_sees_each_distinct_mechanism(self):
        primary = self.report['mechanisms'][0]
        self.report['mechanisms'] += [dict(primary, id='head'), dict(primary, id='tail')]
        record_pass(self.state, 'gc', self.report)
        observations = handoff(self.work, 'ftl_mapping')['observations']['gc']
        self.assertEqual([row['id'] for row in observations], ['pick', 'head', 'tail'])

    def test_c11_literal_macros_need_no_external_tool(self):
        good = '#include <stdint.h>\nuint32_t val(void) { return UINT32_C(1); }'
        refs = {'m000_fn_1000.asm#L2'}
        self.assertEqual(logic_issues(good, refs), [])
        self.assertTrue(logic_issues(good.replace('<stdint.h>', '"local.h"'), refs))

    def test_amendment_only_replaces_requested_fields_and_checks_immutable_base(self):
        worker = Backend.__new__(Backend)
        worker.active_pass, worker.work, worker.frozen = 'gc', self.work, False
        bad = dict(self.report, title='extra')
        data = dict(section='gc', report=self.report)
        first = worker.call('stage_report', data)
        self.assertEqual(first['status'], 'STAGED')
        changes = [dict(path=['mechanisms',0,'example','given'],value='Изменённый пример.')]
        req = dict(amend_sha256=first['sha256'], changes=changes)
        edited = worker.call('stage_report', dict(section='gc', report=req))
        self.assertEqual(edited['status'], 'STAGED')
        self.assertEqual(read_json(first['result']), self.report)
        self.assertNotEqual(first['sha256'], edited['sha256'])
        self.assertEqual(read_json(edited['result'])['mechanisms'][0]['example']['given'], changes[0]['value'])
        for path in (['mechanisms', -1], [], ['logic', 0], ['mechanisms', True]):
            with self.subTest(path=path), self.assertRaises(ValueError):
                worker.call('stage_report', dict(section='gc', report=dict(req,changes=[dict(path=path, value=1)])))
        worker.active_pass = 'rain'
        with self.assertRaisesRegex(ValueError,'unknown staged'):
            worker.call('stage_report', dict(section='rain', report=req))
        worker.active_pass = 'gc'
        write_json(first['result'],bad)
        with self.assertRaisesRegex(ValueError,'changed'):
            worker.call('stage_report', dict(section='gc',report=req))

    def test_revision_reads_only_current_pass_and_edits_primary_without_duplicate_proofs(self):
        worker = Backend.__new__(Backend)
        worker.active_pass, worker.work, worker.frozen = 'gc', self.work, False
        self.assertEqual(record_pass(self.state, 'gc', self.report)['status'], 'OK')
        writer = Bridge(self.state, False)
        with self.assertRaisesRegex(ValueError, 'begin a revision'):
            writer.call('revision_claim', {})
        with self.assertRaisesRegex(ValueError, 'unavailable'):
            Bridge(self.state, True).call('revision_claim', {})
        meta = read_json(self.work / 'meta.json')
        write_json(self.work / 'meta.json', dict(meta, revision_count=1, bounded_passes=False))
        write_json(self.work / 'search-audit.json', dict(active_pass='gc', calls=[]))
        key = 'gc.mechanism.pick'
        note = dict(id=key, status='inferred', reason='Clarify width')
        cross = dict(id='rain', status='inferred', target_subsystem='gc', reason='Trace shared buffer')
        write_json(self.work / 'revision-notes.json', dict(remarks=[note, cross, dict(id='slc_cache', status='inferred')]))
        with patch('atlas_re.flow.rpc', return_value={}):
            task = begin_pass(self.state, 'gc')
        self.assertEqual(task['remarks'], [note, cross])
        first = writer.call('revision_claim', dict(limit=1))
        self.assertEqual(first['claims'], [dict(id=key, path=['mechanisms', 0], has_remark=True)])
        self.assertEqual(first['amend_sha256'], task['revision']['amend_sha256'])
        self.assertEqual(first['other_remarks'], [cross])
        self.assertEqual(first['next'], 1)
        with self.assertRaisesRegex(ValueError, 'outside active'):
            writer.call('revision_claim', dict(id='rain'))
        self.assertNotIn('proofs', writer.call('revision_claim', dict(id='gc'))['claim'])
        row = writer.call('revision_claim', dict(id=key))
        self.assertEqual(row['remark'], note)
        page = writer.call('revision_claim', dict(id=key, limit=11))
        tail = writer.call('revision_claim', dict(id=key, offset=page['next']))
        self.assertEqual(json.loads(page['text'] + tail['text']), row['claim'])
        added = dict(row['claim'], id='second')
        changes = [dict(path=[*row['path'], 'proofs', 0, 'claim'], value='Return a 32 bit value.'),
                   dict(path=['mechanisms', '-'], value=added)]
        req = dict(amend_sha256=row['amend_sha256'], changes=changes)
        staged = worker.call('stage_report', dict(section='gc', report=req))
        self.assertEqual(staged['status'], 'STAGED', staged)
        self.assertEqual(writer.call('revision_claim', dict(id=key)), row)
        write_json(self.work / 'draft-frozen.json', read_json(self.work / 'draft.json'))
        self.assertEqual(record_pass(self.state, 'gc', read_json(staged['result']))['status'], 'OK')
        result = read_json(self.work / 'draft.json')['gc']
        self.assertEqual(result['proofs'][0]['claim'], changes[0]['value'])
        self.assertEqual(result['mechanisms'][1], added)
        self.assertEqual(result['other_findings'], self.report['other_findings'])
        # A new draft is never presented as the old amendment base.
        with patch('atlas_re.flow.rpc', return_value={}):
            again = begin_pass(self.state, 'gc')
        self.assertNotEqual(first['amend_sha256'], again['revision']['amend_sha256'])
        self.assertEqual(writer.call('revision_claim', dict(id=key))['claim']['proofs'], result['proofs'])
        write_json(staged['result'], {})
        with self.assertRaisesRegex(ValueError, 'changed'):
            writer.call('revision_claim', dict(id=key))

    def test_readability_hints_are_scoped_to_the_operation_and_never_require_guesses(self):
        worker = Backend.__new__(Backend)
        worker.active_pass, worker.work, worker.frozen = 'gc', self.work, False
        item = self.report['mechanisms'][0]
        item['logic'] = ('// Consume the value. No result visible. | m000_fn_1000.asm#L2-L3\n'
                         'void call_1234(uint8_t value);\n'
                         'void submit(void) { call_1234(*(volatile uint8_t *)0x1000); }')
        data = dict(section='gc', report=self.report)
        staged = worker.call('stage_report', data)
        self.assertEqual(staged['status'], 'STAGED', staged)
        self.assertEqual(staged['reading_hints'], {'gc.mechanism.pick':{'addresses':['0x1000'], 'calls':['call_1234']}})
        self.assertEqual(read_json(staged['result']), self.report)
        item['logic'] = '// @state 0x1000 sample\n' + item['logic'].replace('call_1234', 'consume')
        updated = worker.call('stage_report', data)
        self.assertEqual(updated['status'], 'STAGED', updated)
        self.assertNotIn('reading_hints', updated)

    def test_writer_hands_off_exact_json_and_lead_accepts_inventory(self):
        worker = Backend.__new__(Backend)
        worker.active_pass, worker.work, worker.frozen = 'inventory', self.work, False
        rows = dict(subsystems={name: [] for name in SUBSYSTEMS}, other_candidates=[],
                    map_warnings=['Проверить карту'], unknowns=[])
        params = dict(section='inventory', report=rows)
        receipt = worker.call('stage_report', params)
        self.assertEqual(worker.call('stage_report', params), receipt)
        self.assertFalse((self.work/'inventory.json').exists())
        self.assertEqual(record_pass(self.state, 'inventory', read_json(receipt['result']))['status'], 'OK')
        self.assertEqual(read_json(self.work/'inventory.json'), rows)
        invalid = dict(rows, other_candidates=[dict(module='m002', address='0x12', reason='outside')])
        refused = record_pass(self.state, 'inventory', invalid)
        self.assertEqual(refused['status'], 'REFINEMENT_REQUIRED')
        self.assertIn('each lead', refused['details']['report'])
        self.assertEqual(read_json(self.work/'inventory.json'), rows)
        invalid_receipt = worker.call('stage_report', dict(params, report=invalid))
        self.assertEqual(invalid_receipt['status'], 'REFINEMENT_REQUIRED')
        self.assertEqual(read_json(invalid_receipt['result']), invalid)
        for section in ('gc', '../inventory'):
            with self.assertRaisesRegex(ValueError, 'active pass'):
                worker.call('stage_report', dict(params, section=section))
        writer = Bridge(self.state, False)
        spec = next(row for row in writer.specs() if row['name'] == 'stage_report')
        self.assertEqual(spec['inputSchema']['properties']['report']['type'], 'object')
        with self.assertRaisesRegex(ValueError, 'unavailable'):
            Bridge(self.state, True).call('stage_report', params)
        worker.frozen = True
        with self.assertRaisesRegex(ValueError, 'frozen'):
            worker.call('stage_report', params)
