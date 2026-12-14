import copy
import os
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from atlas_re.cli.contributor import refresh_dossier
from atlas_re.common import SUBSYSTEMS, canonical, digest, read_json, sha, write_json
from atlas_re.dossier.handoff import simulator_index
from atlas_re.flow import check_pass, finalize, freeze
from atlas_re.model import claims, mechanisms_complete, report, validate_verdict
from atlas_re.workflow.recheck import complete_review, review_scope
from atlas_re.workflow.recovery import apply_reviews, unknown_other_report, validate_reports
from atlas_re.validator import validate
from examples import read_dossier
from support import BASE, CODE, elf, export_for, make_verdict, sample, unknown, validate_schema


class MechanismTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.work = root / 'runs/fixture'
        self.work.mkdir(parents=True)
        self.out = root / 'device'
        self.pointer = root / 'current'
        write_json(self.pointer, {'work': 'runs/fixture'})
        self.binary = root / 'fixture.elf'
        self.asm = 'm000_fn_1008.asm#L2-L5'
        instructions = [('0010d0e5', 'ldrb r1,[r0]'), ('011081e2', 'add r1,r1,#1'),
                        ('0010c0e5', 'strb r1,[r0]'), ('1eff2fe1', 'bx lr')]
        added = b''.join(bytes.fromhex(raw) for raw, _ in instructions)
        binary = bytearray(elf() + added)
        struct.pack_into('<II', binary, 68, len(CODE + added), len(CODE + added))
        self.binary.write_bytes(binary)
        self.export = export_for(self.work, self.binary)
        self.export['report_contract'] = 2
        module = self.export['modules']['m000']
        end = BASE + len(CODE + added)
        module['regions'][0]['end'] = end
        module['backed'][0].update(end=end, sha256=digest(CODE + added))
        module['functions']['0x1008'] = dict(name='advance', ranges=[[BASE + len(CODE), end]])
        logic = 'void advance(uint8_t *cursor) { *cursor = (uint8_t)(*cursor + 1); }'
        header = '// module: m000; entry: 0x1008; function: advance\n'
        listing = ''.join(f'0x{BASE + len(CODE) + 4*i:x}: {raw}  {mnemonic}\n'
                          for i, (raw, mnemonic) in enumerate(instructions))
        for suffix, contents in [('asm', listing), ('c', logic + '\n')]:
            path = self.work / 'evidence' / ('m000_fn_1008.' + suffix)
            path.write_text(header + contents)
            info = dict(address='0x1008', module='m000', sha256=sha(path), lines=len(path.read_text().splitlines()))
            if suffix == 'c':
                info['decompiled'] = True
            self.export['evidence'][path.name] = info
        self.meta = dict(phase='READY', status='READY', source=str(self.binary), source_sha256=sha(self.binary),
                         out=str(self.out), modules=['m000'])
        write_json(self.work / 'ghidra-export.json', self.export)
        write_json(self.work / 'meta.json', self.meta)
        write_json(self.work / 'triage.json', {'opaque': [], 'modules': ['m000']})
        first = sample()
        self.value = dict(id='return_one', title='Return constant', status='verified', inputs=[], state=[],
                          guard='Unconditional.', effects=['Returns one.'], widths='Unsigned 32-bit result.',
                          ordering='One return.', consumer={'gap': 'No caller in the fixture.'},
                          example=dict(given='Incoming r0 is zero.', expected='Returns one.',
                                       distinguishes='Preserving the incoming register would return zero.'),
                          logic=first['logic'], proofs=first['proofs'])
        self.cursor = dict(id='advance_cursor', title='Advance one byte', status='verified',
                           inputs=['Pointer to a writable cursor byte.'], state=['Stored cursor value.'],
                           guard='Unconditional for a valid pointer.', effects=['Store the incremented low byte.'],
                           widths='Unsigned 8-bit store.', ordering='Read the cursor, add one, then store.',
                           consumer={'gap': 'The next reader is outside this fixture.'},
                           example=dict(given='The cursor starts at 255.', expected='The stored cursor becomes zero.',
                                        distinguishes='Saturation would leave the cursor at 255.'),
                           logic=logic, proofs=[dict(claim='Increment and store', module='m000', address='0x1008',
                                                   function='advance', evidence=[self.asm])])
        self.draft = {name: unknown() for name in SUBSYSTEMS}
        self.draft['gc']['mechanisms'] = [self.value, self.cursor]
        self.draft['other'] = unknown_other_report()

    def freeze(self):
        write_json(self.work / 'draft.json', self.draft)
        with patch('atlas_re.flow.rpc', return_value=self.export):
            frozen = freeze(self.pointer)
        self.assertEqual(frozen['status'], 'FROZEN', frozen)
        return read_json(self.work / 'draft-frozen.json')

    def publish_example(self):
        self.draft['gc'] = dict(sample(), mechanisms=[self.value, self.cursor], primary_mechanism='return_one')
        self.cursor['logic'] = (
            '#define B(ptr) (*(volatile uint8_t *)(uintptr_t)(ptr))\n'
            '// Returns the incremented low byte. | ' + self.asm + '\n'
            'uint8_t inc(uint8_t value);\n'
            'void advance(uintptr_t p) { B(p) = inc(B(p)); }')
        frozen = self.freeze()
        write_json(self.work/'verdict.json', make_verdict(frozen, self.export))
        with patch('atlas_re.flow.rpc'):
            status = finalize(self.pointer, self.out, self.work/'verdict.json')
        self.assertEqual(status['status'], 'PARTIAL')

    def test_primary_is_an_index_hint_and_does_not_hide_sibling_operations(self):
        self.publish_example()
        text = (self.out/'subsystems/gc.md').read_text()
        self.assertNotIn('#define', text)
        self.assertNotIn('C-фрагмент раздела', text)
        self.assertNotIn('uintptr_t)(ptr)', text)
        self.assertEqual(text.count('```c\n'), 2)
        for item in (self.value, self.cursor):
            self.assertIn(f"(#{item['id']})", text)
            self.assertEqual(text.count(f"### {item['id']}\n"), 1)
            for value in (item['title'], item['ordering'], item['guard'], item['example']['expected']):
                self.assertIn(value, text)
        self.assertIn('mem8[p] = inc(mem8[p]);', text)
        self.assertIn('Returns the incremented low byte.', text)
        self.assertIn(f'[ASM](../evidence/{self.asm})', text)
        self.assertIn('[Сборка мусора](subsystems/gc.md#операции) | 2', (self.out/'README.md').read_text())
        self.assertIn('#define', read_json(self.out/'mechanisms.json')['mechanisms'][1]['logic'])
        self.assertTrue(validate(self.out)['ok'])

    @unittest.skipUnless(os.getenv('ATLAS_TEST_EXPLORER'), 'optional browser check with a packed fixture')
    def test_offline_browser(self):
        self.publish_example()
        names = self.out.with_name('names.json')
        write_json(names, {'operations': {'gc.mechanism.advance_cursor': {'p': 'cursor', 'inc': 'advance_byte'}}})
        readable = self.out.with_name('readable')
        refresh_dossier(self.out, readable, names=names)
        script = Path(__file__).resolve().parents[1] / 'corpus/check_explorer.cjs'
        subprocess.run(['node', script, os.environ['ATLAS_TEST_EXPLORER'], readable], check=True, timeout=100)

    def test_offline_refresh_keeps_the_review_and_is_reproducible_without_the_image(self):
        # Simulate the former one-fragment publication with no extra source files.
        with patch('atlas_re.dossier.reading.stage_reading'):
            self.publish_example()
        self.assertFalse((self.out/'reading.json').exists())
        self.binary.unlink()
        self.work.rename(self.work.with_name('offline'))
        self.pointer.unlink()
        original = {p.relative_to(self.out): sha(p) for p in self.out.rglob('*') if p.is_file()}
        key = 'gc.mechanism.advance_cursor'
        mapping = self.out.with_name('names.json')
        write_json(mapping, {'operations':{key:{'p':'cursor', 'inc':'advance_byte'}},
                             'calls':{key:{'inc':'Adds one to the cursor and keeps its low byte.'}}})
        refreshed = self.out.with_name('updated')
        result = refresh_dossier(self.out, refreshed, names=mapping)
        self.assertEqual(result['operations'], 2)
        self.assertEqual(original, {p.relative_to(self.out):sha(p) for p in self.out.rglob('*') if p.is_file()})
        self.assertEqual(sha(self.out/'mechanisms.json'), sha(refreshed/'mechanisms.json'))
        before, after = [read_json(p/'simulator.json') for p in (self.out, refreshed)]
        for index in (before, after):
            del index['sha256']
        self.assertEqual(before, after)
        chapter = refreshed/'subsystems/gc.md'
        self.assertIn('mem8[cursor] = advance_byte(mem8[cursor]);', chapter.read_text())
        self.assertIn('Adds one to the cursor', chapter.read_text())
        for source, names, tag in [(refreshed,None,'again'), (self.out,refreshed/'reading.json','from-original')]:
            target = refreshed.with_name(tag)
            refresh_dossier(source, target, names=names)
            self.assertEqual(sha(refreshed/'simulator.json'), sha(target/'simulator.json'))
        chapter.write_text(chapter.read_text().replace('advance_byte(', 'fabricated('))
        write_json(refreshed/'simulator.json', simulator_index(refreshed))
        with self.assertRaisesRegex(ValueError, 'Markdown differs'):
            validate(refreshed)

    def test_refresh_rejects_names_for_a_different_image_or_nonexistent_fields(self):
        self.publish_example()
        path = self.out.with_name('names.json')
        dest = self.out.with_name('updated')
        for mapping in (None, {'source_sha256':'0'*64, 'names':{}},
                        {'addresses':{'0x1234':'absent'}}, {'operations':{'wrong.claim':{}}}):
            write_json(path, mapping)
            with self.subTest(mapping=mapping), self.assertRaises(ValueError):
                refresh_dossier(self.out, dest, names=path)
            self.assertFalse(dest.exists())
        self.assertTrue(validate(self.out)['ok'])

    def test_independent_lifecycle_and_portable_examples(self):
        frozen = self.freeze()
        self.assertEqual(read_json(self.work / 'before-skeptic-validation.json'), {})
        self.assertEqual(frozen['gc']['mechanisms'][1]['proofs'][0]['evidence'], ['m000_fn_1008.c', self.asm])
        verdict = make_verdict(frozen, self.export)
        write_json(self.work / 'verdict.json', verdict)
        with patch('atlas_re.flow.rpc'):
            status = finalize(self.pointer, self.out, self.work / 'verdict.json')
        self.assertEqual(status['status'], 'PARTIAL')
        self.assertEqual(read_json(self.work / 'final-validation.json'), {})
        doc = read_json(self.out / 'mechanisms.json')
        rows = doc['mechanisms']
        index = read_json(self.out / 'simulator.json')
        chapter = next(c for c in index['sections'] if c['id'] == 'gc')
        ids = ['gc.mechanism.return_one', 'gc.mechanism.advance_cursor']
        self.assertEqual(chapter['status'], 'not_found')
        self.assertEqual(chapter['mechanism_ids'], ids)
        self.assertEqual(index['mechanism_ids'], ids)
        self.assertEqual([r['claim_id'] for r in rows], ids)
        self.assertEqual([r['example'] for r in rows], [self.value['example'], self.cursor['example']])
        self.assertEqual([r['logic'] for r in rows], [self.value['logic'], self.cursor['logic']])
        self.assertTrue(all(r['behavioral_test'] == 'not_run_by_atlas' for r in rows))
        self.assertEqual(rows[1]['proofs'][0]['evidence'], ['evidence/m000_fn_1008.c', 'evidence/' + self.asm])
        self.assertEqual(index['sha256']['mechanisms.json'], sha(self.out / 'mechanisms.json'))
        validate_schema('simulator', index)
        validate_schema('mechanisms', doc)
        self.assertIn('[Локальные механизмы](../mechanisms.json)', (self.out / 'subsystems/gc.md').read_text())

        moved = self.out.rename(self.out.with_name('moved'))
        self.work.rename(self.work.with_name('unavailable'))
        self.binary.unlink()
        self.assertTrue(validate(moved)['ok'])
        consumer_index, operations = read_dossier.load(moved)
        self.assertEqual(consumer_index['mode'], 'reviewed')
        self.assertEqual(list(operations), ids)
        self.assertEqual(operations[ids[1]], rows[1])
        rows[1]['example']['expected'] = 'Saturates.'
        write_json(moved / 'mechanisms.json', doc)
        with self.assertRaisesRegex(ValueError, 'mechanisms.json'):
            read_dossier.load(moved)
        with self.assertRaisesRegex(ValueError, 'simulator'):
            validate(moved)

    def test_scope_and_nonpromotion_when_child_or_parent_is_rejected(self):
        self.cursor['status'] = 'hypothesis'
        frozen = self.freeze()
        verdict = make_verdict(frozen, self.export)
        reviews = {r['id']: r for r in verdict['reviews']}
        reviews['gc'].update(status='reject')
        reviews['gc.mechanism.return_one'].update(status='reject', reason='Unproven classification.')
        reviews['gc.mechanism.advance_cursor'].update(status='verified', dataflow_checked=True)
        accepted = apply_reviews(frozen, verdict, self.export, self.work)
        self.assertEqual(accepted['gc']['status'], 'not_found')
        self.assertEqual([(m['id'], m['status']) for m in accepted['gc']['mechanisms']],
                         [('advance_cursor', 'hypothesis')])
        self.assertIn('Unproven classification.', ' '.join(accepted['gc']['unknowns']))
        self.assertEqual(len(frozen['gc']['mechanisms']), 2)

        # A local proof in a chapter-level verdict cannot promote an authored
        # absence of the higher-level policy into a positive implementation.
        reviews['gc'].update(status='verified', dataflow_checked=True, evidence=[self.asm])
        accepted = apply_reviews(frozen, verdict, self.export, self.work)
        self.assertEqual(accepted['gc']['status'], 'not_found')
        self.assertFalse(mechanisms_complete(accepted, verdict['reviews']))

    def test_completion_tracks_independent_claim_confidence_and_open_remarks(self):
        verdict = make_verdict(self.draft, self.export)
        self.assertTrue(mechanisms_complete(self.draft, verdict['reviews']))
        row = next(r for r in verdict['reviews'] if r['id'] == 'gc.mechanism.advance_cursor')
        row['needs_revision'] = True
        self.assertFalse(mechanisms_complete(self.draft, verdict['reviews']))
        row['needs_revision'] = False
        self.draft['gc']['mechanisms'].pop()
        self.assertFalse(mechanisms_complete(self.draft, verdict['reviews']))
        row['status'] = 'reject'
        self.assertTrue(mechanisms_complete(self.draft, verdict['reviews']))

    def test_malformed_child_review_or_frozen_proof_is_isolated(self):
        reports = copy.deepcopy(self.draft)
        reports['other']['mechanisms'] = reports['gc'].pop('mechanisms')
        verdict = make_verdict(reports, self.export)
        row = next(r for r in verdict['reviews'] if r['id'] == 'other.mechanism.return_one')
        row['evidence'] = [self.asm]  # Valid reference to its sibling only.
        with self.assertRaisesRegex(ValueError, 'own proofs'):
            validate_verdict(reports, verdict, self.export)
        accepted = apply_reviews(reports, verdict, self.export, self.work)
        self.assertEqual([m['id'] for m in accepted['other']['mechanisms']], ['advance_cursor'])
        self.assertIn('own proofs', (self.work / 'quarantine/skeptic_other.mechanism.return_one.json').read_text())
        reports['other']['mechanisms'][0]['proofs'][0]['function'] = 'advance'
        validated = validate_reports(reports, self.binary, {}, self.export, self.work / 'evidence', self.work, 'final')
        self.assertEqual([m['id'] for m in validated['other']['mechanisms']], ['advance_cursor'])
        self.assertEqual(set(read_json(self.work / 'final-validation.json')), {'other.mechanism.return_one'})

    def test_explicit_primary_does_not_preserve_rejected_code_in_aggregate(self):
        self.draft['gc'] = dict(sample(), mechanisms=[self.value, self.cursor], primary_mechanism='return_one')
        frozen = self.freeze()
        self.assertEqual(frozen['gc']['primary_mechanism'], 'return_one')
        verdict = make_verdict(frozen, self.export)
        row = next(r for r in verdict['reviews'] if r['id'] == 'gc.mechanism.return_one')
        row.update(status='reject', reason='Local result rejected.')
        accepted = apply_reviews(frozen, verdict, self.export, self.work)
        self.assertEqual([m['id'] for m in accepted['gc']['mechanisms']], ['advance_cursor'])
        self.assertNotIn('primary_mechanism', accepted['gc'])
        self.assertEqual((accepted['gc']['status'], accepted['gc']['logic'], accepted['gc']['proofs']),
                         ('not_found', '', []))

        # With narrowed confidence the linked C and proofs remain available
        # at the same confidence in the machine handoff and chapter.
        row.update(status='inferred', reason='The return value is local.', dataflow_checked=True)
        write_json(self.work / 'verdict.json', verdict)
        with patch('atlas_re.flow.rpc'):
            finalize(self.pointer, self.out, self.work / 'verdict.json')
        section = next(c for c in read_json(self.out / 'simulator.json')['sections'] if c['id'] == 'gc')
        self.assertEqual(section['primary_mechanism'], 'gc.mechanism.return_one')
        self.assertEqual(section['status'], 'inferred')
        self.assertTrue(validate(self.out)['ok'])

    def test_numeric_examples_and_missing_consumer_can_remain_open(self):
        self.cursor['status'] = 'hypothesis'
        self.cursor['example']['given'] = 'A synthetic 0xff byte is stored at 0xf0000000.'
        self.cursor['widths'] = 'The low byte masks off 0xffffff00.'
        frozen = self.freeze()
        self.assertEqual(frozen['gc']['mechanisms'][1]['example'], self.cursor['example'])
        self.assertIn('gap', frozen['gc']['mechanisms'][1]['consumer'])

    def test_repairs_retain_local_claim_identity(self):
        for field in ('inputs', 'effects', 'widths', 'consumer', 'ordering'):
            with self.subTest(field=field):
                bad = dict(self.cursor)
                del bad[field]
                with self.assertRaisesRegex(ValueError, 'mechanism'):
                    report('gc', dict(unknown(), mechanisms=[bad]))
        for bad in (dict(self.cursor, example={'given': '255', 'expected': '0'}),
                    dict(self.cursor, status='hypothesis', example=dict(self.cursor['example'], distinguishes=' ')),
                    dict(self.cursor, consumer={'known': 'Host', 'gap': 'Unknown.'}),
                    dict(self.cursor, id=self.value['id'])):
            data = copy.deepcopy(self.draft)
            data['gc']['mechanisms'][1] = bad
            write_json(self.work / 'draft.json', data)
            issues = check_pass(self.pointer, 'gc')['details']['mechanisms']
            self.assertIn('mechanisms[1] ' + bad['id'], issues)
            with patch('atlas_re.flow.rpc') as worker:
                self.assertEqual(freeze(self.pointer)['status'], 'REFINEMENT_REQUIRED')
                worker.assert_not_called()
            self.assertEqual(read_json(self.work / 'draft.json')['gc']['mechanisms'][0], self.value)

        self.cursor['logic'] = '/* unknown */'
        self.cursor['proofs'][0]['evidence'] = ['m000_fn_1008.asm#L2-L99']
        write_json(self.work / 'draft.json', self.draft)
        details = check_pass(self.pointer, 'gc')['details']
        self.assertIn('gc.mechanism.advance_cursor', details['logic'])
        self.assertIn('mechanisms[1].proofs[0]', details['citations'])

    def test_revision_reuses_sibling_even_in_same_chapter(self):
        self.value['status'] = 'hypothesis'
        frozen = self.freeze()
        verdict = make_verdict(frozen, self.export)
        row = next(r for r in verdict['reviews'] if r['id'] == 'gc.mechanism.advance_cursor')
        row.update(needs_revision=True, follow_up='Which stored value distinguishes saturation?')
        archive = self.work / 'revisions/r0'
        write_json(archive / 'verdict.json', verdict)
        meta = dict(review_base=dict(snapshot=0, verdict_sha256=digest(canonical(verdict))))
        changed = copy.deepcopy(frozen)
        changed['gc']['mechanisms'][1]['ordering'] += ' The return follows the store.'
        scope = review_scope(self.work, meta, changed, self.export)
        self.assertEqual(scope['required_ids'], ['gc.mechanism.advance_cursor'])
        self.assertEqual(scope['sections']['gc']['mechanisms'], [changed['gc']['mechanisms'][1]])
        write_json(self.work / 'review-scope.json', scope)
        meta.update(draft_sha256=scope['draft_sha256'], export_sha256=scope['export_sha256'],
                    review_scope_sha256=digest(canonical(scope)))
        revised = dict(row, needs_revision=False)
        del revised['follow_up']
        merged = complete_review(self.work, meta, changed, self.export,
                                 dict(draft_sha256=meta['draft_sha256'], export_sha256=meta['export_sha256'],
                                      review_scope_sha256=meta['review_scope_sha256'], reviews=[revised]))
        self.assertEqual(set(merged['carried_from']['ids']), set(claims(frozen)) - {row['id']})
        validate_verdict(changed, merged, self.export)

    def test_chapter_review_includes_carried_mechanisms_as_context(self):
        frozen = self.freeze()
        verdict = make_verdict(frozen, self.export)
        next(r for r in verdict['reviews'] if r['id'] == 'gc')['needs_revision'] = True
        write_json(self.work / 'revisions/r0/verdict.json', verdict)
        meta = dict(review_base=dict(snapshot=0, verdict_sha256=digest(canonical(verdict))))
        scope = review_scope(self.work, meta, frozen, self.export)
        self.assertIn('gc', scope['required_ids'])
        self.assertEqual(scope['sections']['gc']['mechanisms'], frozen['gc']['mechanisms'])
        self.assertFalse(any(key.startswith('gc.mechanism.') for key in scope['required_ids']))

    def test_targeted_review_allows_only_additional_data_windows_and_identical_inventory_promotions(self):
        from atlas_re.workflow.recheck import _preserves_export
        prior = copy.deepcopy(self.export)
        prior['evidence']['m000_fn_1008.asm']['inspection'] = 'inventory'
        del prior['evidence']['m000_fn_1008.c']
        window = dict(address=BASE, file_offset=BASE, bytes=CODE.hex(), sha256=digest(CODE))
        prior['modules']['m000']['data_windows'] = [window]
        new = copy.deepcopy(prior)
        del new['evidence']['m000_fn_1008.asm']['inspection']
        new['evidence']['m000_fn_1008.c'] = self.export['evidence']['m000_fn_1008.c']
        new['modules']['m000']['data_windows'].append(dict(address=BASE + 4, file_offset=BASE + 4,
                                                          bytes=CODE[4:].hex(), sha256=digest(CODE[4:])))
        new['modules']['m000']['references'] = [{'from': BASE + len(CODE), 'to': BASE}]
        self.assertTrue(_preserves_export(prior, new))
        changed = copy.deepcopy(new)
        changed['modules']['m000']['data_windows'][0]['bytes'] = '00'
        self.assertFalse(_preserves_export(prior, changed))
        new['evidence']['m000_fn_1008.asm']['sha256'] = 'changed'
        self.assertFalse(_preserves_export(prior, new))
