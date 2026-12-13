import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from atlas_re.common import canonical, digest, read_json, write_json
from atlas_re.mcp_bridge import Bridge
from atlas_re.model import claims
from support import elf, export_for, sample, unknown


class FrozenClaimTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.work = root / 'runs/attempt'
        self.work.mkdir(parents=True)
        pointer = root / 'current'
        write_json(pointer, {'work': 'runs/attempt'})
        self.reader = Bridge(pointer, readonly=True)
        self.writer = Bridge(pointer, readonly=False)
        binary = root / 'fixture.elf'
        binary.write_bytes(elf())
        self.export = export_for(self.work, binary)
        unit = sample()
        hypothesis = dict(id='meaning', status='hypothesis', interpretation='Возможный код успеха.',
                          check='Trace the caller.', evidence=['m000_fn_1000.asm#L2'])
        unit['hypotheses'] = [hypothesis]
        self.mechanism = dict(id='value', title='Возврат единицы', status='verified', inputs=[], state=[],
                              guard='Always.', effects=['Returns one.'], widths='Unsigned word.', ordering='Return.',
                              consumer={'gap': 'No callers.'}, example={'given': 'r0=0', 'expected': 'r0=1',
                              'distinguishes': 'Preserving r0 would return zero.'}, logic=unit['logic'], proofs=unit['proofs'])
        self.draft = {'gc': unit, 'rain': unknown()}
        self.meta = dict(phase='FROZEN', export_sha256=digest(canonical(self.export)))
        self.sync()
        self.enterContext(patch('atlas_re.mcp_bridge.rpc', side_effect=AssertionError('unexpected worker call')))

    def sync(self, scope=None):
        write_json(self.work / 'draft-frozen.json', self.draft)
        self.meta['draft_sha256'] = digest(canonical(self.draft))
        if scope is not None:
            write_json(self.work / 'review-scope.json', scope)
            self.meta['review_scope_sha256'] = digest(canonical(scope))
        write_json(self.work / 'meta.json', self.meta)

    def get(self, **args):
        return self.reader.call('review_claim', args)

    def test_legacy_full_snapshot_and_paginated_required_ids(self):
        self.assertIn('review_claim', {s['name'] for s in self.reader.specs()})
        self.assertNotIn('review_claim', self.writer.tools)
        ids = sorted(claims(self.draft))
        first = self.get(limit=2)
        second = self.get(offset=first['next'], limit=2)
        self.assertEqual(first['total'], len(ids))
        rows = first['required_ids'] + second['required_ids']
        self.assertEqual([r['id'] for r in rows], ids)
        self.assertIsNone(second['next'])
        self.assertEqual(rows[1]['title'], 'gc_fixture_return')
        self.assertEqual(rows[1]['status'], 'verified')
        self.assertNotIn('review_scope_sha256', first)
        self.assertEqual(first['draft_sha256'], self.meta['draft_sha256'])
        self.assertEqual(first['export_sha256'], self.meta['export_sha256'])
        self.assertEqual(self.get(id='gc')['claim']['logic'], self.draft['gc']['logic'])
        for field in ('constants', 'structs', 'hypotheses'):
            self.assertNotIn(field, self.get(id='gc')['claim'])
        self.assertEqual(self.get(id='gc.constant.gc_fixture_return')['claim'], self.draft['gc']['constants'][0])
        self.assertEqual(self.get(id='gc.hypothesis.meaning')['claim'], self.draft['gc']['hypotheses'][0])
        read_back = self.reader.call('read_artifact', {'path': 'draft-frozen.json'})
        self.assertEqual(json.loads(read_back['text']), self.draft)

    def test_targeted_scope_omits_carried_sibling_even_in_same_chapter(self):
        sibling = dict(self.mechanism, id='sibling')
        self.draft['gc'].update(mechanisms=[self.mechanism, sibling], primary_mechanism='value')
        self.sync()
        keys = ['gc', 'gc.mechanism.value']
        scope = dict(draft_sha256=self.meta['draft_sha256'], export_sha256=self.meta['export_sha256'],
                     sections={'gc': dict(self.draft['gc'], mechanisms=[self.mechanism])}, required_ids=keys)
        self.sync(scope)
        result = self.get()
        self.assertEqual(result['review_scope_sha256'], digest(canonical(scope)))
        self.assertEqual([r['id'] for r in result['required_ids']], keys)
        parent = self.get(id='gc')['claim']
        self.assertEqual(parent['primary_mechanism'], 'value')
        self.assertNotIn('mechanisms', parent)
        self.assertEqual(self.get(id=keys[1])['claim'], self.mechanism)
        for hidden in ('gc.mechanism.sibling', 'gc.constant.gc_fixture_return', 'rain', '../draft-frozen.json'):
            with self.assertRaisesRegex(ValueError, 'outside frozen review'):
                self.get(id=hidden)
        scope['sections']['gc']['mechanisms'][0] = dict(self.mechanism, guard='Changed.')
        self.sync(scope)
        with self.assertRaisesRegex(ValueError, 'required claims'):
            self.get()

    def test_chapter_can_read_carried_mechanism_without_adding_a_verdict(self):
        sibling = dict(self.mechanism, id='sibling', title='Another operation in the chapter summary')
        self.draft['gc'].update(mechanisms=[self.mechanism, sibling], primary_mechanism='value')
        self.sync()
        scope = dict(draft_sha256=self.meta['draft_sha256'], export_sha256=self.meta['export_sha256'],
                     sections={'gc': copy.deepcopy(self.draft['gc'])}, required_ids=['gc'])
        self.sync(scope)
        self.assertEqual([row['id'] for row in self.get()['required_ids']], ['gc'])
        related = self.get(id='gc')['related_mechanisms']
        self.assertEqual([(r['id'], r['review_required']) for r in related],
                         [('gc.mechanism.value', False), ('gc.mechanism.sibling', False)])
        result = self.get(id='gc.mechanism.sibling')
        self.assertEqual(result['claim'], sibling)
        self.assertFalse(result['review_required'])
        scope['sections']['gc']['mechanisms'][1]['logic'] = 'altered C'
        self.sync(scope)
        with self.assertRaisesRegex(ValueError, 'different frozen mechanism context'):
            self.get(id='gc.mechanism.sibling')

    def test_miscellaneous_finding_own_hypothesis_and_struct_fields(self):
        source = self.draft['gc']
        structure = dict(name='Cursor', status='inferred', size=1, memory='unknown', readers=[], writers=[],
                         proofs=source['proofs'], fields=[dict(name='index', type='uint8_t', offset=0, count=1,
                                                             evidence=['m000_fn_1000.asm#L2'])])
        finding = dict(id='one', title='One', category='optimization', status='inferred', why_nonobvious='Constant.',
                       summary=['Returns one.', 'Caller unknown.'], logic=source['logic'], proofs=source['proofs'],
                       hypotheses=source['hypotheses'])
        self.draft['other'] = dict(status='inferred', scope='Service code.', findings=[finding], structs=[structure],
                                   mechanisms=[self.mechanism], constants=[], unknowns=[])
        self.sync()
        ids = [row['id'] for row in self.get()['required_ids']]
        self.assertNotIn('other', ids)
        self.assertEqual(self.get(id='other.struct.Cursor')['claim'], structure)
        self.assertEqual(self.get(id='other.mechanism.value')['claim'], self.mechanism)
        self.assertEqual(self.get(id='other.finding.one')['claim'], {k: v for k, v in finding.items() if k != 'hypotheses'})
        self.assertEqual(self.get(id='other.finding.one.hypothesis.meaning')['claim'], source['hypotheses'][0])
        for invalid in [dict(limit=0), dict(offset=-1), dict(limit=129), dict(id='gc', limit=16001)]:
            with self.assertRaises(ValueError):
                self.get(**invalid)

    def test_long_claim_json_pages_preserve_unicode_and_own_fields(self):
        self.mechanism['unknowns'] = ['Новая проверка 💾. ' * 850]
        self.draft['gc']['mechanisms'] = [self.mechanism]
        self.sync()
        before = (self.work / 'meta.json').read_bytes()
        key = 'gc.mechanism.value'
        first = self.get(id=key)
        self.assertEqual(first['next'], 12000)
        text = first['text']
        offset = first['next']
        while offset is not None:
            page = self.get(id=key, offset=offset, limit=1200)
            text += page['text']
            offset = page['next']
        self.assertEqual(json.loads(text), self.mechanism)
        self.assertEqual(len(text), first['total_chars'])
        self.assertEqual((self.work / 'meta.json').read_bytes(), before)

    def test_wrong_phase_tampered_files_and_inconsistent_scope_are_refused(self):
        self.meta['phase'] = 'READY'
        self.sync()
        with self.assertRaisesRegex(ValueError, 'phase READY'):
            self.get()
        self.meta['phase'] = 'FROZEN'
        scope = dict(draft_sha256=self.meta['draft_sha256'], export_sha256=self.meta['export_sha256'],
                     sections={'gc': self.draft['gc']}, required_ids=['gc'])
        self.sync(scope)
        for filename in ('draft-frozen.json', 'ghidra-export.json', 'review-scope.json'):
            path = self.work / filename
            data = read_json(path)
            write_json(path, dict(data, modified=True))
            with self.assertRaisesRegex(ValueError, 'hash mismatch'):
                self.get(id='gc')
            write_json(path, data)
        for invalid in [dict(scope, draft_sha256='wrong'), dict(scope, required_ids=['gc', 'gc']),
                        dict(scope, required_ids=['gc.constant.gc_fixture_return', 'gc']),
                        dict(scope, required_ids=['rain']), dict(scope, required_ids=['missing'])]:
            self.sync(copy.deepcopy(invalid))
            with self.assertRaises(ValueError):
                self.get()
