import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from atlas_re.analysis.candidate_index import dispatch_slots, identify_templates, neighbors
from atlas_re.workflow.candidates import command, coverage, ledger_path
from atlas_re.common import read_json, write_json


class CandidatePassTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.pointer = base / 'current'
        self.work = base / 'runs' / 'a'
        self.meta = dict(phase='READY', modules=['m000'], candidate_passes=True)
        write_json(self.pointer, dict(work='runs/a'))
        write_json(self.work / 'meta.json', self.meta)
        (self.work / 'evidence').mkdir()
        self.audit = []
        self.edges = {}
        self.rows = [dict(address=hex(i * 16), score=20-i, reasons=['loop'])
                     for i in range(1, 10)]
        mock = patch('atlas_re.workflow.candidates.rpc', side_effect=self.scan)
        mock.start()
        self.addCleanup(mock.stop)

    def scan(self, session, method, module, subsystem, address=None, tables=None, hints=None):
        self.assertEqual(method, 'candidate_scan')
        return self.edges.get(address, {}) if address else self.rows

    def call(self, action):
        return command(self.pointer, 'gc', action, self.work / 'trace.json')

    def trace(self, addr, verdict='not_relevant', follow=None):
        stem = f'm000_fn_{addr[2:]}'
        (self.work / 'evidence' / (stem + '.asm')).write_text('header\ninstruction\n')
        p = dict(claim='local observation', address=addr, module='m000', function='fn',
                 evidence=[stem + '.asm#L2'])
        t = dict(address=addr, module='m000', verdict=verdict, summary='checked',
                 last_link='register', shared_tables=[], follow_ups=follow or [], proofs=[p])
        if verdict == 'relevant':
            t['logic'] = 'return value;'
        write_json(self.work / 'trace.json', t)
        self.audit.append({'method': 'function', 'pass': 'gc', 'opened_address': addr, 'module': 'm000'})
        write_json(self.work / 'search-audit.json', dict(calls=self.audit))
        return t

    def test_exhaustion_resume_and_frontier(self):
        self.edges = {'0x10': {'0xb0': ['callers']}}
        self.assertEqual(self.call('next-candidate')['candidate']['address'], '0x10')
        t = self.trace('0x10', 'relevant', ['0xb0'])
        next_task = self.call('record-trace')
        self.assertEqual(next_task['previous_trace'], t)
        self.assertEqual(next_task, self.call('record-trace'))
        seen = ['0x10']
        while next_task['status'] == 'TRACE':
            addr = next_task['candidate']['address']
            self.assertNotIn(addr, seen)
            seen.append(addr)
            self.trace(addr)
            next_task = self.call('record-trace')
        synthesis = self.call('synthesize')
        self.assertEqual(synthesis['reason'], 'exhausted')
        self.assertEqual(synthesis['frontier_count'], 0)
        self.assertEqual(set(seen), {'0xb0', *(r['address'] for r in self.rows)})
        first = command(self.pointer, 'gc', 'synthesize', limit=3)
        second = command(self.pointer, 'gc', 'synthesize', offset=first['next_offset'], limit=20)
        self.assertEqual(first['traces'] + second['traces'], synthesis['traces'])
        self.assertIsNone(second['next_offset'])
        self.assertFalse(coverage(self.work, self.meta, 'gc', {'proofs': []})[0])
        self.assertTrue(coverage(self.work, self.meta, 'gc', t)[0])

    def test_legacy_frontier_promoted_and_deep_cycle_terminates(self):
        self.rows = self.rows[:1]
        self.call('next-candidate')
        path = ledger_path(self.work, 'gc')
        q = read_json(path)
        q['frontier'] = q['pending'] * 2
        q.update(pending=[], closed_chain=True)
        write_json(path, q)
        self.assertFalse(coverage(self.work, self.meta, 'gc', {'proofs': []})[0])
        self.edges = {hex(i): {hex(i + 1): ['calls']} for i in range(16, 23)}
        self.edges['0x17'] = {'0x10': ['callers']}
        for i in range(16, 24):
            self.assertEqual(self.call('next-candidate')['candidate']['address'], hex(i))
            self.trace(hex(i), 'relevant', list(self.edges[hex(i)]))
            last = self.call('record-trace')
        self.assertEqual(last['reason'], 'exhausted')

    def test_reject_invalid_evidence_and_unconnected_addresses_atomically(self):
        self.call('next-candidate')
        before = read_json(ledger_path(self.work, 'gc'))
        for follow, anchor in [(['0xab'], 'L2'), ([], 'L3')]:
            t = self.trace('0x10', 'relevant', follow)
            t['proofs'][0]['evidence'] = ['m000_fn_10.asm#' + anchor]
            write_json(self.work / 'trace.json', t)
            with self.assertRaises(ValueError):
                self.call('record-trace')
            self.assertEqual(read_json(ledger_path(self.work, 'gc')), before)
        with self.assertRaises(ValueError):
            self.call('synthesize')

    def test_local_fragment_required_and_limited_search_preserves_it(self):
        self.call('next-candidate')
        t = self.trace('0x10', 'relevant')
        t.pop('logic')
        write_json(self.work / 'trace.json', t)
        with self.assertRaisesRegex(ValueError, 'logic'):
            self.call('record-trace')
        t['logic'] = 'return value;'
        write_json(self.work / 'trace.json', t)
        self.call('record-trace')
        ok, why = coverage(self.work, self.meta, 'gc', {'proofs': []}, allow_limited=True)
        self.assertFalse(ok)
        self.assertIn('ASM', why)
        self.assertTrue(coverage(self.work, self.meta, 'gc', t, allow_limited=True)[0])

    def test_effect_in_writer_requires_store_inside_the_anchor(self):
        self.rows[0]['reasons'] = ['paired conditional register updates']
        self.edges = {'0x10': {'0xb0': ['callers'], '0xa0': [
            'also called by 0xb0', 'store address uses 0x800', 'store sites for 0x800: 0xa2']}}
        self.call('next-candidate')
        t = self.trace('0x10', 'relevant')
        t['shared_tables'] = ['0x800']
        write_json(self.work / 'trace.json', t)
        self.assertEqual(self.call('record-trace')['candidate']['address'], '0xb0')
        self.trace('0xb0', 'relevant')
        self.assertEqual(self.call('record-trace')['candidate']['address'], '0xa0')
        t = self.trace('0xa0', 'relevant')
        t['effect_evidence'] = t['proofs'][0]['evidence'][0]
        write_json(self.work / 'trace.json', t)
        ledger = ledger_path(self.work, 'gc')
        original = read_json(ledger)
        path = self.work / 'evidence/m000_fn_a0.asm'
        path.write_text('header\n0xa0: other effect\n0xa2: store\n')
        self.call('record-trace')
        self.assertTrue(read_json(ledger)['open_paths'])
        write_json(ledger, original)
        t['effect_evidence'] = 'm000_fn_a0.asm#L3'
        t['proofs'][0]['evidence'] = [t['effect_evidence']]
        write_json(self.work / 'trace.json', t)
        self.call('record-trace')
        self.assertFalse(read_json(ledger)['open_paths'])

    def test_partial_trace_prioritizes_explicit_successor(self):
        self.edges = {'0x10': {'0xb0': ['callers'], '0xa0': ['calls']}}
        self.call('next-candidate')
        self.trace('0x10', 'inconclusive', ['0xb0'])
        task = self.call('record-trace')
        self.assertEqual(task['candidate']['address'], '0xb0')
        self.assertEqual(task['previous_trace']['address'], '0x10')

    def test_empty_and_legacy(self):
        self.assertIsNone(coverage(self.work, {}, 'gc', {}))
        self.assertFalse(coverage(self.work, self.meta, 'gc', {})[0])
        self.rows = []
        self.assertEqual(self.call('next-candidate')['reason'], 'exhausted')
        self.assertTrue(coverage(self.work, self.meta, 'gc', {'proofs': []})[0])

    def test_independent_roots_and_effect(self):
        self.edges = {'0x10': {'0xb0': ['calls']}, '0xb0': {'0x10': ['callers'], '0xee': ['callers']}}
        self.call('next-candidate')
        self.trace('0x10', 'relevant')
        self.call('record-trace')
        t = self.trace('0xb0', 'relevant', ['0x10'])
        t['effect_evidence'] = 'm000_fn_b0.asm#L2'
        write_json(self.work / 'trace.json', t)
        self.assertEqual(self.call('record-trace')['candidate']['address'], '0x20')
        self.trace('0x20')
        self.assertEqual(self.call('record-trace')['status'], 'TRACE')


class StructuralSignalTests(unittest.TestCase):
    def test_identify_layout_and_dispatch_slot(self):
        data = bytearray(512)
        data[20:40] = b'SERIAL'.ljust(20)
        data[46:94] = b'FIRMWARE' + b'DISK'.ljust(40)
        self.assertEqual(list(identify_templates(data)), [0])
        self.assertFalse(list(identify_templates(data[:511])))
        entries = list(range(256, 288, 4))
        for i in range(8):
            data[i] = i
            data[256+4*i:260+4*i] = entries[i].to_bytes(4, 'big')
        data[0xe7] = 3
        data[:256] = bytes(v if v < 8 else 0 for v in data[:256])
        slots = dispatch_slots(data, dict(offset=256, count=8), 'big', set(entries))
        self.assertEqual(slots, {0xe7: entries[3]})

    def test_unmapped_hex_requires_a_witness_in_cited_evidence(self):
        from atlas_re.common import sha
        from atlas_re.dossier.evidence import format_unmapped_operands

        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            name = 'm001_fn_10.asm'
            path = directory / name
            path.write_text('header\n0x10: 00 mov r1, 0xabcd\n0x12: 00 mov r1, 0xeeee\n')
            export = dict(modules={'m001': {'regions': [{'start': 16, 'end': 32}]}},
                          evidence={name: dict(module='m001', sha256=sha(path))})
            proof = dict(module='m001', claim='0xabcd', evidence=[name + '#L2'])
            section = dict(scope='0xabcd 0xeeee m001:0xabcd 0x10 literal(0xabcd)', proofs=[proof])
            expected = 'literal(0xabcd) 0xeeee m001 literal(0xabcd) 0x10 literal(0xabcd)'
            for _ in range(2):
                format_unmapped_operands({'gc': section}, export, directory)
                self.assertEqual(section['scope'], expected)
                self.assertEqual(proof['claim'], 'literal(0xabcd)')

    def test_neighbors_justify_each_followup(self):
        index = ({1: dict(calls={2}, callers={3}, data={40})}, {40: {1, 2, 4}})
        edges = neighbors(index, '0x1', ['0x28'])
        self.assertEqual(edges['0x2'], ['calls', 'shared data 0x28'])
        self.assertEqual(edges['0x4'], ['shared data 0x28'])
        with self.assertRaises(ValueError):
            neighbors(index, '0x1', ['0x29'])
