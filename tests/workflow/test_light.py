import tempfile
import unittest
from pathlib import Path

from atlas_re.analysis.candidate_index import ranked
from atlas_re.workflow.candidates import amend_trace, coverage, extend_path, ledger_path
from atlas_re.common import write_json
from atlas_re.dossier.pseudocode import logic_issues


class LightweightPassTests(unittest.TestCase):
    def test_strong_host_signal_required_but_weak_signal_still_ranks(self):
        weak = {'command 0x1': 1, 'buffer size 512': 3, 'memory write': 1}
        strong = {'command 0xec': 4}
        rows = {i: {'signals': {'host_and_cache': signals}} for i, signals in
                enumerate((weak, strong, weak | strong))}
        self.assertEqual([r['address'] for r in ranked((rows, {}), 'host_and_cache')],
                         ['0x2', '0x1'])

    def test_closed_branch_depth_and_hub(self):
        current = dict(module='m000', address='0x20', reasons=[])
        edges = {hex(i): ['callers'] for i in range(16)}
        for finished, depth, expected in ((True, 0, []), (False, 4, []), (False, 1, ['0x5'])):
            q = dict(traces=[], subsystem='gc', visited_roots=[], pending=[], budget=12)
            t = dict(shared_tables=[], follow_ups=['0x5'], verdict='relevant')
            extend_path(q, dict(current, depth=depth), t, edges, finished)
            self.assertEqual([r['address'] for r in q['pending']], expected)

    def test_shared_buffer_keeps_independent_host_seed_within_budget(self):
        seed = dict(module='m000', address='0x20', reasons=['possible opcode slot'], depth=0)
        current = dict(module='m000', address='0x10', reasons=[], depth=0)
        q = dict(traces=[current], subsystem='host_and_cache', visited_roots=[['m000', '0x10']],
                 pending=[seed], budget=3)
        edges = {hex(i): ['also called by 0x30'] for i in range(32, 49)}
        trace = dict(shared_tables=[], follow_ups=['0x30'], verdict='relevant')
        extend_path(q, current, trace, edges, False)
        self.assertIn(seed, q['pending'])
        self.assertEqual(len(q['pending']), 2)
        self.assertEqual(q['pending'][0]['address'], '0x30')

    def test_ranges_and_targeted_amendment(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / 'evidence').mkdir()
            filename = 'm000_fn_20.asm'
            (work / 'evidence' / filename).write_text('header\n' + 'instruction\n' * 10)
            def ref(lines):
                return filename + '#' + lines
            p = dict(module='m000', address='0x20', evidence=[ref('L2-L4'), ref('L5-L7')])
            t = dict(module='m000', address='0x20', proofs=[p], verdict='relevant')
            q = dict(completed=[], pending=[], frontier=[], traces=[t])
            def check(lines):
                write_json(ledger_path(work, 'gc'), q)
                return coverage(work, {}, 'gc', {'proofs': [dict(p, evidence=[ref(lines)])]})[0]
            self.assertTrue(check('L3-L7'))
            self.assertFalse(check('L7-L9'))
            amend_trace(work, q, dict(module='m000', address='0x20', proof_index=0,
                                      evidence=[ref('L8-L9')]))
            self.assertTrue(check('L7-L9'))
            with self.assertRaises(ValueError):
                amend_trace(work, q, dict(module='m000', address='0x20', proof_index=0,
                                          evidence=[ref('L11-L12')]))

    def test_hypothesis_range_can_span_adjacent_proofs_but_not_gaps(self):
        from atlas_re.model import hypotheses

        name = 'm000_fn_20.asm#L'
        h = dict(id='role', status='hypothesis', interpretation='Uses an index.', check='Follow the write.',
                 evidence=[name + '3-L6'])
        unit = dict(proofs=[dict(evidence=[name + '2-L4', name + '5-L8'])], hypotheses=[h])
        hypotheses(unit)
        unit['proofs'][0]['evidence'][1] = name + '6-L8'
        with self.assertRaisesRegex(ValueError, 'local proof'):
            hypotheses(unit)

    def test_caller_proof_requires_an_instruction_targeting_the_named_callee(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            name = 'm000_fn_10.asm'
            (directory / name).write_text('header\n0x10: 00  bl 0x00002000\n0x14: 00  mov r0,0x2000\n')
            for line, valid in ((2, True), (3, False)):
                ref = name + '#L' + str(line)
                code = f'// вызов | {ref}\nvoid FUN_2000(void);\nFUN_2000();'
                self.assertEqual(not logic_issues(code, {ref}, evidence_dir=directory), valid)
