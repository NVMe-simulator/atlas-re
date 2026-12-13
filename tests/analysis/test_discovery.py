import tempfile
import unittest
from pathlib import Path

from atlas_re.workflow.audit import evaluate_search_depth
from atlas_re.common import SUBSYSTEMS, canonical, digest, write_json
from atlas_re.analysis.discovery import anchors, signatures, landmarks, call_route, pointer_frontier
from atlas_re.mcp_bridge import Bridge, asm_window
from atlas_re.analysis.objectives import OBJECTIVES


class DiscoveryTests(unittest.TestCase):
    def test_questions_and_anchors_for_every_section(self):
        self.assertEqual(set(OBJECTIVES), {*SUBSYSTEMS, 'other'})
        for name, term in zip((*SUBSYSTEMS, 'other'), ('L2P miss', 'GcVictimList', 'eraseCount', 'pSLC',
                'way_priority', 'NVMe', 'parityStripe', 'readRetry', 'CAM_Lookup')):
            self.assertIn(name, anchors(term), term)
        self.assertFalse(anchors('training constrain platform serialise compare'))
        self.assertFalse(dict(signatures({'INT_XOR'}, True, True, [], True, set())))

    def test_disjoint_groups_ignore_hub_and_cover_even_unlabeled_isolates(self):
        def row(i):
            return dict(site_calls={}, xref_data={4}, callers=set(), tags={}, motifs={},
                        length=i, unresolved_tables=[])
        rows = {i: row(i) for i in range(18)}
        for i in range(1, 16):
            rows[i]['site_calls'][0] = (i, 'UNCONDITIONAL_CALL')
            rows[0]['callers'].add(i)
        rows[16]['xref_data'].add(8)
        rows[17]['xref_data'].add(8)
        groups = landmarks((rows, {}))
        self.assertEqual(groups, landmarks((dict(reversed(rows.items())), {})))
        members = [g['members'] for g in groups]
        self.assertIn(['0x11', '0x10'], members)
        self.assertEqual(len(members), 17)
        self.assertCountEqual([v for m in members for v in m], map(hex, rows))

    def test_mixed_starts_are_distinct_bounded_and_do_not_confuse_modules(self):
        from atlas_re.analysis.discovery import mixed_starts
        rows = {i: dict(length=i*2, site_calls={j: None for j in range(5-i)}) for i in range(1,5)}
        ranked = [dict(module='m0', address='0x4')]
        idx = {'m0':rows, 'm1':rows}
        seen = {('m0','0x4')}
        mixed = mixed_starts(ranked, idx, 6, seen)
        keys = {(r['module'], r['address']) for r in mixed}
        self.assertEqual(len(keys), 6)
        self.assertFalse(keys & seen)
        self.assertIn(('m1','0x4'), keys)
        self.assertEqual(mixed_starts(ranked, idx, 1), ranked)
        self.assertFalse(mixed_starts(ranked, idx, 0))

    def test_route_is_directed_and_bounded_even_on_cycles(self):
        rows = {i: {'site_calls': {(i+1)%7: (16+i, 'CALL')}} for i in range(7)}
        found = call_route(rows, 1, 4)
        self.assertEqual([r['site'] for r in found['hops']], ['0x11', '0x12', '0x13'])
        self.assertEqual(call_route(rows, 1, 0)['status'], 'no_indexed_path_within_depth')
        self.assertEqual(call_route(rows, 1, 4, edge_limit=2)['status'], 'edge_limit')
        with self.assertRaises(ValueError):
            call_route(rows, 0, 7)

    def test_pointer_frontier_uses_backed_executable_ranges_and_endian(self):
        for w, endian, arm in [(4, 'little', True), (8, 'big', False)]:
            code = dict(start=0x1000, file_offset=0, file_size=32, flags=5)
            table = dict(start=0x8000, file_offset=32, file_size=w*4, flags=4)
            words = (0x1000+arm, 0x1008+arm, 0x1010+arm, 0x1030)
            binary = bytes(32) + b''.join(v.to_bytes(w, endian) for v in words)
            hits = pointer_frontier(binary, [code, table], [0x8000, 0x8001], {0x1008}, w, endian, arm)
            self.assertEqual([r['target'] for r in hits[0x8000]['without_entry']], ['0x1000', '0x1010'])
            self.assertEqual(hits[0x8000]['without_entry'][1]['slot'], hex(0x8000 + 2*w))
            code['flags'] = 4
            self.assertFalse(pointer_frontier(binary, [code, table], [0x8000], set(), w, endian, arm))

    def test_empty_other_must_be_scoped_for_bounded_pass(self):
        audit = dict(calls=[], function_counts={'m000': 150})
        draft = dict(other={'status':'not_found', 'findings':[]})
        self.assertFalse(evaluate_search_depth(draft, audit, {}))  # legacy runs
        self.assertIn('no_functions_opened', evaluate_search_depth(draft, audit, {}, include_other=True)['other']['reasons'])
        audit['calls'] = [dict(module='m000', method='function', opened_address='0x10', **{'pass':'other'}),
                          dict(module='m000', method='access_sites', returned=2, **{'pass':'other'})]
        self.assertFalse(evaluate_search_depth(draft, audit, {}, include_other=True))

    def test_asm_window_verifies_whole_file_and_respects_role(self):
        self.assertNotIn('asm_window', Bridge('current', False).tools)
        self.assertNotIn('operand_slice', Bridge('current', True).tools)
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            path = work / 'evidence/m001_fn_ab.asm'
            path.parent.mkdir()
            path.write_text(''.join(f'line {i}\n' for i in range(1, 241)))
            checksum = digest(path.read_bytes())
            ex = dict(evidence={path.name: dict(sha256=checksum)})
            write_json(work/'ghidra-export.json', ex)
            meta = dict(export_sha256=digest(canonical(ex)))
            for ref in ('L1', 'L3-L2', 'L2-L131', 'L241'):
                with self.assertRaises(ValueError):
                    asm_window(work, meta, path.name+'#'+ref)
            window = asm_window(work, meta, path.name+'#L90-L217', 16)
            self.assertEqual((window['first_line'], window['last_line'], window['sha256']), (90, 217, checksum))
            self.assertEqual(window['text'].splitlines()[0], 'line 90')
            path.write_text('changed header\n'+path.read_text().split('\n',1)[1])
            with self.assertRaisesRegex(ValueError, 'hash mismatch'):
                asm_window(work, meta, path.name+'#L95')
