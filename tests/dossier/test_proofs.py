"""Proof anchors and original source locations for fields and structures."""
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import Mock

from ghidra_smoke import arm_raw
from support import BASE, elf, export_for, sample, unknown

from atlas_re.common import SUBSYSTEMS
from atlas_re.dossier.evidence import normalize_after_freeze
from atlas_re.dossier.render import render
from atlas_re.ghidra_worker import Backend, instruction_references, select_candidate
from atlas_re.model import structure
from atlas_re.triage import Extractor, arm_vectors, override_candidate, raw_candidates
from atlas_re.validator import data_target_matches, validate


class ProofAnchorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.binary = self.root / 'fixture.elf'; self.binary.write_bytes(elf())
        self.export = export_for(self.root, self.binary)
        self.triage = Extractor(self.root / 'unpacked', {}).run(self.binary)
        self.reports = {k: unknown() for k in SUBSYSTEMS}; self.reports['gc'] = sample()

    def dossier(self):
        out = self.root / 'device'
        render(out, self.binary, self.triage, self.reports, self.export, self.root / 'evidence')
        return out

    def test_stale_c_lines_become_function_file(self):
        self.reports['gc']['proofs'][0]['evidence'][0] = 'm000_fn_1000.c#L999-L1000'
        fixed = normalize_after_freeze(self.reports, self.export)
        self.assertEqual(fixed['gc']['proofs'][0]['evidence'][0], 'm000_fn_1000.c')
        self.reports = fixed
        self.assertTrue(validate(self.dossier(), self.export)['ok'])

    def test_asm_still_requires_real_lines(self):
        self.reports['gc']['proofs'][0]['evidence'][1] = 'm000_fn_1000.asm#L999-L1000'
        self.reports = normalize_after_freeze(self.reports, self.export)
        with self.assertRaisesRegex(ValueError, 'ASM anchor'): validate(self.dossier(), self.export)

    def test_rename_only_observed_alias(self):
        f = self.export['modules']['m000']['functions']['0x1000']
        f.update(name='new_name', aliases=['get_one'])
        fixed = normalize_after_freeze(self.reports, self.export)
        self.assertEqual(fixed['gc']['proofs'][0]['function'], 'new_name')
        self.reports['gc']['proofs'][0]['function'] = 'invented_name'
        fixed = normalize_after_freeze(self.reports, self.export)
        self.assertEqual(fixed['gc']['proofs'][0]['function'], 'invented_name')

    def test_hex_masks_in_c_block(self):
        self.reports['gc']['logic'] = 'return ((flags & 0xff) == 0x80) ? 0x1234 : 0;'
        self.assertTrue(validate(self.dossier(), self.export)['ok'])

    def test_qualified_va_in_c_still_checked(self):
        self.reports['gc']['logic'] = 'return 0xff; /* m000:0xdeadbeef */'
        with self.assertRaisesRegex(ValueError, 'address'): validate(self.dossier(), self.export)

    def test_data_constant_table_base_xref(self):
        c = self.reports['gc']['constants'][0]; c.update(origin='data', address='0x1004')
        m = self.export['modules']['m000']
        m['data_objects'] = [{'start': 4096, 'end': 4104, 'type': 'table[2]'}]
        m['references'] = [{'from': 4096, 'to': 4096, 'type': 'READ'}]
        self.assertTrue(validate(self.dossier(), self.export)['ok'])

    def test_data_constant_section_base_xref(self):
        m = self.export['modules']['m000']
        self.assertTrue(data_target_matches(m, 4096, 4100))
        self.assertFalse(data_target_matches(m, 4098, 4100))
        self.assertFalse(data_target_matches(m, 4096, 8192))

    def test_data_constant_unrelated_structure_rejected(self):
        m = self.export['modules']['m000']
        m['data_objects'] = [{'start': 4098, 'end': 4104, 'type': 'state'}]
        self.assertFalse(data_target_matches(m, 4097, 4100))

    def test_cortex_ra_ldr_vectors_with_thumb_handler(self):
        candidates = raw_candidates(arm_raw())
        c = next(c for c in candidates if c['base'] == 0x20000000 and 'Cortex-R/A' in c['reason'])
        self.assertEqual(c['entry'], 0x20000000)
        self.assertTrue(c['seed_modes'][str(0x200000b0)])
        self.assertFalse(c['seed_modes'][str(0x20000040)])

    def test_cortex_ra_b_vectors_and_pointer_base(self):
        data = bytearray(256)
        for i in range(8):
            at = i*4; target = 64 + i*16
            struct.pack_into('<I', data, at, 0xea000000 | ((target-at-8)//4 & 0xffffff))
        c = arm_vectors(data, 'little', [0x20000000])[0]
        self.assertFalse(c['base_ambiguous']); self.assertIn(0x20000040, c['seeds'])
        self.assertTrue(arm_vectors(data, 'little', [])[0]['base_ambiguous'])

    def test_cortex_ra_big_endian_vectors(self):
        data = bytearray(arm_raw())
        for i in range(16):
            struct.pack_into('>I', data, 4*i, struct.unpack_from('<I', data, 4*i)[0])
        candidates = arm_vectors(data, 'big', [])
        self.assertTrue(any(c['base'] == 0x20000000 and c['endian'] == 'big' for c in candidates))

    def test_arm_thumb_same_map_tie(self):
        a = override_candidate('arm', 0x20000000, 256)
        b = override_candidate('thumb', 0x20000000, 256)
        scores = [{'score': 1.0, 'candidate': a}, {'score': .99, 'candidate': b}]
        self.assertIs(select_candidate(scores), a)
        b['base'] += 4096
        self.assertIsNone(select_candidate(scores))
        b.update(base=a['base'], isa='RISC-V')
        self.assertIsNone(select_candidate(scores))

    def test_raw_override_nonzero_base(self):
        p = self.root / 'raw.bin'; p.write_bytes(bytes.fromhex('0100a0e31eff2fe1'))
        t = Extractor(self.root / 'override', {'override': {'isa': 'arm', 'base': 0x20000000}}).run(p)
        self.assertEqual(t['status'], 'ready')
        self.assertTrue(t['modules'][0]['analysis']['candidates'][0]['override'])

    def test_override_entry_boundaries(self):
        c = override_candidate('thumb', 0x20000000, 256, entry=0x20000041)
        self.assertEqual(c['entry'], 0x20000040); self.assertTrue(c['thumb'])
        with self.assertRaisesRegex(ValueError, 'outside'): override_candidate('arm', 4096, 8, entry=9999)

    def test_search_5000_functions(self):
        backend = Backend.__new__(Backend)
        data = {'functions': [{'name': f'gc_task_{i}', 'address': hex(i*4)} for i in range(5001)],
                'strings': [{'text': 'GC pressure exhausted', 'address': '0x1000'}, {'text': 'host queue', 'address': '0x2000'}]}
        backend.index = lambda module: data
        r = backend.search_functions('m000', 'GC_TASK_*', offset=4900, limit=500)
        self.assertEqual(r['total'], 5001); self.assertEqual(len(r['matches']), 101)
        self.assertFalse(r['more'])
        self.assertEqual(backend.search_strings('m000', 'pressure', include_raw=False)['total'], 1)


    def test_bad_evidence_does_not_reenter_skeptic_context(self):
        from atlas_re.dossier.evidence import cited_files
        from atlas_re.workflow.recovery import quarantine
        r = quarantine('gc', {}, 'missing evidence/m000_fn_dead.c#L999; В данном файле описан', self.root, 'test')
        self.assertEqual(cited_files(r), set())
        self.reports['gc'] = r
        self.assertTrue(validate(self.dossier(), self.export)['ok'])


ROOT = Path(__file__).resolve().parents[2]


class ProofSourceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.binary = self.root / 'fixture.elf'
        self.binary.write_bytes(elf())
        self.export = export_for(self.root, self.binary)
        self.report = sample()

    def dossier(self):
        reports = {s: unknown() for s in SUBSYSTEMS}
        reports['gc'] = self.report
        out = self.root / 'device'
        render(out, self.binary, {}, reports, self.export, self.root / 'evidence')
        return out

    def test_literal_pool_data_constant(self):
        module = self.export['modules']['m000']
        addr = lambda n: Mock(isMemoryAddress=lambda: True, getOffset=lambda: n, getAddressSpace=lambda: 'ram')
        kind = Mock(isData=lambda: True)
        kind.__str__ = lambda self: 'DATA'
        slot, table = addr(BASE + 2), addr(BASE + 6)
        ref = lambda target: Mock(getToAddress=lambda: target, getReferenceType=lambda: kind)
        ins = Mock(getAddress=lambda: addr(BASE), getReferencesFrom=lambda: [ref(slot)])
        data = Mock(getReferencesFrom=lambda: [ref(table)])
        listing = Mock(getDefinedDataAt=lambda target: data if target is slot else None)
        module['references'] = list(instruction_references(listing, ins))
        self.assertEqual(module['references'][1], {'from': BASE, 'via': BASE + 2, 'to': BASE + 6, 'type': 'DATA'})
        self.report['constants'][0].update(origin='data', address=hex(BASE+6))
        out = self.dossier()
        self.assertTrue(validate(out, self.export)['ok'])
        module['references'][1]['from'] = BASE - 20
        with self.assertRaisesRegex(ValueError, 'real reference'):
            validate(out, self.export)

    def test_struct_multiple_functions_one_proof(self):
        module = self.export['modules']['m000']
        module['functions']['0x1004'] = {'name': 'set_state', 'ranges': [[4100, 4104]]}
        s = dict(name='State', size=4, status='inferred', memory='SRAM', readers=['get_one'],
                 writers=['set_state', 'm000:0x1004'], proofs=self.report['proofs'],
                 fields=[dict(name='count', type='uint32_t', count=1, offset=0,
                              evidence=['m000_fn_1000.asm#L2'])])
        structure(s)
        self.report['structs'] = [s]
        out = self.dossier()
        self.assertTrue(validate(out, self.export)['ok'])
        header = out / 'structs.h'
        text = header.read_text()
        header.write_text(text.replace('m000:0x1004', 'm000:0x1005'))
        with self.assertRaisesRegex(ValueError, 'function entry'):
            validate(out, self.export)
        header.write_text(text)
        module['functions']['0x1006'] = dict(module['functions']['0x1004'])
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            validate(out, self.export)
        header.write_text(text.replace('set_state, ', ''))
        self.assertTrue(validate(out, self.export)['ok'])
        header.write_text(header.read_text().replace('get_one; evidence/', 'invented; evidence/'))
        with self.assertRaisesRegex(ValueError, 'struct proof'):
            validate(out, self.export)
        s['proofs'] = []
        with self.assertRaisesRegex(ValueError, 'proofs missing'):
            structure(s)

    def archive(self):
        source = self.root / 'fw.zip'
        with zipfile.ZipFile(source, 'w', compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr('main.bin', bytes.fromhex('0100a0e31eff2fe1'))
            z.writestr('aux.bin', bytes.fromhex('02207047'))
            z.writestr('header.elf', elf())
        return source
