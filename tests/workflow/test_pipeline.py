import copy
import gzip
import io
import lzma
import shutil
import subprocess
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path
from atlas_re.common import SUBSYSTEMS, canonical, digest
from atlas_re.model import report, review, claims, structure
from atlas_re.dossier.render import render, struct_header
from atlas_re.triage import Extractor, entropy
from atlas_re.validator import validate
from support import elf, export_for, sample, unknown


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.binary = self.root / 'firmware.elf'; self.binary.write_bytes(elf())
        self.config = {'work_root': str(self.root / 'cache')}

    def triage(self, data, name='image.bin', config=None):
        path = self.root / name; path.write_bytes(data)
        return Extractor(self.root / 'unpacked', config or {}).run(path)

    def dossier(self):
        triage = Extractor(self.root / 'unpacked', {}).run(self.binary)
        ex = export_for(self.root, self.binary)
        reports = {s: unknown() for s in SUBSYSTEMS}; reports['gc'] = sample()
        out = self.root / 'device'
        render(out, self.binary, triage, reports, ex, self.root / 'evidence')
        return out, ex

    def test_entropy(self):
        self.assertEqual(entropy(bytes(range(256)) * 256), 8)
        self.assertEqual(entropy(b'\x00' * 100), 0)

    def test_elf_headers(self):
        r = self.triage(elf(), 'code.elf')
        self.assertEqual(r['status'], 'ready')
        self.assertEqual(r['modules'][0]['analysis']['base'], 4096)
        self.assertEqual(r['modules'][0]['analysis']['isa'], 'EM_ARM')

    def test_nested_zip_gzip(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w') as z: z.writestr('folder/fw.gz', gzip.compress(elf()))
        r = self.triage(buf.getvalue(), 'firmware.zip')
        self.assertEqual(r['status'], 'ready')
        self.assertEqual(r['modules'][-1]['analysis']['format'], 'elf')
        self.assertEqual([x['method'] for x in r['artifacts']], ['input', 'zip_stored', 'gzip'])

    def test_codecs(self):
        import lz4.frame
        for i, data in enumerate([zlib.compress(elf()), lzma.compress(elf()), lzma.compress(elf(), format=lzma.FORMAT_ALONE), lz4.frame.compress(elf())]):
            with self.subTest(i=i):
                r = Extractor(self.root / str(i), {}).run(self.write('test' + str(i), data))
                self.assertEqual(r['status'], 'ready')

    def write(self, name, data):
        p = self.root / name; p.write_bytes(data); return p

    def test_zip_paths_never_materialized(self):
        b = io.BytesIO()
        with zipfile.ZipFile(b, 'w') as z: z.writestr('../../escape.elf', elf())
        r = self.triage(b.getvalue(), 'evil.zip')
        self.assertEqual(r['status'], 'ready')
        self.assertFalse((self.root.parent / 'escape.elf').exists())
        self.assertTrue(all(Path(a['path']).parent == self.root / 'unpacked' for a in r['artifacts']))

    def test_zip_bomb_bounded(self):
        b = io.BytesIO()
        with zipfile.ZipFile(b, 'w', compression=zipfile.ZIP_DEFLATED) as z: z.writestr('big', b'A' * 100000)
        r = self.triage(b.getvalue(), config={'max_file_bytes': 8192})
        self.assertTrue(all(a['size'] <= 8192 for a in r['artifacts']))


    def test_valid_dossier(self):
        out, ex = self.dossier()
        result = validate(out, ex)
        self.assertTrue(result['ok']); self.assertEqual(result['evidence_files'], 2)

    def test_single_supported_local_observation(self):
        triage = Extractor(self.root / 'unpacked', {}).run(self.binary)
        ex = export_for(self.root, self.binary)
        reports = {s: unknown() for s in SUBSYSTEMS}
        local = sample()
        local.update(status='hypothesis', summary=local['summary'][:1])
        reports['gc'] = report('gc', local)
        out = self.root / 'device'
        render(out, self.binary, triage, reports, ex, self.root / 'evidence')
        self.assertTrue(validate(out, ex)['ok'])

    def test_invented_address(self):
        out, ex = self.dossier()
        with (out / 'unknowns.md').open('a') as f: f.write('\n- m000:0xdeadbeef\n')
        with self.assertRaisesRegex(ValueError, 'address'): validate(out, ex)

    def test_gap_address(self):
        out, ex = self.dossier()
        ex['modules']['m000']['regions'].append({'start': 8192, 'end': 8200})
        with (out / 'unknowns.md').open('a') as f: f.write('\n- m000:0x1800\n')
        with self.assertRaisesRegex(ValueError, 'address'): validate(out, ex)

    def test_line_outside_evidence(self):
        out, ex = self.dossier(); p = out / 'subsystems/gc.md'
        p.write_text(p.read_text().replace('#L2-L3', '#L2-L400'))
        with self.assertRaisesRegex(ValueError, 'anchor'): validate(out, ex)

    def test_evidence_tamper(self):
        out, ex = self.dossier(); p = out / 'evidence/m000_fn_1000.c'
        p.write_text(p.read_text().replace('return 1', 'return 99'))
        with self.assertRaisesRegex(ValueError, 'frozen'): validate(out, ex)

    def test_asm_byte_tamper_even_with_updated_hash(self):
        out, ex = self.dossier(); p = out / 'evidence/m000_fn_1000.asm'
        p.write_text(p.read_text().replace('0100a0e3', '0200a0e3'))
        ex['evidence'][p.name]['sha256'] = digest(p.read_bytes())
        with self.assertRaisesRegex(ValueError, 'ASM bytes'): validate(out, ex)

    def test_wrong_binary(self):
        out, ex = self.dossier(); self.binary.write_bytes(elf() + b'x')
        with self.assertRaisesRegex(ValueError, 'identity'): validate(out, ex)

    def test_wrong_function(self):
        out, ex = self.dossier(); p = out / 'subsystems/gc.md'
        p.write_text(p.read_text().replace('`get_one`', '`invented`'))
        with self.assertRaisesRegex(ValueError, 'function/address'): validate(out, ex)

    def test_extra_file(self):
        out, ex = self.dossier(); (out / 'objects.json').write_text('{}')
        with self.assertRaisesRegex(ValueError, 'structure'): validate(out, ex)

    def test_uncited_evidence(self):
        out, ex = self.dossier(); (out / 'evidence/unused.c').write_text('void f() {}')
        with self.assertRaisesRegex(ValueError, 'uncited'): validate(out, ex)

    def test_yaml_duplicates(self):
        out, ex = self.dossier(); p = out / 'constants.yaml'
        p.write_text(p.read_text() + 'schema_version: 1\n')
        with self.assertRaisesRegex(ValueError, 'duplicate YAML'): validate(out, ex)

    def test_yaml_nan(self):
        out, ex = self.dossier(); p = out / 'constants.yaml'
        p.write_text(p.read_text().replace('value: 1', 'value: .nan'))
        with self.assertRaisesRegex(ValueError, 'finite'): validate(out, ex)

    def test_symlink(self):
        out, ex = self.dossier(); p = out / 'unknowns.md'; p.unlink(); p.symlink_to(self.binary)
        with self.assertRaisesRegex(ValueError, 'symlink'): validate(out, ex)

    def test_non_address_offset(self):
        out, ex = self.dossier()
        with (out / 'unknowns.md').open('a') as f: f.write('\n- offset(0x10), literal(0xff).\n')
        self.assertTrue(validate(out, ex)['ok'])


    def test_skeptic_cannot_upgrade(self):
        reports = {'gc': sample()}; reports['gc']['status'] = 'hypothesis'
        result = {'draft_sha256': digest(canonical(reports)), 'export_sha256': 'x', 'reviews': [
            {'id': k, 'status': 'verified', 'dataflow_checked': True, 'reason': 'ASM checked', 'evidence': ['m000_fn_1000.asm#L2-L3']}
            for k in claims(reports)]}
        self.assertEqual(review(reports, result, 'x')['gc']['status'], 'hypothesis')

    def test_cmp_without_dataflow_downgraded(self):
        reports = {'gc': sample()}
        result = {'draft_sha256': digest(canonical(reports)), 'export_sha256': 'x', 'reviews': [
            {'id': k, 'status': 'hypothesis', 'dataflow_checked': False, 'reason': 'only CMP', 'evidence': ['m000_fn_1000.asm#L2-L3']}
            for k in claims(reports)]}
        result = review(reports, result, 'x')
        self.assertEqual(result['gc']['status'], 'hypothesis')
        self.assertEqual(result['gc']['constants'][0]['status'], 'hypothesis')
        self.assertIn('only CMP', str(result['gc']['unknowns']))

    def test_missing_review_rejected(self):
        r = {'gc': sample()}
        with self.assertRaisesRegex(ValueError, 'reviews'):
            review(r, {'draft_sha256': digest(canonical(r)), 'export_sha256': 'x', 'reviews': []}, 'x')

    def test_struct_gaps_compile(self):
        s = {'name': 'fixture_t', 'size': 24, 'memory': 'unknown', 'status': 'hypothesis',
             'readers': ['get_one'], 'writers': [], 'proofs': sample()['proofs'],
             'fields': [{'name': 'observed', 'type': 'uint32_t', 'offset': 8, 'count': 1,
                         'evidence': ['m000_fn_1000.asm#L2-L3']}]}
        structure(s); text = struct_header([s])
        self.assertIn('unk_0x0[8]', text); self.assertIn('unk_0xc[12]', text)
        p = self.root / 'structs.h'; p.write_text(text)
        cc = shutil.which('cc')
        if cc:
            subprocess.run([cc, '-std=c11', '-x', 'c', '-fsyntax-only', str(p)], check=True, capture_output=True)

    def test_struct_overlap_rejected(self):
        s = {'name': 'bad_t', 'size': 4, 'memory': 'SRAM', 'status': 'hypothesis', 'readers': [], 'writers': [],
             'proofs': sample()['proofs'], 'fields': [{'name': 'bad', 'type': 'uint64_t', 'offset': 0, 'count': 1,
                                                     'evidence': ['m000_fn_1000.asm#L2']}]}
        with self.assertRaisesRegex(ValueError, 'outside'): structure(s)

    def test_prompts_and_subsystem_templates_in_package(self):
        root = Path(__file__).resolve().parents[2]
        for name in ['PROMPT_REVERSER.md', 'PROMPT_SKEPTIC.md']:
            self.assertEqual((root / name).read_bytes(), (root / 'atlas_re/resources' / name).read_bytes())
        templates = root/'atlas_re/resources/templates'
        self.assertTrue((templates/'other.md').is_file())
        self.assertTrue((templates/'subsystem.md').is_file())

    def test_false_verified_without_dataflow_downgraded(self):
        reports = {'gc': sample()}
        verdict = {'draft_sha256': digest(canonical(reports)), 'export_sha256': 'x', 'reviews': [
            {'id': k, 'status': 'verified', 'dataflow_checked': False, 'reason': 'only CMP', 'evidence': ['m000_fn_1000.asm#L2-L3']}
            for k in claims(reports)]}
        accepted = review(reports, verdict, 'x')
        self.assertEqual(accepted['gc']['status'], 'hypothesis')
        self.assertEqual(accepted['gc']['constants'][0]['status'], 'hypothesis')

    def test_struct_validator_detects_wrong_size(self):
        from atlas_re.validator import verify_structs
        s = {'name': 'fixture_t', 'size': 24, 'memory': 'unknown', 'status': 'hypothesis',
             'readers': [], 'writers': [], 'proofs': sample()['proofs'], 'fields': []}
        text = struct_header([s]); verify_structs(text)
        with self.assertRaisesRegex(ValueError, 'size assertion'):
            verify_structs(text.replace('== 24', '== 25'))

    def test_struct_validator_detects_unknown_offset(self):
        from atlas_re.validator import verify_structs
        s = {'name': 'fixture_t', 'size': 24, 'memory': 'unknown', 'status': 'hypothesis',
             'readers': [], 'writers': [], 'proofs': sample()['proofs'], 'fields': []}
        with self.assertRaisesRegex(ValueError, 'offset mismatch'):
            verify_structs(struct_header([s]).replace('unk_0x0', 'unk_0x10'))

    def test_skeptic_reject_removes_constant(self):
        reports = {'gc': sample()}
        verdict = {'draft_sha256': digest(canonical(reports)), 'export_sha256': 'x', 'reviews': [
            {'id': k, 'status': 'reject', 'dataflow_checked': False, 'reason': 'claim not supported', 'evidence': []}
            for k in claims(reports)]}
        accepted = review(reports, verdict, 'x')
        self.assertEqual(accepted['gc']['constants'], [])
        self.assertEqual(accepted['gc']['status'], 'not_found')

    def test_ambiguous_module_address_rejected(self):
        out, ex = self.dossier()
        ex['modules']['m001'] = copy.deepcopy(ex['modules']['m000'])
        with (out / 'unknowns.md').open('a') as f: f.write('\n- 0x1000\n')
        with self.assertRaisesRegex(ValueError, 'ambiguous address'):
            validate(out, ex)

    def test_qualified_addresses_with_overlap_accepted(self):
        out, ex = self.dossier()
        ex['modules']['m001'] = copy.deepcopy(ex['modules']['m000'])
        self.assertTrue(validate(out, ex)['ok'])

    def test_constant_data_requires_real_xref(self):
        out, ex = self.dossier(); p = out / 'constants.yaml'
        p.write_text(p.read_text().replace('origin: dataflow', 'origin: data'))
        with self.assertRaisesRegex(ValueError, 'real reference'):
            validate(out, ex)
        ex['modules']['m000']['references'] = [{'from': 4100, 'to': 4096, 'type': 'READ'}]
        self.assertTrue(validate(out, ex)['ok'])

    def test_reader_writer_without_function_proof_rejected(self):
        out, ex = self.dossier(); p = out / 'structs.h'
        p.write_text(p.read_text() + '// R: invented; W: \n')
        with self.assertRaisesRegex(ValueError, 'reader/writer'):
            validate(out, ex)

if __name__ == '__main__': unittest.main()
