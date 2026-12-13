import contextlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from atlas_re.common import SUBSYSTEMS, canonical, digest, read_json, sha, write_json
from atlas_re.flow import finalize
from atlas_re.dossier.handoff import simulator_index
from atlas_re.analysis.inventory_archive import frozen_static_data
from atlas_re.dossier.lookup import lookup
from atlas_re.dossier.render import render
from atlas_re.run import main
from atlas_re.validator import validate
from support import BASE, CODE, elf, export_for, make_verdict, sample, unknown


class PortableDossier(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.state = self.root / '.atlas-re' / 'current'
        self.work = self.state.parent / 'runs' / 'private-run'
        self.work.mkdir(parents=True)
        self.input = self.work / 'package.bin'
        self.input.write_bytes(b'input-container')
        self.out = self.root / 'device'
        self.module = self.work / 'bank.elf'
        self.module.write_bytes(elf())
        self.ex = export_for(self.work, self.module)
        self.ex['source_sha256'] = sha(self.input)
        other = self.work / 'bank2.elf'
        other.write_bytes(elf()[:-len(CODE)] + bytes.fromhex('0200a0e3') + CODE[4:])
        bank = export_for(self.work, other, 'm001')
        bank['modules']['m001']['backed'][0]['sha256'] = digest(other.read_bytes()[-len(CODE):])
        asm = self.work / 'evidence' / 'm001_fn_1000.asm'
        asm.write_text(asm.read_text().replace('0100a0e3', '0200a0e3').replace('#1', '#2'))
        bank['evidence'][asm.name]['sha256'] = sha(asm)
        self.ex['modules'].update(bank['modules'])
        self.ex['evidence'].update(bank['evidence'])
        first = self.ex['modules']['m000']
        first['functions']['0x1000']['aliases'] = ['entry', 'get_one']
        first['references'] = [{'from': BASE, 'via': BASE + 4, 'to': BASE + 6, 'type': 'READ'}]
        # A machine-only ASM and one recognized entry without a listing.
        first['functions']['0x1004'] = dict(name='tail', ranges=[[BASE + 4, BASE + 8]])
        name = 'm000_fn_1004.asm'
        path = self.work / 'evidence' / name
        path.write_text('// module: m000; entry: 0x1004; function: tail\n0x1004: 1eff2fe1  bx lr\n')
        self.ex['evidence'][name] = dict(module='m000', address='0x1004', sha256=sha(path), lines=2,
                                        inspection='inventory')
        first['functions']['0x1006'] = dict(name='undecoded', ranges=[])
        first['inventory_asm_gaps'] = {'0x1006': 'no_file_backed_instructions'}
        self.ex['inventory_asm_version'] = 1
        self.ex['session_token'] = 'FAKE-SIGNATURE'
        first['project_path'] = str(self.work / 'private.gpr')
        self.layout = {m: dict(language='ARM:LE:32:v7', isa_mode='default', entry_points=[BASE],
                               regions=[dict(va=BASE, memory_size=len(CODE), file_offset=BASE,
                                             file_size=len(CODE), kind='unknown', permissions='rx')])
                       for m in self.ex['modules']}
        map_path = self.work / 'load-map.json'
        write_json(map_path, self.layout)
        self.ex.update(schema_version=2, load_map_path=str(map_path), load_map_sha256=sha(map_path))
        self.reports = {k: unknown() for k in SUBSYSTEMS}
        self.reports['gc'] = sample()
        self.triage = {'opaque': [], 'modules': [{'id': m} for m in self.ex['modules']]}
        write_json(self.state, {'work': str(self.work.relative_to(self.state.parent))})

    def publish(self, blocked=False):
        write_json(self.work / 'draft-frozen.json', self.reports)
        write_json(self.work / 'ghidra-export.json', self.ex)
        write_json(self.work / 'triage.json', self.triage)
        review = self.work / 'review-input.json'
        write_json(review, make_verdict(self.reports, self.ex))
        meta = dict(phase='BLOCKED' if blocked else 'FROZEN', source=str(self.input), out=str(self.out),
                    source_sha256=sha(self.input), reason='load_map_unresolved',
                    url='https://agent:private-secret@example.org/firmware?sig=FAKE-SIGNATURE#private-fragment',
                    draft_sha256=digest(canonical(self.reports)), export_sha256=digest(canonical(self.ex)))
        write_json(self.work / 'meta.json', meta)
        return finalize(self.state, self.out, review=review, blocked=blocked)['validation']

    def reseal_handoff(self):
        write_json(self.out / 'simulator.json', simulator_index(self.out))

    def test_detached_copy_manifest_and_cli(self):
        full = self.publish()
        self.assertEqual(full['verification'], 'source_backed')
        self.assertTrue(full['input_hash_checked'])
        self.assertEqual(full['checked_module_binaries'], 2)
        self.assertEqual(full['asm_instructions'], 5)
        self.assertEqual(full['counts'], dict(recognized_functions=4, archived_functions=3,
                                              inspected_functions_with_files=2, inventory_only_functions=1,
                                              cited_functions=1, archived_files=5, cited_files=2))
        provenance = read_json(self.out / 'provenance.json')
        self.assertEqual(provenance['source_sha256'], sha(self.input))
        self.assertEqual(provenance['load_map'], self.layout)
        first = provenance['modules']['m000']
        for field in ('backed', 'references', 'functions', 'inventory_asm_gaps'):
            self.assertEqual(first[field], self.ex['modules']['m000'][field])
        self.assertEqual(provenance['evidence']['m001_fn_1000.c']['directory'], 'catalog')
        self.assertTrue((self.out / 'catalog/m001_fn_1000.c').is_file())
        for p in self.out.rglob('*'):
            if p.is_file():
                for private in (str(self.work), 'private-secret', 'FAKE-SIGNATURE', 'private-fragment'):
                    self.assertNotIn(private, p.read_text(), str(p))
        index = read_json(self.out / 'simulator.json')
        self.assertEqual(index['coverage']['functions'], full['counts'])
        for artifact in ('catalog/m001_fn_1000.c', 'evidence/m000_fn_1000.asm', 'provenance.json'):
            self.assertEqual(index['sha256'][artifact], sha(self.out / artifact))
        detached = self.root / 'different-name'
        shutil.copytree(self.out, detached)
        shutil.rmtree(self.state.parent)
        shutil.rmtree(self.out)
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            self.assertEqual(main(['validate', str(detached)]), 0)
        offline = json.loads(stdout.getvalue())
        self.assertEqual(offline['verification'], 'dossier_integrity')
        self.assertEqual(offline['checked_module_binaries'], 0)
        self.assertFalse(offline['input_hash_checked'])
        self.assertEqual(offline['asm_instructions'], full['asm_instructions'])
        self.assertEqual(offline['behavioral_equivalence'], 'not_tested')
        first = lookup(detached, 'm000', 0x1000, 4)
        other = lookup(detached, 'm001', 0x1000, 4)
        self.assertEqual(first['bytes'], '0100a0e3')
        self.assertEqual(other['bytes'], '0200a0e3')
        self.assertTrue(first['fragments'][0]['ref'].startswith('evidence/'))
        self.assertTrue(other['fragments'][0]['ref'].startswith('catalog/'))

    def test_detached_fails_modified_missing_and_extra(self):
        self.publish()
        for name in ('catalog/m001_fn_1000.c', 'evidence/m000_fn_1000.asm', 'provenance.json', 'simulator.json'):
            path = self.out / name
            contents = path.read_bytes()
            with self.subTest(name=name), self.assertRaises((ValueError, KeyError)):
                path.write_bytes(b'{}')
                validate(self.out)
            path.write_bytes(contents)
            with self.subTest(missing=name), self.assertRaises(ValueError):
                path.unlink()
                validate(self.out)
            path.write_bytes(contents)
        path = self.out / 'catalog/m001_fn_abcd.c'
        path.write_text('void extra();')
        with self.assertRaisesRegex(ValueError, 'catalog'):
            validate(self.out)

    def test_cross_bank_reference_is_rejected_with_overlapping_addresses(self):
        self.publish()
        report = self.out / 'subsystems/gc.md'
        report.write_text(report.read_text().replace('m000:0x1000', 'm001:0x1000'))
        self.reseal_handoff()
        with self.assertRaisesRegex(ValueError, 'another module'):
            validate(self.out)

    def test_resealed_wrong_asm_owner_and_unwitnessed_reference(self):
        self.publish()
        name = 'm001_fn_1000.asm'
        asm = self.out / 'catalog' / name
        original = asm.read_text()
        meta_path = self.out / 'provenance.json'
        manifest = read_json(meta_path)
        for content, message in [(original.replace('module: m001', 'module: m000'), 'header/owner'),
                                 (original.replace('0x1004:', '0x1008:'), 'function body')]:
            asm.write_text(content)
            manifest['evidence'][name]['sha256'] = sha(asm)
            write_json(meta_path, manifest)
            self.reseal_handoff()
            with self.assertRaisesRegex(ValueError, message):
                validate(self.out)
        asm.write_text(original)
        manifest['evidence'][name]['sha256'] = sha(asm)
        manifest['modules']['m000']['references'][0]['from'] += 2
        write_json(meta_path, manifest)
        self.reseal_handoff()
        with self.assertRaisesRegex(ValueError, 'reference source missing'):
            validate(self.out)

    def test_layout_and_component_digests_bind_the_archive(self):
        self.publish()
        path = self.out / 'provenance.json'
        manifest = read_json(path)
        manifest['modules']['m000']['backed'][0]['file_offset'] = 0
        write_json(path, manifest)
        self.reseal_handoff()
        with self.assertRaisesRegex(ValueError, 'confirmed load map'):
            validate(self.out)
        with self.assertRaisesRegex(ValueError, 'provenance differs'):
            validate(self.out, self.ex)

    def test_static_tables_literals_aliases_and_unbacked_gaps(self):
        module = self.ex['modules']['m000']
        offset = self.module.stat().st_size
        image = self.module.read_bytes() + b'TABLE!unrecognized bytes'
        self.module.write_bytes(image)
        module.update(sha256=sha(self.module), size=len(image), data_windows=[])
        for start, n, off in [(0x2000, 4, offset), (0x2006, 2, offset + 4), (0x3000, 3, offset + 1)]:
            module['regions'].append(dict(start=start, end=start + n, space='ram', initialized=True))
            module['backed'].append(dict(start=start, end=start + n, file_offset=off, sha256=digest(image[off:off+n])))
            self.layout['m000']['regions'].append(dict(va=start, memory_size=n, file_offset=off, file_size=n,
                                                       kind='unknown', permissions='r'))
        module['data_objects'] = [dict(start=0x2000, end=0x2008, type='table', space='ram'),
                                  dict(start=0x3000, end=0x3003, type='literal', space='ram'),
                                  dict(start=0x2000, end=0x2002, type='header', space='_elfHeader')]
        module['regions'].append(dict(start=0x2000, end=0x2002, space='_elfHeader', initialized=True))
        for mid, m in self.ex['modules'].items():
            m['regions'][0]['space'] = 'ram'
            m.setdefault('data_objects', [])
            m['static_data'] = frozen_static_data(mid, m, 'ram', Path(m['binary']).read_bytes())
        self.ex['static_data_version'] = 1
        write_json(self.ex['load_map_path'], self.layout)
        self.ex['load_map_sha256'] = sha(self.ex['load_map_path'])
        self.assertEqual(self.publish()['static_data_bytes'], 6)
        metadata = self.out / 'provenance.json'
        manifest = read_json(metadata)
        index = manifest['modules']['m000']['static_data']
        self.assertEqual([(r['start'], r['archive_offset']) for r in index['spans']],
                         [(0x2000, 0), (0x2006, 4), (0x3000, 1)])
        self.assertEqual([(r['space'], r['start'], r['end']) for r in index['gaps']],
                         [('_elfHeader', 0x2000, 0x2002), ('ram', 0x2004, 0x2006)])
        self.assertEqual(module['data_windows'], [])
        sidecar = self.out / index['path']
        self.assertEqual(sidecar.read_bytes(), b'TABLE!')
        archived = lookup(self.out, 'm000', 0x2001, 7)
        self.assertIsNone(archived['bytes'])
        self.assertEqual(archived['unavailable'], [{'address': '0x2004', 'size': 2}])
        self.assertEqual([x['bytes'] for x in archived['fragments']], [b'ABL'.hex(), b'E!'.hex()])
        self.assertEqual(lookup(self.out, 'm000', 0x3000, 3)['bytes'], b'ABL'.hex())
        self.assertFalse((self.out / 'catalog/m001_data.bin').exists())
        self.assertEqual(read_json(self.out / 'simulator.json')['sha256'][index['path']], sha(sidecar))
        self.assertEqual(validate(self.out)['static_data_bytes'], 6)
        sidecar.write_bytes(b'TABLE?')
        with self.assertRaisesRegex(ValueError, 'static data hash'):
            validate(self.out)
        index['sha256'] = sha(sidecar)
        module['static_data']['sha256'] = sha(sidecar)
        write_json(metadata, manifest)
        self.reseal_handoff()
        with self.assertRaisesRegex(ValueError, 'differs from source bytes'):
            validate(self.out, self.ex)
        index['spans'][0]['archive_offset'] = 1
        write_json(metadata, manifest)
        self.reseal_handoff()
        with self.assertRaisesRegex(ValueError, 'static data index mismatch'):
            validate(self.out)

    def test_final_source_check_includes_uncited_listings(self):
        path = self.work / 'evidence/m001_fn_1000.asm'
        path.write_text(path.read_text().replace('0200a0e3', '0300a0e3'))
        self.ex['evidence'][path.name]['sha256'] = sha(path)
        with self.assertRaisesRegex(ValueError, 'ASM bytes differ from binary'):
            self.publish()
        self.assertFalse(self.out.exists())
        self.assertEqual(read_json(self.work / 'meta.json')['phase'], 'FROZEN')

    def test_offline_never_follows_manifest_paths_or_symlinks(self):
        self.publish()
        path = self.out / 'provenance.json'
        manifest = read_json(path)
        manifest['modules']['m000']['binary'] = str(self.module)
        manifest['load_map_path'] = str(self.work / 'load-map.json')
        write_json(path, manifest)
        with patch('atlas_re.dossier.portable.module_bytes', side_effect=AssertionError('followed embedded path')), \
                self.assertRaisesRegex(ValueError, 'provenance differs'):
            validate(self.out)
        del manifest['modules']['m000']['binary'], manifest['load_map_path']
        manifest['evidence']['../private.c'] = manifest['evidence'].pop('m000_fn_1004.asm')
        write_json(path, manifest)
        with self.assertRaisesRegex(ValueError, 'evidence name'):
            validate(self.out)
        catalog = self.out / 'catalog/m001_fn_1000.c'
        catalog.unlink()
        catalog.symlink_to(self.module)
        with self.assertRaisesRegex(ValueError, 'symlink'):
            validate(self.out)

    def test_blocked_and_legacy(self):
        self.triage['note'] = 'missing bank'
        full = self.publish(blocked=True)
        self.assertEqual(full['verification'], 'blocked_dossier')
        self.assertTrue(full['input_hash_checked'])
        offline = validate(self.out)
        self.assertEqual(offline['checked_module_binaries'], 0)
        self.assertEqual(offline['counts']['recognized_functions'], 0)
        self.assertEqual(offline['counts']['inspected_functions_with_files'], 0)
        legacy = self.root / 'legacy'
        render(legacy, self.input, self.triage, self.reports, self.ex, self.work / 'evidence')
        self.assertEqual(validate(legacy, self.ex)['verification'], 'source_backed')
        with self.assertRaisesRegex(ValueError, 'trusted export'):
            validate(legacy)
