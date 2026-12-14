"""An automatic catalog is useful without a reviewer and cannot stand in for reviewed decisions."""
import gzip
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from atlas_re.cli.contributor import refresh_dossier
from atlas_re.common import canonical, digest, read_json, write_json
from atlas_re.dossier.catalog import PACK, read_catalog, store_catalog
from atlas_re.dossier.compare_dossiers import compare_dossiers
from atlas_re.dossier.handoff import _modules, simulator_index
from atlas_re.dossier.lookup import lookup
from atlas_re.dossier.portable import stage_provenance
from atlas_re.dossier.render import render
from atlas_re.triage import Extractor
from atlas_re.validator import validate
from examples import read_dossier
from support import CODE, elf, export_for, validate_schema


class StaticCatalog(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        source = root/'tiny.elf'
        source.write_bytes(elf())
        self.folder = root/'result'
        self.export = export_for(root, source)
        self.export.update(static_inventory=True, inventory_asm_version=1)
        for name, row in self.export['evidence'].items():
            row['inspection'] = 'inventory'
            if name.endswith('.c'):
                row['decompiled'] = True
        triage = Extractor(root/'work', {}).run(source)
        render(self.folder, source, triage, export=self.export, evidence_dir=root/'evidence', status='STATIC_ONLY')
        stage_provenance(self.folder, self.export, digest(elf()), root/'evidence')
        self.reindex()

    def reindex(self):
        index = simulator_index(self.folder)
        write_json(self.folder/'simulator.json', index)
        return index

    def test_lossless_storage_without_source_and_same_code_address_lookup(self):
        root = self.folder.parent
        compact = root/'compact'
        expanded = root/'expanded'
        (root/'tiny.elf').unlink()
        self.assertTrue(refresh_dossier(self.folder, compact)['packed'])
        self.assertFalse((compact/'catalog/m000_fn_1000.asm').exists())
        index, _ = read_dossier.load(compact)
        validate_schema('simulator', index)
        self.assertIn(PACK, index['sha256'])
        self.assertNotIn('catalog/m000_fn_1000.asm', index['sha256'])
        self.assertEqual(lookup(self.folder, 'm000', 0x1000, 8), lookup(compact, 'm000', 0x1000, 8))
        self.assertTrue(compare_dossiers(self.folder, compact)['same_archived_code'])
        self.assertFalse(refresh_dossier(compact, expanded, unpack=True)['packed'])
        def files(root):
            return {p.relative_to(root):p.read_bytes() for p in root.rglob('*') if p.is_file()}

        self.assertEqual(files(expanded), files(self.folder))
        refresh_dossier(expanded, root/'repacked')
        self.assertEqual(files(root/'repacked'), files(compact))

    def test_validation_authenticates_every_listing_even_if_the_pack_hash_is_rebuilt(self):
        store_catalog(self.folder)
        pack = self.folder/PACK
        self.reindex()
        self.assertTrue(validate(self.folder, self.export)['ok'])
        original = pack.read_bytes()
        members = read_catalog(self.folder)
        asm = 'm000_fn_1000.asm'
        extra = {**members, 'm000_fn_abcd.asm':'extra'}
        for raw, message in (
                (gzip.compress(canonical({**members, asm:'changed'})), 'frozen Ghidra export'),
                (gzip.compress(canonical(extra)), 'differs from frozen archive'),
                (gzip.compress(canonical({asm:members[asm]})), 'differs from frozen archive'),
                (gzip.compress(canonical({'../bad.c':'outside'})), 'invalid catalog listing'),
                (gzip.compress(b'{"m000_fn_1.c":"a","m000_fn_1.c":"b"}'), 'invalid catalog listing'),
                (original[:-1], 'truncated'), (original+original, 'concatenated'),
                (b'not gzip', 'invalid compressed catalog')):
            pack.write_bytes(raw)
            self.reindex()
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                validate(self.folder)
        self.assertFalse((self.folder/'bad.c').exists())
        pack.write_bytes(original)
        with patch('atlas_re.dossier.catalog.LIMIT', len(original)):
            with self.assertRaisesRegex(ValueError, 'oversized'):
                read_catalog(self.folder)
        (pack.parent/asm).write_text(members[asm])
        with self.assertRaisesRegex(ValueError, 'catalog'):
            validate(self.folder)

    def test_catalog_limits_skip_packing_and_keep_original_bytes(self):
        store_catalog(self.folder, minimum=32)
        with patch('atlas_re.dossier.catalog.LIMIT', 16):
            store_catalog(self.folder)
        self.assertIsNone(read_catalog(self.folder))
        self.assertTrue(validate(self.folder)['ok'])

    def test_inventory_has_typed_geometry_without_semantic_sections(self):
        index = read_json(self.folder/'simulator.json')
        validate_schema('simulator', index)
        self.assertEqual((index['mode'], index['sections']), ('static', []))
        bank = index['modules']['m000']
        self.assertEqual((bank['mapped_file_bytes'], bank['asm_files'], bank['decompiled_functions']),
                         (len(CODE), 1, 1))
        self.assertTrue(validate(self.folder, self.export)['ok'])
        self.assertTrue(validate(self.folder)['ok'])

    def test_file_coverage_excludes_duplicate_va_aliases(self):
        manifest = read_json(self.folder/'provenance.json')
        bank = manifest['modules']['m000']
        bank['backed'].append(dict(bank['backed'][0],start=0x2000, end=0x2000+len(CODE)))
        self.assertEqual(_modules(manifest)['m000']['mapped_file_bytes'], len(CODE))

    def test_git_archive_omits_only_empty_directories(self):
        (self.folder/'evidence').rmdir()
        self.assertTrue(validate(self.folder)['ok'])
        (self.folder/'catalog'/'m000_fn_1000.asm').unlink()
        with self.assertRaisesRegex(ValueError, 'catalog'):
            validate(self.folder)

    def test_consumer_stops_at_compression_and_preserves_word_coordinates(self):
        index, ops = read_dossier.load(self.folder)
        self.assertEqual(ops, {})
        module = index['modules'].pop('m000')
        module['backed'] = [dict(va=0x200, size=8, file_offset=0)]
        index['modules']['m003'] = module
        index['coverage']['artifacts'] = [
            dict(id='m000', parent=None, size=400, sha256='0'*64, location=dict(kind='input')),
            dict(id='m001', parent='m000', size=256, sha256='1'*64, location=dict(kind='decoded_stream')),
            dict(id='m002', parent='m001', size=64, sha256='2'*64,
                 location=dict(kind='parent_file_extent', parent_file_offset=80)),
            dict(id='m003', parent='m002', size=8, sha256=module['sha256'],
                 location=dict(kind='transformed_extent', transform='swap32', parent_file_offset=16)),
        ]
        path = read_dossier.locate(index, 'm003', 0x201)['locations']
        self.assertEqual([(r['artifact'], r['file_offset']) for r in path],
                         [('m003', 1), ('m002', 18), ('m001', 98)])
        with self.assertRaisesRegex(ValueError, 'no unique'):
            read_dossier.locate(index, 'm003', 0x208)

    def test_catalog_cannot_claim_review_or_embed_a_manual_section(self):
        path = self.folder/'subsystems/gc.md'
        text = path.read_text()
        path.write_text(text.replace('анализ не выполнен', 'проанализировано'))
        self.reindex()
        with self.assertRaisesRegex(ValueError, 'semantic section'):
            validate(self.folder)
        path.write_text(text)
        readme = self.folder/'README.md'
        readme.write_text(readme.read_text().replace('STATIC_ONLY','COMPLETE'))
        self.reindex()
        with self.assertRaisesRegex(ValueError, 'inventory mode'):
            validate(self.folder)

    def test_inventory_c_requires_matching_asm(self):
        path = self.folder/'provenance.json'
        manifest = read_json(path)
        key = 'm000_fn_1000.asm'
        del manifest['evidence'][key]
        manifest['counts']['archived_files'] -= 1
        write_json(path, manifest)
        (self.folder/'catalog'/key).unlink()
        self.reindex()
        with self.assertRaises(ValueError):
            validate(self.folder)
