"""Cross-release experiments keep their VA, language, bytes and requested outputs."""
from copy import deepcopy
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from atlas_re.common import digest, read_json, sha, write_json
from atlas_re.simulation.experiments import experiment, read_specs, read_tables, stage_experiments
from atlas_re.dossier.handoff import simulator_index
from atlas_re.dossier.lookup import Archive
from atlas_re.simulation.reuse_tests import from_archive, from_programs, transfer
from atlas_re.validator import validate
from support import CODE, mov_one, validate_schema

EXAMPLES = Path(__file__).resolve().parents[2]/'examples'
ARM = EXAMPLES/'device_fixture'


class TestReuse(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.before = self.root/'earlier release'
        shutil.copytree(ARM, self.before)
        self.spec = read_json(EXAMPLES/'experiments/arm.json')
        self.spec['tables'] = {'0x1004': 4}
        stage_experiments(self.before, [self.spec])
        write_json(self.before/'simulator.json', simulator_index(self.before))
        self.language = Archive(self.before).manifest['modules']['m000']['language']
        self.source = '3'*64
        self.bank = dict(language=self.language, sha256='4'*64)
        self.banks = dict(m009=self.bank)
        self.read = lambda m, a, n: CODE[a-4096:a-4096+n]

    def test_hashes_renumbering_and_tables(self):
        copied = transfer(self.before, self.source, self.banks, self.read)
        self.assertEqual(copied.specs, [dict(self.spec, module_sha256='4'*64, source_sha256=self.source)])
        self.assertEqual(copied.tables, {('m009',4100,4):CODE[4:]})
        self.assertEqual(copied.report['reference_source_sha256'], self.spec['source_sha256'])
        binding, = copied.report['bindings']
        self.assertEqual((binding['reference'], binding['module']), ('m000', 'm009'))
        self.assertEqual([r['kind'] for r in binding['ranges']], ['code', 'table'])
        self.assertEqual(binding['ranges'][0]['sha256'], digest(CODE[:4]))
        validate_schema('experiment', copied.specs[0])
        meta = dict(modules=['m009'], source_sha256=self.source)
        triage = dict(artifacts=[dict(id='m009', sha256=self.bank['sha256'])])
        read = lambda **kwargs: dict(bytes=CODE[4:].hex())
        read_tables(copied.specs, triage, meta, read, expected=copied.tables)
        with self.assertRaisesRegex(ValueError, 'loaded table differs'):
            read_tables(copied.specs, triage, meta, lambda **kwargs: dict(bytes='00'*4), expected=copied.tables)
        with self.assertRaisesRegex(ValueError, 'binding changed'):
            read_tables(copied.specs, triage, meta, read, expected=copied.tables | {('m009',8208,4):b'1234'})

    def test_all_or_nothing_and_unambiguous(self):
        for changed, kind in [(0,'code'), (3,'code'), (4,'table'), (7,'table')]:
            data = bytearray(CODE)
            data[changed] ^= 1
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, 'no unchanged '+kind):
                transfer(self.before, self.source, self.banks, lambda m,a,n: data[a-4096:a-4096+n])
        both = self.banks | dict(m008=dict(self.bank, sha256='6'*64))
        with self.assertRaisesRegex(ValueError, 'ambiguous bank'):
            transfer(self.before, self.source, both, self.read)
        with self.assertRaisesRegex(ValueError, 'matching language'):
            transfer(self.before, self.source, dict(m001=dict(self.bank, language='RISCV:LE:32:default')), self.read)
        twins = dict(m004=self.bank, m009=self.bank)
        result = transfer(self.before, self.source, twins,
                          lambda m,a,n: self.read(m,a,n) if m == 'm004' else None)
        self.assertEqual(result.specs[0]['module'], 'm004')

    def test_live_program_regions_may_be_noncontiguous_in_the_file(self):
        file = self.root/'fragment.bin'
        file.write_bytes(CODE[2:] + bytes(6) + CODE[:2])
        regions = [dict(va=4096, file_offset=12, file_size=2), dict(va=4098, file_offset=0, file_size=6)]
        path = self.root/'load-map.json'
        write_json(path, dict(m006=dict(language=self.language, regions=regions)))
        meta = dict(source_sha256=self.source, load_map_sha256=sha(path))
        triage = dict(artifacts=[dict(id='m006', path=str(file), sha256=sha(file))])
        copied = from_programs(self.before, self.root, meta, triage)
        self.assertEqual(copied.specs[0]['module_sha256'],sha(file))
        self.assertEqual(copied.tables, {('m006',4100,4):CODE[4:]})
        path.write_text('{}')
        with self.assertRaisesRegex(ValueError, 'load map changed'):
            from_programs(self.before, self.root, meta, triage)

    def test_detached_copy_and_validation(self):
        with patch('atlas_re.simulation.experiment_engine.Engine') as engine:
            engine.return_value.run.side_effect = mov_one
            target = self.root/'copied'
            result = experiment(ARM, None, target, reuse_tests=self.before)
            self.assertEqual(result['transfer']['bindings'][0]['module'], 'm000')
            self.assertEqual(engine.call_args.args[1], {0x1004: CODE[4:]})
            engine.return_value.run.assert_called_once()
            self.assertEqual(read_specs(target/'experiments.json'), [self.spec])
            self.assertTrue(validate(target)['ok'])
            with self.assertRaisesRegex(ValueError, 'output inside reference'):
                experiment(ARM, None, self.before/'nested', reuse_tests=self.before)
        with self.assertRaisesRegex(ValueError, 'reference dossier has no'):
            from_archive(ARM, Archive(ARM))
        (self.before/'experiments.json').write_text('{}')
        with self.assertRaises(ValueError):
            from_archive(self.before, Archive(ARM))

    def test_foreign_table_binding_cannot_be_merged_with_code(self):
        from atlas_re.simulation.reuse_tests import Span, _repin
        old = Archive(self.before).manifest
        old['modules']['m007'] = dict(self.bank, sha256='7'*64)
        row = dict(module_sha256='7'*64, module='m007', tables={'0x2000':4})
        helper = dict(module='m007', module_sha256='7'*64, code_sha256='a'*64, entry='0x2010', end='0x2018')
        local = dict(entry='0x3000', end='0x3010', code_sha256='b'*64)
        spec = dict(deepcopy(self.spec), helpers=[helper,local], table_sources=[row])
        new = dict(self.banks, m008=dict(self.bank,sha256='8'*64))
        copied = _repin(spec, old, self.source, new, dict(m000='m009',m007='m008'))
        self.assertEqual(copied['table_sources'], [dict(module_sha256='8'*64,tables=row['tables'])])
        self.assertNotIn('module', copied['helpers'][0])
        self.assertEqual(copied['helpers'][0]['module_sha256'], '8'*64)
        self.assertEqual(copied['helpers'][1], local)
        spans = {'m000': {Span(4096, CODE[:4], 'code')}, 'm007': {Span(4100, CODE[4:], 'table')}}
        with patch('atlas_re.simulation.reuse_tests._spans',return_value=spans), patch(
                'atlas_re.simulation.reuse_tests.Archive', return_value=type('Donor', (), dict(root=self.before, manifest=old))()):
            with self.assertRaisesRegex(ValueError, 'same module'):
                transfer(self.before, self.source, self.banks, self.read)
