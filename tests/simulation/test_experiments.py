"""Archive-only checks for portable, bounded instruction experiments."""
import copy
import io
import json
import os
from contextlib import redirect_stdout
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import Mock, patch

from atlas_re.common import digest, read_json, write_json
from atlas_re.simulation.experiments import _plan, read_specs, read_tables, registered, stage_experiments, template
from atlas_re.dossier.handoff import simulator_index
from atlas_re.dossier.lookup import Archive
from atlas_re.run import main
from atlas_re.validator import validate
from support import validate_schema

EXAMPLES = Path(__file__).resolve().parents[2]/'examples'
ARM = EXAMPLES/'device_fixture'
SPECS = EXAMPLES/'experiments'


class Experiments(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.file = self.root/'spec.json'
        self.archive = Archive(ARM)
        self.spec = read_json(SPECS/'arm.json')

    def test_examples_and_template(self):
        for file in SPECS.rglob('*.json'):
            validate_schema('experiment', read_json(file))
        from atlas_re.common import RESOURCES
        sha = '98c38c4d9fe8ef7398cf9d71cb8c9199fc7645627d2984a399af72ea92a8ae3c'
        specs = registered(sha)
        self.assertEqual(registered('0'*64), [])
        for folder in (RESOURCES/'experiments').iterdir():
            if folder.is_dir():
                for spec in registered(folder.name):
                    validate_schema('experiment', spec)
        self.assertEqual(sum(len(s['cases']) for s in specs), 72)
        spec = template(ARM, 'm000', '0x1000', '0x1004')
        validate_schema('experiment', spec)
        self.assertEqual(spec['code_sha256'], digest(bytes.fromhex('0100a0e3')))
        code = _plan(self.archive, self.spec)[1]
        self.assertEqual(code.instructions[4096]['ref'], 'catalog/m000_fn_1000.asm#L2')
        self.assertEqual(code.raw, bytes.fromhex('0100a0e3'))

    def test_unbacked_ambiguous_and_partial_instructions(self):
        for start, end in [(4095, 4100), (4097, 4100), (4096, 4099), (4096, 4105), (4096, 4096)]:
            with self.subTest(start=start, end=end), self.assertRaises(ValueError):
                template(ARM, 'm000', start, end)
        for key in ('source_sha256', 'module_sha256', 'code_sha256'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                _plan(self.archive, dict(self.spec, **{key: '0'*64}))
        modules = self.archive.manifest['modules']
        modules['m001'] = modules['m000']
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            _plan(self.archive, self.spec)
        self.assertEqual(_plan(self.archive, dict(self.spec, module='m000'))[1].module, 'm000')

    def test_tables_need_archived_bytes_and_ram_cannot_replace_rom(self):
        spec = dict(self.spec, tables={'0x1004': 4})
        self.assertEqual(_plan(self.archive, spec)[2], {4100: bytes.fromhex('1eff2fe1')})
        for ext in (dict(tables={'0x2000': 16}), dict(tables={'0x1002': 4}),
                    dict(memory={'0x1006': '11'}), dict(memory={'0xfff': 'ffff'}),
                    dict(memory={'0xffffffff': '1122'}), dict(memory={'1': 'aaaa', '2': 'ff'}),
                    dict(memory={'1': '00', '0x1': '11'}), dict(tables={'4096': 257})):
            with self.subTest(ext=ext), self.assertRaises(ValueError):
                _plan(self.archive, dict(self.spec, **ext))
        spec['cases'][0]['expect']['memory'] = {'0x2000': 'aa'}
        with self.assertRaisesRegex(ValueError, 'outside declared RAM'):
            _plan(self.archive, spec)

    def test_helpers_have_their_own_boundaries_and_hashes(self):
        spec = template(ARM, 'm000', 4100, 4104, helpers=[(4096, 4100)])
        validate_schema('experiment', spec)
        self.assertEqual(_plan(self.archive, spec)[1].helpers, {4096: bytes.fromhex('0100a0e3')})
        spec['helpers'][0]['code_sha256'] = 'f'*64
        with self.assertRaisesRegex(ValueError, 'helper instruction'):
            _plan(self.archive, spec)
        with self.assertRaisesRegex(ValueError, 'ambiguous stop'):
            template(ARM, 'm000', 4096, 4100, helpers=[(4100, 4104)])

    def test_reads_unique_tables_before_freeze(self):
        triage = dict(artifacts=[dict(id='m000', sha256=self.spec['module_sha256'])])
        meta = dict(source_sha256=self.spec['source_sha256'], modules=['m000'])
        calls = []
        def read(**kw):
            calls.append(kw)
            return dict(bytes='12345678')
        spec = dict(self.spec, tables={'0x1004': 4})
        read_tables([spec, spec], triage, meta, read)
        self.assertEqual(calls, [dict(address='0x1004', size=4, module='m000')])
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            read_tables([spec], triage, meta, lambda **kw: dict(bytes='01'))

    def test_cross_bank_template_pins_code_table_and_nonoverlapping_maps(self):
        banks = self.archive.manifest['modules']
        high = dict(sha256='1'*64, language=banks['m000']['language'],
                    regions=[dict(start=8192, end=8256)], backed=[dict(start=8192, end=8256)])
        banks['m008'] = high
        original = self.archive.lookup

        def lookup(mid, at, size):
            if mid == 'm000':
                return original(mid, at, size)
            self.assertEqual((mid, size), ('m008', 4))
            if at == 8208:
                return dict(bytes='aabbccdd')
            self.assertEqual(at, 8192)
            part = dict(origin='instruction', ref='catalog/m008_fn_2000.asm#L2',
                        instruction='0x2000: 1eff2fe1  bx lr')
            return dict(fragments=[part], mechanisms_citing_these_functions=[])

        with patch('atlas_re.simulation.experiments.Archive', return_value=self.archive), patch.object(
                self.archive, 'lookup', side_effect=lookup):
            spec = template(ARM, 'm000', 4096, 4100, helpers=[('m008:0x2000', '0x2004')])
            row = spec['helpers'][0]
            self.assertEqual(row['module_sha256'], high['sha256'])
            self.assertNotIn('module', row)
            row['tables'] = {'0x2010': 4}
            validate_schema('experiment', spec)
            _, code, tables, *_ = _plan(self.archive, spec)
            self.assertEqual((code.sources, tables), ({8192: 'm008'}, {8208: bytes.fromhex('aabbccdd')}))
            triage = dict(artifacts=[dict(id=k, sha256=v['sha256']) for k, v in banks.items()])
            read = Mock(return_value=dict(bytes='aabbccdd'))
            read_tables([spec], triage, self.archive.manifest, read)
            read.assert_called_once_with(module='m008', address='0x2010', size=4)
            for change in (dict(tables={'0x2010':4}), dict(memory={'0x2020':'ff'})):
                with self.assertRaises(ValueError):
                    _plan(self.archive, dict(spec, **change))
            high['language'] = 'RISCV:LE:32:default'
            with self.assertRaisesRegex(ValueError, 'ISA'):
                _plan(self.archive, spec)
            high['language'] = banks['m000']['language']
            high['regions'].append(dict(start=4097, end=4100))
            with self.assertRaisesRegex(ValueError, 'overlapping'):
                _plan(self.archive, spec)
            high['regions'].pop()
            banks['m009'] = high
            with self.assertRaisesRegex(ValueError, 'ambiguous'):
                _plan(self.archive, spec)
            row['module'] = 'm008'
            self.assertEqual(_plan(self.archive, spec)[1].sources, {8192: 'm008'})
            row.pop('module_sha256')
            with self.assertRaisesRegex(ValueError, 'SHA-256'):
                _plan(self.archive, spec)

    def test_external_tables_select_bytes_and_grant_no_code(self):
        banks = self.archive.manifest['modules']
        # A resident dump can cover an entire overlay window. The selected
        # table is outside it. Executing code from this dump remains forbidden.
        banks['m008'] = dict(sha256='1'*64, language=banks['m000']['language'],
                             regions=[dict(start=0, end=8256)], backed=[dict(start=0, end=8256)])
        original = self.archive.lookup

        def lookup(mid, at, size):
            if mid == 'm000':
                return original(mid, at, size)
            self.assertEqual((at, size), (8208, 4))
            return dict(bytes='12345678')

        with patch('atlas_re.simulation.experiments.Archive', return_value=self.archive), patch.object(
                self.archive, 'lookup', side_effect=lookup):
            spec = template(ARM, 'm000', 4096, 4100, tables=[('m008:0x2010', '4')])
            validate_schema('experiment', spec)
            row = spec['table_sources'][0]
            self.assertEqual(row, dict(module_sha256='1'*64, tables={'0x2010': 4}))
            _, code, tables, *_ = _plan(self.archive, spec)
            self.assertEqual(tables, {8208: bytes.fromhex('12345678')})
            self.assertEqual((code.helpers, code.sources, list(code.instructions)), ({}, {}, [4096]))
            read = Mock(return_value=dict(bytes='12345678'))
            triage = dict(artifacts=[dict(id=k, sha256=v['sha256']) for k,v in banks.items()])
            read_tables([spec], triage, self.archive.manifest, read)
            read.assert_called_once_with(module='m008', address='0x2010', size=4)
            for bad in ([row, row], [dict(row, tables={})], [dict(row, entry=8208)], [dict(row, module='m009')],
                        [dict(row, tables={'0xfff': 3})], [dict(row, tables={'0x1004': 1})]):
                with self.assertRaises(ValueError):
                    _plan(self.archive, dict(spec, table_sources=bad))
            with self.assertRaisesRegex(ValueError, 'use tables'):
                _plan(self.archive, dict(spec, memory={'0x2020': 'ab'}))
            with self.assertRaisesRegex(ValueError, 'overlapping'):
                _plan(self.archive, dict(spec, helpers=[dict(row, entry=8208, end=8212, code_sha256='0'*64)]))
            with self.assertRaisesRegex(ValueError, 'duplicate table'):
                template(ARM, 'm000', 4096, 4100, tables=[('0x1004', 4), (4100, 4)])

    def test_data_only_and_bounded(self):
        for change in (dict(cases=[]), dict(cases=[dict(name='foo')]*2), dict(cases=[dict(name='foo', code='')]),
                       dict(max_steps=1025), dict(max_steps=True), dict(source_sha256=[]), dict(watch=['r1','r1']),
                       dict(memory={'1':'??'}), dict(registers={'r0':-1}), dict(registers={'r0':True}),
                       dict(cases=[dict(name='x', expect=dict(events=[dict(op='go', address=1, hex='01')]))])):
            write_json(self.file, dict(self.spec, **change))
            with self.subTest(change=change), self.assertRaises(ValueError):
                read_specs(self.file)
        self.file.write_text('{"cases":[], "cases":[]}')
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            read_specs(self.file)
        (self.root/'link.json').symlink_to(self.file)
        with self.assertRaises(ValueError):
            read_specs(self.root/'link.json')

    def test_attached_collection_is_indexed_and_validated_without_ghidra(self):
        target = self.root/'copy'
        shutil.copytree(ARM, target)
        spec = copy.deepcopy(self.spec)
        stage_experiments(target, [spec])
        doc = read_json(target/'experiments.json')
        validate_schema('experiment', doc)
        index = simulator_index(target)
        self.assertEqual(index['experiments']['cases'], 1)
        validate_schema('simulator', index)
        write_json(target/'simulator.json', index)
        self.assertTrue(validate(target)['ok'])
        doc['experiments'][0]['code_sha256'] = '0'*64
        write_json(target/'experiments.json', doc)
        with self.assertRaisesRegex(ValueError, 'instruction SHA-256'):
            simulator_index(target)
        (target/'experiments.json').unlink()
        with self.assertRaisesRegex(ValueError, 'experiments link'):
            validate(target)

    @patch.dict(os.environ, ATLAS_NATIVE='1')
    def test_cli_mismatch_is_nonzero_and_template_is_json(self):
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(['replay', str(ARM), '--template', 'm000', '4096', '4100']), 0)
        self.assertEqual(json.loads(out.getvalue())['code_sha256'], self.spec['code_sha256'])
        for status in ('MISMATCH', 'INCOMPLETE'):
            with patch('atlas_re.simulation.experiments.experiment', return_value=dict(status=status)), redirect_stdout(io.StringIO()):
                self.assertEqual(main(['replay', str(ARM), '--cases', 'a.json']), 2)
