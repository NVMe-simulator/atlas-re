import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from atlas_re.common import sha
from atlas_re.analysis.inventory_archive import add_inventory_asm, data_windows, validate_data_windows


class Address(int):
    def getOffset(self):
        return int(self)


class Instruction:
    def __init__(self, address, raw, text):
        self.address, self.raw, self.text = address, raw, text

    def getAddress(self):
        return Address(self.address)

    def getLength(self):
        return len(self.raw)

    def getBytes(self):
        return self.raw

    def __str__(self):
        return self.text


def program(entries):
    functions = [SimpleNamespace(getEntryPoint=lambda pc=pc: Address(pc),
                                 getBody=lambda rows=rows: rows) for pc, rows in entries.items()]
    listing = SimpleNamespace(getInstructions=lambda body, forward: iter(body))
    manager = SimpleNamespace(getFunctions=lambda forward: iter(functions))
    return SimpleNamespace(getCurrentProgram=lambda: SimpleNamespace(
        getFunctionManager=lambda: manager, getListing=lambda: listing))


class InventoryArchiveTests(unittest.TestCase):
    def test_inventory_preserves_open_evidence_and_only_copies_backed_instructions(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            inspected = 'm001_fn_20.asm'
            (root / inspected).write_text('inspected')
            backend = SimpleNamespace(evidence=root, search_calls=[], programs={'m001': program({
                16: [Instruction(16, b'\x01\x02', 'op'), Instruction(18, b'\x03\x04', 'gap')],
                32: [], 48: []}),
                'm002': program({16: [Instruction(16, b'\x03\x04', 'other')]})})
            modules = {'m001': {'backed': [{'start': 16, 'end': 19}], 'functions': {
                hex(pc): {'name': f'f{pc}', 'ranges': [[pc, pc + 4]]} for pc in (16, 32, 48)}},
                'm002': {'backed': [{'start': 16, 'end': 20}], 'functions': {
                    '0x10': {'name': 'bank2', 'ranges': [[16, 20]]}}}}
            export = {'modules': modules, 'evidence': {inspected: {'sha256': sha(root / inspected)}}}
            add_inventory_asm(backend, export)
            first = root / 'm001_fn_10.asm'
            self.assertEqual(first.read_text().splitlines(),
                             ['// module: m001; entry: 0x10; function: f16', '0x10: 0102  op'])
            self.assertEqual(export['evidence'][first.name],
                             dict(module='m001', address='0x10', sha256=sha(first), lines=2, inspection='inventory'))
            self.assertIn('0x10', modules['m001']['inventory_asm_gaps'])
            self.assertIn('0x30', modules['m001']['inventory_asm_gaps'])
            self.assertFalse((root / 'm001_fn_30.asm').exists())
            self.assertTrue((root / 'm002_fn_10.asm').read_text().endswith('0x10: 0304  other\n'))
            self.assertEqual((root / inspected).read_text(), 'inspected')

    def test_table_reads_exclude_holes_and_have_source_offsets(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'module'
            path.write_bytes(bytes(range(16)))
            module = dict(binary=str(path), backed=[dict(start=32, end=36, file_offset=2),
                                                    dict(start=38, end=40, file_offset=8)])
            event = dict(method='read_memory', module='m001', params=dict(address='0x21', size=12),
                         returned_bytes=6)
            rows = data_windows('m001', module, [event, event, dict(event, error='wrong bank'),
                                                dict(event, module='m002')])
            self.assertEqual([(r['address'], r['file_offset'], r['bytes']) for r in rows],
                             [(33, 3, '030405'), (38, 8, '08')])
            module['data_windows'] = rows
            validate_data_windows(module)
            validate_data_windows(module, path.read_bytes())
            with self.assertRaisesRegex(ValueError, 'source bytes'):
                validate_data_windows(module, bytes(16))
            rows[0]['file_offset'] += 1
            with self.assertRaisesRegex(ValueError, 'outside backing'):
                validate_data_windows(module)
