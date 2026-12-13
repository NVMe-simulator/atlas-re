"""The offline contribution workflow can be tested without Ghidra or a real firmware."""
import copy
from contextlib import redirect_stderr
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'corpus'))
try:
    import corpus12
    from compatibility import cases, check_banks, validate_rows
    from corpus12 import bank_offset, verify_bank
    from new_case import entry
finally:
    sys.path.pop(0)


def fixture():
    records = [dict(id='m000', name='private.bin', parent=None, method='input',
                    container='sample', sha256='a'*64, transport_metadata=dict(code_scope='boot_loader'))]
    modules = {}
    for i, method in enumerate(['format_bank', 'swap32', 'format_decode'], 1):
        mid = f'm{i:03}'
        loc = (dict(kind='decoded_stream', parent_stream_offset=32*i) if i == 3 else
               dict(kind='transformed_extent' if i == 2 else 'parent_file_extent', parent_file_offset=32*i))
        records.append(dict(id=mid, parent='m000', name=f'{i}.bin', sha256=str(i)*64, method=method, location=loc))
        modules[mid] = dict(sha256=str(i)*64, language='ARM:LE:32:v7', asm_files=3,
                            backed=[dict(va=0x8000, size=32, file_offset=0)])
    return dict(schema_version=3, mode='static', source_sha256='a'*64, modules=modules,
                coverage=dict(artifacts=records, external_payloads=[], code_scope=dict.fromkeys(modules, 'boot_loader')))


class ContributionTests(unittest.TestCase):
    def test_pinned_input_is_published_only_after_hash_check(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        case = dict(file='input.bin', url='https://example.invalid/input', sha256=hashlib.sha256(b'payload').hexdigest())
        with patch('urllib.request.urlopen', side_effect=[io.BytesIO(b'corrupt'), io.BytesIO(b'payload')]) as network:
            self.assertRaises(ValueError, corpus12.fetch, root, case)
            self.assertFalse(list(root.iterdir()))
            corpus12.fetch(root, case)
            corpus12.fetch(root, case)
            self.assertEqual(network.call_count, 2)
            self.assertEqual((root/case['file']).read_bytes(), b'payload')
            self.assertRaises(ValueError, corpus12.fetch, root, dict(case, file='../escape'))
            self.assertRaises(ValueError, corpus12.fetch, root, dict(case, sha256='0'*64))
            self.assertEqual(network.call_count, 2)

    def test_pinned_regression_checks_identities_and_accepts_new_openings(self):
        cases = corpus12.pinned_cases()
        ready = {c['file'] for c in cases if c['expected'] == 'READY'}
        deferred = {c['file'] for c in cases} - ready
        self.assertEqual((len(ready), len(deferred)), (8, 4))
        pins = json.loads((corpus12.HERE/'baselines/corpus12.json').read_bytes())['cases']
        self.assertEqual({key for key, r in pins.items() if r.get('expected_stop') == 'possible_encryption'},
                         {c['sha256'] for c in cases if c['file'] in deferred})
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (tmp/'corpus12.py').touch()
        args = SimpleNamespace(require_open=[], min_open=None, corpus=tmp, output=tmp/'result.json',
                               keep_blocked=None)

        def verify(opened):
            def container_case(folder, case, image, snapshot):
                ok = case['file'] in opened
                return dict(file=case['file'], opened=ok, modules=[], status='READY' if ok else 'BLOCKED',
                            tools=dict(atlas_source_sha256=corpus12.source_digest(snapshot/'atlas_re')))
            with patch.object(corpus12, 'container_case', container_case), redirect_stderr(io.StringIO()):
                code = corpus12.assess(cases, args, 'test', tmp)
            return code, json.loads(args.output.read_bytes())

        code, result = verify(ready)
        self.assertEqual((code, result['minimum_open'], result['missing_required']), (0, 8, []))
        extra, lost = min(deferred), min(ready)
        self.assertEqual(verify(ready | {extra})[0], 0)
        code, result = verify(ready - {lost} | {extra})
        self.assertEqual((code, result['missing_required']), (1, [lost]))
        args.min_open = 12
        self.assertEqual(verify(ready)[0], 1)

    def test_unexplained_failure_cannot_satisfy_an_expected_stop(self):
        case = dict(expected='BLOCKED_PACKAGE_FORMAT_UNRESOLVED')
        risk = dict(assessment='possible_encryption', action='stop', artifacts=['m003'])
        index = dict(coverage=dict(encryption=risk))
        run = dict(status=case['expected'], next_action='report_blocker', remaining_attempts=0, **index)
        self.assertEqual(corpus12.check_stop(case, run, index), risk)
        for change in (dict(coverage={}), dict(next_action='inspect'), dict(remaining_attempts=4),
                       dict(status='BLOCKED_LOAD_MAP_UNRESOLVED')):
            self.assertRaises(ValueError, corpus12.check_stop, case, run | change, index)
        self.assertRaises(ValueError, corpus12.check_stop, case, run, dict(coverage={}))

    def test_pinned_cases_can_be_selected(self):
        path = Path(__file__).resolve().parents[1]/'corpus'/'compatibility.json'
        selected = cases(path, ['micron-2210-22100011'])
        self.assertEqual(len(selected), 1)
        self.assertEqual(selected[0]['file'], 'micron-2210-22100011.cab')
        self.assertRaises(ValueError, cases, path, ['missing'])

    def test_generated_case_uses_bytes_and_coordinates_not_local_filenames(self):
        index = fixture()
        row = entry(index, 'sample-1', 'Test')
        self.assertNotIn('private.bin', str(row))
        self.assertEqual(row['member'], '@input')
        self.assertNotIn('url', row)
        self.assertEqual(row['banks'], [['0x20', '0x8000'], ['0x40', '0x8000', 'swap32'],
                                        ['0x60', '0x8000', 'format_decode']])
        result = dict(opened=True, status='READY', member_format='sample',
                      modules=[dict(r, sample=True, function_count=3, language=row['language'], origin=[r],
                                    member_offset=32*i, code_scope='boot_loader',
                                    regions=[dict(va=0x8000, file_offset=0, file_size=32)])
                               for i, r in enumerate(index['coverage']['artifacts'][1:], 1)])
        check_banks(row, result)
        for key, value in [('function_count', 0), ('language','ARC'), ('method','input'),
                           ('regions',[dict(va=0x9000, file_size=32, file_offset=0)]), ('sha256','0'*64),
                           ('code_scope', None), ('member_offset', 0x1234)]:
            bad = copy.deepcopy(result)
            bad['modules'][1][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                check_banks(row, bad)
        self.assertRaises(ValueError, check_banks, row, dict(result, member_format='wrong'))

    def test_nested_directory_partial_loader_and_aliased_addresses(self):
        index = fixture()
        records = index['coverage']['artifacts']
        records.append(dict(id='m004', parent='m000', method='sha384_section', container='vector_banks',
                            name='nested.bin', location=dict(kind='parent_file_extent', parent_file_offset=0x4000)))
        records[2]['parent'] = records[3]['parent'] = 'm004'
        index['coverage']['code_scope'] = {'m001': 'boot_loader'}
        index['modules']['m002']['language'] = 'ARCompact:LE:32:default'
        index['modules']['m002']['backed'].append(dict(va=0x9000, size=32, file_offset=0))
        row = entry(index, 'nested', 'Nested Example')
        self.assertEqual(row['banks'][1], ['0x4040', '0x8000', 'swap32'])
        self.assertEqual(row['bank_regions']['0x4040'], [[0, 32, 0x8000], [0, 32, 0x9000]])
        self.assertEqual(row['loader_offsets'], ['0x20'])
        self.assertEqual(row['bank_languages'], {'0x4040': 'ARCompact:LE:32:default'})
        for change in (dict(loader_offsets=['0x40']), dict(bank_regions={}), dict(bank_languages={'0x5':'x'}),
                       dict(code_scope='boot_loader'), dict(loader_offsets=['0x20']*2)):
            self.assertRaises(ValueError, validate_rows, [dict(row, **change)])
        records[-1]['location']['kind'] = 'decoded_stream'
        self.assertRaises(ValueError, entry, index, 'nested', 'Nested Example')

    def test_nested_byte_check_always_starts_at_member(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name)
            (path/'input').write_bytes(bytes(range(128)))
            (path/'output').write_bytes(bytes([51, 50, 49, 48]))
            expected = hashlib.sha256((path/'output').read_bytes()).hexdigest()
            records = [
                dict(id='m000', size=128, path=path/'input'),
                dict(id='m001', offset=32, method='format_member', size=64,
                     location=dict(kind='parent_file_extent', parent_file_offset=32)),
                dict(id='m002', offset=16, size=4, path=path/'output', sha256=expected, method='swap32',
                     location=dict(kind='transformed_extent', parent_file_offset=16))]
            by_id = {r['id']: r for r in records}
            self.assertEqual(verify_bank({}, by_id, records[0], records), 48)
            self.assertRaises(ValueError, bank_offset, [records[-1], records[1]])
            records[1]['size'] = 16
            self.assertRaises(ValueError, verify_bank, {}, by_id, records[0], records)
            records[1]['size'] = 64
            (path/'input').write_bytes(bytes(128))
            self.assertRaises(ValueError, verify_bank, {}, by_id, records[0], records)

    def test_standalone_firmware_in_archive(self):
        index = fixture()
        index['coverage']['artifacts'][0]['container'] = 'cpio'
        index['modules'] = {'m001': index['modules']['m001']}
        row = entry(index, 'standalone', 'One module')
        self.assertEqual((row['format'], row['member']), ('@module', '1.bin'))
        self.assertEqual(row['banks'], [['0x0', '0x8000']])
        self.assertRaises(ValueError, validate_rows, [dict(row, member_sha256='0'*64)])

    def test_missing_hashes_duplicate_offsets_and_ambiguous_expectations(self):
        row = entry(fixture(), 'sample-1', 'Example')
        for change in (dict(id='../evil'), dict(url='file:///tmp/update'), dict(url='https://user:pass@example.com'),
                       dict(banks=row['banks']*2), dict(bank_sha256={}), dict(code_scope='unknown')):
            with self.subTest(keys=change.keys()), self.assertRaises(ValueError):
                validate_rows([dict(row, **change)])
        del row['bank_sha256']
        self.assertRaises(ValueError, validate_rows, [row])

    def test_rejects_nonreproducible_or_unmapped_data(self):
        for mode in ('blocked', 'replay_only'):
            self.assertRaises(ValueError, entry, dict(fixture(), mode=mode), 'x', 'Example')
        idx = fixture()
        idx['coverage']['external_payloads'] = ['m003']
        self.assertRaises(ValueError, entry, idx, 'x', 'Example')
        idx = fixture()
        idx['coverage']['artifacts'][-1]['parent'] = 'm001'
        self.assertRaises(ValueError, entry, idx, 'x', 'Example')
        idx = fixture()
        idx['modules']['m001']['asm_files'] = 0
        self.assertRaises(ValueError, entry, idx, 'x', 'Example')
