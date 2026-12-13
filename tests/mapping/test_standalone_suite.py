"""The isolated and paired challenges must not pass coordinates to Atlas."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from atlas_re.common import digest
from mapping.test_sibling_banks import BASE, vector_pair

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'corpus'))
try:
    import compatibility
    from bare_banks import inspection, materialize, stripped, summarize
    from corpus12 import verify_bank
finally:
    sys.path.pop(0)


def package(root):
    low, high = vector_pair()
    data = low + high
    path = root/'vendor.cab'
    path.write_bytes(data)
    return dict(id='vendor', model='Example', file=path.name, member='@input', member_sha256=digest(data),
                sha256=digest(data), banks=[['0x0', '0x0'], ['0x2000', hex(BASE)]], format='test',
                language='ARM:LE:32:v7', method='format_bank',
                bank_sha256={'0x0': digest(low), '0x2000': digest(high)},
                bank_sizes={'0x0': len(low), '0x2000': len(high)},
                bank_regions={'0x0': [[0, len(low), 0]], '0x2000': [[0, len(high), BASE]]})


class SuiteTests(unittest.TestCase):
    def test_isolated_and_paired(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            case = package(root)
            singles = materialize([case, case], root, root)
            self.assertEqual(len(singles), 2)
            observed = [inspection(c, root/c['file']) for c in singles]
            self.assertEqual(summarize(observed, singles), dict(unique=2, passed=1, occurrences=4, matched=2))
            bundle, = materialize([case, case], root, root, bundle=True)
            self.assertTrue(inspection(bundle, root/bundle['file'])['passed'])
            archive = root/bundle['file']
            with zipfile.ZipFile(archive) as stream:
                self.assertEqual(stream.namelist(), ['0.bin', '1.bin'])
                self.assertEqual(stream.read('0.bin'), vector_pair()[1])
            bank = root/'out'
            bank.write_bytes(vector_pair()[1])
            chain = [dict(id='m000', size=archive.stat().st_size, path=archive),
                     dict(id='m001', size=8192, offset=35, method='zip_stored', name='0.bin', path=bank,
                          sha256=case['bank_sha256']['0x2000'])]
            records = {r['id']: r for r in chain}
            self.assertEqual(verify_bank(bundle, records, chain[0], chain), 35)
            bank.write_bytes(bytes(8192))
            self.assertRaises(ValueError, verify_bank, bundle, records, chain[0], chain)

    def test_challenge_mapping_is_independent_of_oracle(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            case = package(root)
            row = materialize([case], root, root)[0]
            filename = root/row['file']
            self.assertTrue(inspection(row, filename)['passed'])
            row['bank_regions']['0x0'][0][2] = 1234
            self.assertFalse(inspection(row, filename)['passed'])
            case['bank_sizes']['0x0'] -= 4
            self.assertRaises(ValueError, list, stripped(case, (root/case['file']).read_bytes()))
            del case['bank_sizes']['0x0']
            self.assertRaises(ValueError, compatibility.validate_rows, [case])

    def test_resume_rechecks_passes_and_retries_only_failures(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            rows = materialize([package(root)], root, root)
            args = type('Args', (), dict(image='test', output=root/'output.json', jobs=1, resume=False))
            def evaluate(case, source_digest, **kwargs):
                if case is rows[1]:
                    return dict(id=case['id'], passed=False, error='missing peer')
                item = dict(case, status='READY', opened=True, member_format='@module', passed=True,
                            tools={'atlas_source_sha256': source_digest})
                item['modules'] = [dict(name=case['file'], sample=True, function_count=12, member_offset=0,
                                        method='input', code_scope=None, language=case['language'],
                                        sha256=case['sha256'], origin=[dict(size=8192)],
                                        regions=[dict(file_offset=0, file_size=8192, va=0)])]
                return item

            with patch('compatibility.sys.stderr'), \
                    patch('compatibility.subprocess.check_output', return_value='image-digest'), \
                    patch('compatibility.verify', side_effect=evaluate) as calls:
                result = compatibility.run_cases(rows, root, args)
                self.assertEqual((result['passed'], calls.call_count), (1, 2))
                args.resume = True
                compatibility.run_cases(rows, root, args)
                self.assertEqual(calls.call_count, 3)
                self.assertEqual(calls.call_args.args[0], rows[1])
                self.assertRaises(ValueError, compatibility.run_cases, rows[:1], root, args)
                saved = json.loads(args.output.read_text())
                saved['cases'][0]['modules'][0]['regions'][0]['va'] = 1
                args.output.write_text(json.dumps(saved))
                self.assertRaisesRegex(ValueError, 'checksum', compatibility.run_cases, rows, root, args)
                del saved['report_sha256']
                saved['report_sha256'] = compatibility._digest(saved)
                args.output.write_text(json.dumps(saved))
                self.assertRaisesRegex(ValueError, 'map changed', compatibility.run_cases, rows, root, args)
