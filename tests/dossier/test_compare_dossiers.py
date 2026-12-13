import io
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from atlas_re.dossier.compare_dossiers import Inventory, compare_dossiers, signature
from atlas_re.run import main


FIXTURE = Path(__file__).resolve().parents[2]/'examples/device_fixture'


def listing(entry=0x1000, base='r0'):
    return [f'{hex(entry+4*i)}: 0{i}00a0e3  mov {base},#0x{i}' for i in range(5)]


def inventory(rows, claims=()):
    result = Inventory(FIXTURE)
    result.entries.clear()
    result.signatures.clear()
    result.groups.clear()
    result.claims.update(claims)
    for mid, va, lines in rows:
        key = mid, va
        result.entries[key] = dict(module=mid, address=hex(va))
        if lines:
            sig = signature('test', va, lines)
            result.signatures[key] = sig
            result.groups[sig.sha256].append(key)
    return result


class CompareDossiers(unittest.TestCase):
    def cli(self, *args, expected=0):
        with patch.dict(os.environ, ATLAS_NATIVE='1'), redirect_stdout(io.StringIO()) as out:
            code = main(['compare', *map(str, args)])
        self.assertEqual(code, expected, out.getvalue())
        return json.loads(out.getvalue())

    def test_same_fixture_short_even_though_exact(self):
        result = self.cli(FIXTURE, FIXTURE, '--function', 'm000', '0x1000')
        self.assertEqual(result['counts']['short'], 1)
        self.assertEqual(result['selected'], 1)
        row, = result['functions']
        self.assertEqual((row['instructions'], row['bytes']), (2, 8))
        self.assertEqual(row['right'], [row['left']])
        self.assertTrue((FIXTURE/row['left']['listing']).is_file())
        self.assertEqual(result['behavioral_equivalence'], 'not_tested')
        self.assertTrue(result['same_archived_code'])
        self.assertTrue(self.cli(FIXTURE, FIXTURE, '--require-same-code')['same_archived_code'])
        summary = self.cli(FIXTURE, FIXTURE, '--limit', 0)
        self.assertEqual((summary['counts'], summary['omitted'], summary['functions']), (result['counts'], 1, []))

    def test_catalog_digest_is_sensitive_to_instructions_and_addresses_and_absence_of_code(self):
        original, changed = Inventory(FIXTURE), Inventory(FIXTURE)
        self.assertEqual(original.code_digest(), changed.code_digest())
        changed.banks['m000']['backed'][0]['va'] += 4
        self.assertNotEqual(original.code_digest(), changed.code_digest())
        changed.banks['m000']['backed'][0]['va'] -= 4
        changed.signatures['m000', 0x1000] = signature('test', 0x1000, listing())
        self.assertNotEqual(original.code_digest(), changed.code_digest())
        changed.signatures.clear()
        self.assertIsNone(changed.code_digest())
        with patch('atlas_re.dossier.compare_dossiers.Inventory', return_value=changed):
            report = self.cli(FIXTURE, FIXTURE, '--require-same-code', '--limit', 0, expected=3)
        self.assertFalse(report['same_archived_code'])

    def test_signature_is_relative_and_preserves_every_instruction_boundary_and_mode(self):
        sig = signature('test', 0x1000, listing())
        self.assertEqual(sig, signature('test', 0x2000, listing(0x2000, 'renamed_label')))
        self.assertNotEqual(sig, signature('other', 0x1000, listing()))
        for last in ('0x1014: 0400a0e3  mov r0,#0x4', '0x1010: 1400a0e3  mov r0,#0x4',
                     '0x1010: 0400a0e3  sub r0,#0x4'):
            self.assertNotEqual(sig, signature('test', 0x1000, listing()[:-1]+[last]))
        with self.assertRaises(ValueError):
            signature('test', 0, ['invalid opcode'])
        self.assertIsNone(signature('test', 0, []))

    def test_claim_keeps_citations_counts_unique_proofs_and_shows_gaps_first(self):
        proofs = [dict(module='m001', address='0x1000', evidence=[path])
                  for path in ('a.asm#L2-L4', 'a.asm#L5-L6', 'a.asm#L2-L4')]
        proofs.append(dict(module='m002', address='0x1000', evidence=['b.c']))
        left = inventory([('m001', 0x1000, listing()), ('m002', 0x1000, []),
                          ('m003', 0x1000, listing()[:-1])],
                         {'a': dict(status='inferred', proofs=proofs)})
        right = inventory([('m005', 0x2000, listing(0x2000))])
        with patch('atlas_re.dossier.compare_dossiers.Inventory', side_effect=[left, right]):
            result = compare_dossiers('left', 'right', claim='a')
        self.assertEqual(result['selected'], 2)
        self.assertEqual(result['left_claim'], dict(claim_id='a', status='inferred', proof_functions=2))
        gap, hit = result['functions']
        self.assertEqual(gap['state'], 'no_listing')
        self.assertEqual(hit['state'], 'unique')
        self.assertEqual(hit['left_evidence'], ['a.asm#L2-L4', 'a.asm#L5-L6'])
        self.assertEqual(result['unique_same_va'], 0)
        self.assertEqual(hit['right'], [dict(module='m005', address='0x2000')])

    def test_ambiguity_is_global_even_when_filtering_the_left_bank(self):
        repeated = inventory([(f'm00{i}', 0x1000, listing()) for i in range(6)])
        single = inventory([('m001', 0x1000, listing())])
        for pair in ((single, repeated), (repeated, single), (repeated, repeated)):
            with patch('atlas_re.dossier.compare_dossiers.Inventory', side_effect=pair):
                result = compare_dossiers('left', 'right', function=['m001', '4096'])
            row, = result['functions']
            self.assertEqual(row['state'], 'repeated')
            self.assertEqual(len(row['right']), min(4, row['occurrences_right']))
        with patch('atlas_re.dossier.compare_dossiers.Inventory', side_effect=[single, inventory([])]):
            self.assertEqual(compare_dossiers('l', 'r')['counts']['unmatched'], 1)
        with patch('atlas_re.dossier.compare_dossiers.Inventory', return_value=single):
            self.assertEqual(compare_dossiers('same', 'same')['unique_same_va'], 1)

    def test_invalid_queries_and_incompatible_arguments(self):
        for args in (('--claim', 'none'), ('--function', 'm000', '0x1004'), ('--limit', 201),
                     ('--left-member', 'm000'), ('--find-shared',)):
            self.assertEqual(self.cli(FIXTURE, FIXTURE, *args, expected=1)['status'], 'ERROR')
        self.assertIn('two', self.cli(FIXTURE, __file__, expected=1)['error'])
        self.assertIn('dossier', self.cli(__file__, __file__, '--limit', 1, expected=1)['error'])
        with self.assertRaises(ValueError):
            compare_dossiers(FIXTURE, FIXTURE, claim='a', function=('m000', '0x1000'))

    def test_tampered_listing_fails_validation_before_matching(self):
        with tempfile.TemporaryDirectory() as tmp:
            other = Path(tmp)/'copy with spaces'
            shutil.copytree(FIXTURE, other)
            asm, = other.rglob('*.asm')
            asm.write_text(asm.read_text().replace('0100a0e3', '0200a0e3'))
            self.assertEqual(self.cli(FIXTURE, other, expected=1)['status'], 'ERROR')
