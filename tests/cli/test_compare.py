import io
import json
import os
import random
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from atlas_re.common import digest
from atlas_re.cli.compare import compare_sources, difference, shared_ranges
from atlas_re.run import main
from containers.test_phison_layout import m003
from containers.test_release import manifest


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.left = Path(tmp.name)/'left package.zip'
        self.right = Path(tmp.name)/'new.bin'

    def test_exact_differences_include_partial_tail_without_counting_a_block(self):
        d = difference(b'abcdef', b'abcXexyz')
        self.assertEqual((d['first_difference'], d['last_difference']), (3, 5))
        self.assertEqual((d['compared_bytes'], d['right_only_bytes'], d['changed_blocks_16b']), (6, 2, 0))
        d = difference(b'ABCx', b'ABC')
        self.assertIsNone(d['first_difference'])
        self.assertIsNone(d['last_difference'])
        self.assertEqual(d['left_only_bytes'], 1)

    def test_changed_run_across_sectors_and_bounded_list(self):
        v = bytearray(2049)
        v[32:352:32] = bytes([1])*10
        v[509:528] = bytes([2])*19
        v[2048] = 3
        d = difference(bytes(len(v)), v)
        self.assertEqual((d['first_difference'], d['last_difference']), (32, 2048))
        self.assertEqual(d['changed_sectors_512b'], 2)
        self.assertEqual((d['changed_blocks_16b'], d['changed_runs_16b']), (12, 11))
        longest = d['longest_changed_runs_16b']
        self.assertEqual(len(longest), 8)
        self.assertEqual(longest[0], dict(offset=496, size=32))
        self.assertEqual(longest[1], dict(offset=32, size=16))

    def test_against_bytewise_reference(self):
        rng = random.Random(217)
        for size in (1, 15, 16, 17, 510, 511, 512, 513, 1055, 4000):
            left = rng.randbytes(size)
            right = bytearray(left + b'y')
            for pos in rng.sample(range(size), 1+size//23):
                right[pos] ^= 128
            diff = [p for p, (x, y) in enumerate(zip(left, right)) if x != y]
            d = difference(left, right)
            self.assertEqual((d['first_difference'], d['last_difference']), (min(diff), max(diff)))
            for width, key in ((16,'changed_blocks_16b'), (512,'changed_sectors_512b')):
                self.assertEqual(d[key], len({p//width for p in diff if p < size-size%width}))

    def test_unique_manifest_and_duplicate_payload_coordinates(self):
        raw = m003()
        with ZipFile(self.left, 'w') as package:
            package.writestr('b.bin', raw)
            package.writestr('a.metainfo.xml', manifest('b.bin', 'device', raw))
        self.right.write_bytes(raw)
        output = io.StringIO()
        with patch.dict(os.environ, ATLAS_NATIVE='1'), redirect_stdout(output):
            status = main(['compare', str(self.left), str(self.right)])
        self.assertEqual(status, 0, output.getvalue())
        report = json.loads(output.getvalue())
        self.assertTrue(report['identical'])
        self.assertEqual((report['left']['selection'], report['right']['selection']), ('manifest', 'input'))
        self.assertNotEqual(report['left']['source_sha256'], report['right']['source_sha256'])
        spans = report['direct_extents']
        self.assertEqual(len(spans), 4)
        self.assertEqual(len({r['offset'] for r in spans}), 4)
        self.assertEqual(len({r['left']['sha256'] for r in spans}), 2)
        self.assertEqual({r['state'] for r in spans}, {'same'})

    def test_multiple_payloads_require_an_explicit_selector(self):
        with ZipFile(self.left, 'w') as package:
            for name in ('a', 'b'):
                body = name.encode()*512
                package.writestr(name+'.bin', body)
                package.writestr(name+'.metainfo.xml', manifest(name+'.bin', name, body))
        self.right.write_bytes(b'a'*511 + b'B')
        with self.assertRaisesRegex(ValueError, 'multiple manifest payloads'):
            compare_sources(self.left, self.right)
        with self.assertRaisesRegex(ValueError, 'member not found'):
            compare_sources(self.left, self.right, 'm999')
        report = compare_sources(self.left, self.right, digest(b'a'*512), 'm000')
        self.assertFalse(report['identical'])
        self.assertEqual(report['left']['selection'], 'explicit')
        self.assertEqual(report['difference']['first_difference'], 511)

    def test_find_shared_via_cli_extends_unaligned_unique_anchor_to_both_ends(self):
        body = random.Random(44).randbytes(7001)
        self.left.write_bytes(b'old!' + body + b'A')
        self.right.write_bytes(b'a longer header?' + body + b'B')
        output = io.StringIO()
        with patch.dict(os.environ, ATLAS_NATIVE='1'), redirect_stdout(output):
            status = main(['compare', str(self.left), str(self.right), '--find-shared'])
        self.assertEqual(status, 0, output.getvalue())
        report = json.loads(output.getvalue())['shared']
        self.assertEqual(report['count'], 1)
        self.assertGreater(report['unique_common_anchors'], 1)
        self.assertEqual(report['matches'], [dict(left_offset=4, right_offset=16, size=len(body),
                                                  shift=12, sha256=digest(body))])

    def test_unique_in_both_at_all_offsets(self):
        body = random.Random(42).randbytes(512)
        for repeated in (body + b'abc' + body, body * 50):
            for a, b in ((body, repeated), (repeated, body)):
                self.assertEqual(shared_ranges(a, b)['count'], 0)
        for data in (b'', bytes(4096), body[:255]):
            self.assertFalse(shared_ranges(data, data)['matches'])
        hit, = shared_ranges(b'x' * 253 + body, body)['matches']
        self.assertEqual((hit['shift'], hit['size']), (-253, len(body)))
        with self.assertRaisesRegex(ValueError, '16 MiB'):
            shared_ranges(bytes((16 << 20) + 1), b'')

    def test_shared_ranges_are_sorted_bounded_and_do_not_bridge_a_changed_byte(self):
        rng = random.Random(14)
        pieces = [rng.randbytes(300 + i) for i in range(40)]
        a = b'A'.join(pieces)
        b = b'B'.join(pieces)
        report = shared_ranges(a, b)
        self.assertEqual((report['count'], report['omitted']), (40, 8))
        self.assertEqual([r['size'] for r in report['matches']], list(range(339, 307, -1)))
        self.assertTrue(all(r['shift'] == 0 for r in report['matches']))
        b = b'B'.join(reversed(pieces))
        self.assertEqual([r['sha256'] for r in shared_ranges(a, b)['matches']],
                         [digest(p) for p in pieces[::-1][:32]])
