"""Source and CPU coordinates, including coverage without any executable map."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import unittest

from atlas_re.dossier.artifacts import location
from atlas_re.dossier.coordinates import locations, peer_calls, resolve
from atlas_re.run import main


def record(mid, size, parent=None, method='input', offset=0):
    return dict(id=mid, name=mid+'.bin', sha256='d'*64, size=size, parent=parent, location=location(method, offset))


def index():
    rows = [record('m000', 100), record('m001', 48, 'm000', 'gzip'),
            record('m002', 16, 'm001', 'format_member', 8), record('m003', 16, 'm002', 'swap32')]
    rows[1]['member_aliases'] = [dict(artifact='m002', location=location('format_member', 24))]
    module = dict(sha256='d'*64, backed=[dict(va=va, file_offset=4, size=8) for va in (0x1000, 0x8000)])
    return dict(modules={'m003':module}, coverage=dict(artifacts=rows))


class CoordinateTests(unittest.TestCase):
    def test_reverse_detached_elf_cli(self):
        fixture = Path(__file__).resolve().parents[2] / 'examples/device_fixture'
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            result = main(['lookup', str(fixture), 'm000', '4096', '--file-offset', '--size', '8'])
        self.assertEqual(result, 0, buffer.getvalue())
        report = json.loads(buffer.getvalue())
        self.assertEqual(report['total_views'], 1)
        view, = report['views']
        self.assertEqual((view['address'], view['bytes']), ('0x1000', '0100a0e31eff2fe1'))
        self.assertEqual(view['locations'][0]['file_offset'], 4096)

    def test_mirrors_swapped_words_alias_and_compressed_boundary(self):
        doc = index()
        for delta in range(8):
            pos = (4 + delta) ^ 3
            expected = [('m003', 0x1000+delta), ('m003', 0x8000+delta)]
            for base in (8, 24):
                members, addresses = resolve(doc, 'm001', base+pos)
                self.assertEqual(addresses, expected)
                self.assertEqual(members[1]['alias'], base == 24)
                self.assertEqual(members[2]['file_offset'], 4+delta)
            for mid, va in expected:
                self.assertEqual([(r['artifact'], r['file_offset']) for r in locations(doc, mid, va)],
                                 [('m003', 4+delta), ('m002', pos), ('m001', 8+pos)])
        self.assertFalse(resolve(doc, 'm000', 14)[1])
        self.assertFalse(resolve(doc, 'm003', 12)[1])
        self.assertFalse(locations(doc, 'm003', 0x1008))

    def test_unmapped_artifact(self):
        doc = index()
        doc['modules'] = {}
        doc['coverage']['targets'] = [dict(artifact='m002', needs='representation')]
        members, addresses = resolve(doc, 'm001', 12)
        self.assertEqual(members[1]['needs'], 'representation')
        self.assertFalse(addresses)
        for mid, pos in [('m000', 100), ('m003', -1), ('m004', 0)]:
            with self.assertRaises(ValueError):
                resolve(doc, mid, pos)

    def test_calls_are_directional_and_module_qualified(self):
        doc = index()
        doc['modules']['m004'] = {}
        doc['modules']['m003']['peer'] = dict(module='m005', status='inferred', calls=[
            dict(site=0x1000, target=0x2000, caller=0x1000)])
        link, = peer_calls(doc, 'm003', 0x1003, 1)
        self.assertEqual((link['source_module'], link['target_module']), ('m003', 'm005'))
        self.assertEqual(list(peer_calls(doc, 'm005', 0x2000, 1)), [link])
        for mid, pos in [('m003', 0x1004), ('m004', 0x1000), ('m003', 0x2000), ('m005', 0x1000)]:
            self.assertFalse(list(peer_calls(doc, mid, pos, 4)))
        doc['modules']['m003']['peer']['calls'][0]['thunk_target'] = 0x2006
        through, = peer_calls(doc, 'm005', 0x2006, 2)
        self.assertEqual(through, dict(link, thunk_target='0x2006'))
