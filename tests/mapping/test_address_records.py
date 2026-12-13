"""Address-bearing images with holes. No external tools or firmware required."""
import copy
import struct
from pathlib import Path
import tempfile
import unittest
import zipfile

from atlas_re.dossier.artifacts import artifact_coverage, artifact_records, verify_artifact_bytes, verify_records
from atlas_re.common import digest, IntegrityError
from atlas_re.decoders.records import parse
from atlas_re.triage import Extractor


def ihex_line(kind, address=0, body=b''):
    raw = struct.pack('>BHB', len(body), address, kind)+body
    return b':'+(raw+bytes([-sum(raw) & 255])).hex().upper().encode()+b'\r\n'


def sparse_image():
    base = 0x08090000
    vectors = struct.pack('<16I', 0x20010000, base+1, base+0x81, base+0x101, base+0x181, *[0]*11)
    text = bytes.fromhex('10b5002801d0013000e00238014610bd').ljust(128, b'\x00')*4
    return [(0x08000000, vectors), (base, text)]


def relative_calls(count=6):
    # Each function calls the next one. No literal pointers or strings.
    data = bytearray(count*128)
    for i in range(count):
        at = i*128
        dest = (i+1) % count * 128
        branch = 0xeb000000 | ((dest-at-16)//4 & 0xffffff)
        struct.pack_into('<5I', data, at, 0xe92d4010, 0xe1a04000, branch, 0xe0800004, 0xe8bd8010)
    return bytes(data)


def ihex(ranges):
    rows = []
    for address, body in ranges:
        rows.append(ihex_line(4, body=(address >> 16).to_bytes(2, 'big')))
        for i in range(0, len(body), 16):
            rows.append(ihex_line(0, (address+i) & 65535, body[i:i+16]))
    return b''.join(rows)+ihex_line(1)


def srec(kind, addr, body=b''):
    width = {0: 2, 1: 2, 2: 3, 3: 4, 5: 2, 6: 3, 7: 4, 8: 3, 9: 2}[kind]
    raw = bytes([len(body)+width+1])+addr.to_bytes(width, 'big')+body
    return f'S{kind}'.encode()+(raw+bytes([~sum(raw) & 255])).hex().upper().encode()+b'\n'


def uf2(body, index, address, total=2, flags=0x2000, family=345):
    header = struct.pack('<8I', 0x0a324655, 0x9e5d5157, flags, address, len(body), index, total, family)
    return header+body.ljust(476, b'\x00')+struct.pack('<I', 0x0ab16f30)


class AddressRecords(unittest.TestCase):
    def extract(self, blob, **settings):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        source = Path(temp.name)/'unknown'
        source.write_bytes(blob)
        tool = Extractor(Path(temp.name)/'work', settings)
        tool.extract(source)
        triage = tool.classify()
        verify_artifact_bytes(triage, digest(blob))
        return triage

    def test_sparse_thumb_vectors_and_portable_file_offsets(self):
        blob = ihex(sparse_image()[::-1])
        triage = self.extract(blob)
        root, image = triage['artifacts']
        self.assertEqual(root['container'], 'intel_hex')
        self.assertEqual(image['method'], 'format_decode')
        self.assertEqual(image['size'], 576)
        self.assertEqual(len(triage['modules']), 1)
        self.assertEqual(image['address_records']['data_records'], 36)
        candidate, = image['analysis']['candidates']
        self.assertEqual(candidate['language'], 'ARM:LE:32:Cortex')
        self.assertEqual(candidate['entry'], 0x08090000)
        self.assertEqual([(r['va'], r['file_size'], r['file_offset']) for r in candidate['regions']],
                         [(0x08000000, 64, 0), (0x08090000, 512, 64)])
        self.assertEqual(Path(image['path']).read_bytes(), b''.join(d for _, d in sparse_image()))
        rows = artifact_records(triage, artifact_coverage(triage, ()), ())
        verify_records(rows, {}, digest(blob))
        for bad in (None, {}, dict(data_records=10, ranges=[])):
            forged = copy.deepcopy(rows)
            forged[-1]['address_records'] = bad
            with self.assertRaisesRegex(ValueError, 'address records'):
                verify_records(forged, {}, digest(blob))
        rows[-1]['address_records']['ranges'][0]['size'] = 512
        with self.assertRaisesRegex(ValueError, 'address records'):
            verify_records(rows, {}, digest(blob))
        image['address_records']['ranges'][0]['address'] += 1024
        with self.assertRaisesRegex(ValueError, 'address records'):
            verify_artifact_bytes(triage, digest(blob))

    def test_declared_addresses_alone_are_not_instructions(self):
        blob = ihex([(0x1012, bytes(range(30))), (0xfffee000, bytes(33))])
        triage = self.extract(blob)
        self.assertFalse(triage['modules'])
        self.assertEqual(triage['artifacts'][1]['size'], 63)
        self.assertEqual(triage['artifacts'][1]['address_records']['ranges'][1]['address'], 0xfffee000)

    def test_only_use_relative_calls_with_independent_address_evidence(self):
        data = relative_calls()
        self.assertFalse(self.extract(data)['modules'])
        result = self.extract(ihex([(0x80104000, data)]))
        candidate, = result['modules'][0]['analysis']['candidates']
        self.assertEqual(candidate['addressed_calls'], [0x80104000+i*128 for i in range(6)])
        self.assertFalse(candidate['pointer_targets'])
        self.assertFalse(self.extract(ihex([(0x80104000, relative_calls(3))]))['modules'])

    def test_override_cannot_materialize_hole(self):
        blob = ihex(sparse_image())
        for base, entry in [(0x08000000, 0x08040001), (0x08080000, 0x08090001)]:
            with self.assertRaises(ValueError):
                self.extract(blob, override=dict(isa='thumb', base=base, entry=entry))
        result = self.extract(blob, override=dict(isa='thumb', base=0x08000000, entry=0x08090001))
        self.assertTrue(all(len(c['regions']) == 2 for c in result['modules'][0]['analysis']['candidates']))

    def test_hex_types_bounds_overlap_and_terminator(self):
        data = (ihex_line(2, body=bytes.fromhex('3080')) + ihex_line(0, 0x20, b'xyz')
                + ihex_line(3, body=bytes.fromhex('30800020')) + ihex_line(1))
        transform = parse(data).banks[0].transform
        self.assertEqual(transform.decode(data, 3), b'xyz')
        self.assertEqual(transform.address_records['start_address'], 0x30820)
        self.assertEqual(transform.address_records['ranges'][0]['address'], 0x30820)
        with self.assertRaises(ValueError):
            transform.decode(data, 2)
        with self.assertRaises(ValueError):
            transform.decode(data[:-1], 3)
        terminal = ihex_line(1)
        valid = ihex_line(0, 0, b'xyz')
        for bad in [data + terminal, valid, data[:-len(terminal)]+ihex_line(5, body=bytes(4))+terminal,
                    valid+valid+terminal, valid+ihex_line(7)+terminal,
                    ihex_line(4, body=b'\xff\xff')+ihex_line(0, 65535, b'xyz')+terminal]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                parse(bad)
        self.assertIsNone(parse(b'plain text'))

    def test_bad_checksum_stops_before_emitting_any_code(self):
        for bad in (ihex(sparse_image()).replace(b'10B5', b'11B5', 1),
                    (srec(1, 0x120, b'abc')+srec(9, 0)).replace(b'6162', b'6262')):
            with self.assertRaises(IntegrityError):
                parse(bad)
            result = self.extract(bad)
            self.assertFalse(result['modules'])
            self.assertEqual(len(result['artifacts']), 1)
            self.assertIn('integrity_failure', str(result['artifacts'][0]['extraction_issues']))

    def test_srec_widths_counts_and_termination(self):
        for kind, address in [(1, 0x3200), (2, 0x320000), (3, 0x32000000)]:
            source = (srec(0, 0, b'HEADER') + srec(kind, address, b'xyz') + srec(kind, address+3, b'abc')
                      + srec(5 if kind == 1 else 6, 2) + srec(10-kind, address))
            t = parse(source).banks[0].transform
            self.assertEqual(t.decode(source, 6), b'xyzabc')
            self.assertEqual(t.address_records['start_address'], address)
            self.assertEqual(t.address_records['ranges'], [dict(address=address, file_offset=0, size=6)])
        for bad in (srec(1, 0, b'a')+srec(8, 0), srec(2, 0, b'x')+srec(6, 2)+srec(8, 0),
                    srec(3, 0, b'abc'), srec(1, 65535, b'abc')+srec(9, 0)):
            with self.assertRaises(ValueError):
                parse(bad)

    def test_uf2_out_of_order_and_mixed_family(self):
        a = uf2(b'abcd', 0, 0x7000)
        b = uf2(b'efgh', 1, 0x7004)
        result = self.extract(b+a)
        self.assertEqual(result['artifacts'][0]['container'], 'uf2')
        record = result['artifacts'][1]
        self.assertEqual(record['sha256'], digest(b'abcdefgh'))
        self.assertEqual(record['address_records']['family_id'], 345)
        for bad in [a+a, a, a+b[:-1], a+uf2(b'efgh', 1, 0x7002), a+uf2(b'abcd', 1, 0x7004, family=365),
                    a+uf2(b'x', 1, 0x7004, flags=1), a+b[:-4]+bytes(4)]:
            with self.assertRaises(ValueError):
                parse(bad)

    def test_copies_with_distinct_addresses_survive_deduplication(self):
        from io import BytesIO
        archive = BytesIO()
        with zipfile.ZipFile(archive, 'w') as stream:
            for i in [1, 2]:
                stream.writestr(str(i), ihex([(i << 16, bytes(128))]))
        records = self.extract(archive.getvalue())['artifacts']
        self.assertEqual([r['address_records']['ranges'][0]['address'] for r in records if 'address_records' in r],
                         [65536, 131072])
