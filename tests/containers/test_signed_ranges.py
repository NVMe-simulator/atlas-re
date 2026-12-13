"""Exercise package signature scopes using throwaway keys and a synthetic input."""
import copy
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from atlas_re.dossier.artifacts import verify_artifact_bytes, verify_records
from atlas_re.common import digest, read_json
from atlas_re.scan import inspect_source, scan
from atlas_re.containers.signed_ranges import phison_ranges
from atlas_re.triage import Extractor
from support import validate_schema
from containers.test_phison_layout import p003


def sign_synthetic(data, key, tag=b'P003'):
    # The fixture has a five-sector artificial trailer. No production key or input.
    pos = len(data)-2560
    data[pos:] = bytes(2560)
    data[pos:pos+4] = tag
    number = key.public_key().public_numbers()
    data[pos+4:pos+516] = number.n.to_bytes(512, 'little')
    data[pos+516:pos+520] = number.e.to_bytes(4, 'little')
    data[pos+1040:pos+1552] = pow(2, 8192, number.n).to_bytes(512, 'little')
    end = pos if tag.startswith(b'M') else pos+2048
    alg = hashes.SHA512()
    method = padding.PKCS1v15() if tag.startswith(b'R') else padding.PSS(mgf=padding.MGF1(alg), salt_length=64)
    data[-512:] = key.sign(bytes(data[:end]), method, alg)[::-1]
    return bytes(data)


class SignedRangesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
        cls.image = sign_synthetic(p003(), cls.key)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root/'image.bin'
        self.source.write_bytes(self.image)

    def test_exact_signed_range_and_portable_shape(self):
        out = self.root/'dossier'
        scan(str(self.source), out, {})
        doc = read_json(out/'simulator.json')
        validate_schema('simulator', doc)
        self.assertEqual(doc['mode'], 'blocked')
        summary, = doc['coverage']['signed_ranges']
        self.assertEqual(summary['artifact'], 'm000')
        rows = read_json(out/'provenance.json')['artifacts']
        item, = rows[0]['signed_ranges']
        self.assertEqual(summary, dict(item, artifact='m000'))
        self.assertEqual((item['algorithm'],item['scope']), ('RSA-PSS-SHA512','embedded_key'))
        self.assertEqual(item['offset'], 0)
        self.assertEqual(item['size'], len(self.image)-512)
        self.assertEqual(item['span_sha256'], digest(self.image[:-512]))
        self.assertIn('RSA-PSS-SHA512', (out/'README.md').read_text())
        for field, value in (('scope','trusted'), ('offset',1), ('size',-1), ('key_size',True),
                             ('signature_size',256), ('span_sha256','!'), ('key_offset',len(self.image))):
            bad = copy.deepcopy(rows)
            bad[0]['signed_ranges'][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify_records(bad, {}, digest(self.image))

    def test_mismatch_and_absent_proof(self):
        report = Extractor(self.root/'verify', {}).run(self.source)
        verify_artifact_bytes(report, digest(self.image))
        report['artifacts'][0].pop('signed_ranges')
        with self.assertRaisesRegex(ValueError, 'signed ranges differ'):
            verify_artifact_bytes(report, digest(self.image))
        for pos in (-1, -2560+5, -2560+516, -2560+1044, -513, 15*512-1):
            bad = bytearray(self.image)
            bad[pos] ^= 1
            self.source.write_bytes(bad)
            result = inspect_source(str(self.source), {})
            with self.subTest(pos=pos):
                self.assertNotIn('signed_ranges', result)
                self.assertEqual(result['targets'][0]['needs'], 'integrity')
                self.assertFalse(result['observations'])
                self.assertFalse(result['candidates'])

    def test_outer_m_and_nested_r_have_distinct_coverage(self):
        for tag in (b'M007', b'R001'):
            data = p003()
            data[16:20] = tag
            data = sign_synthetic(data, self.key, tag)
            trailer = dict(kind='trailer', offset=len(data)-2560, size=2560)
            layout = dict(controller='PS5031', regions=[trailer], header_offsets=[0])
            r, = phison_ranges(data, layout)
            self.assertEqual(r['size'], len(data)-(2560 if tag==b'M007' else 512))
            self.assertEqual(r['algorithm'], 'RSA-PSS-SHA512' if tag==b'M007' else 'RSA-PKCS1v15-SHA512')

    def test_legacy_record_uses_big_endian_key_and_reversed_signature(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = key.public_key().public_numbers()
        data = bytearray(2048)
        data[512:768] = public.n.to_bytes(256, 'big')
        data[768:772] = public.e.to_bytes(4, 'big')
        data[-512:-256] = key.sign(bytes(data[:512]), padding.PKCS1v15(), hashes.SHA256())[::-1]
        layout = dict(controller='PS5019', regions=[dict(kind='trailer', offset=512, size=1536)])
        r, = phison_ranges(data, layout)
        self.assertEqual((r['size'], r['algorithm']), (512, 'RSA-PKCS1v15-SHA256'))
        data[1] = 4
        with self.assertRaisesRegex(ValueError, 'signature mismatch'):
            phison_ranges(data, layout)
