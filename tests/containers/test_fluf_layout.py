import unittest

from atlas_re.containers.fluf_layout import fluf_bot_metadata


def bot_image(extra_line=b""):
    data = bytearray(0x400)
    preamble = b"FLUF Format 002\nCreated 20261201_012345\n"
    data[:0x1e2] = preamble.ljust(0x1e2, b" ")
    data[0x1e2] = 0x1a
    descriptor = (
        b"EBVer 4\nBOT Rev: 3\nCFG.bot Created: 12/01/26 01:23:45\n"
        b"VcsId: 0x0000FeED\nProductId: example_perf\n"
        + extra_line + b"ROMver: ROM_A001\n\nFlashVer: TEST0002\n"
    )
    data[0x200:0x2ed] = descriptor.ljust(0xed, b" ")
    data[0x2ed:0x300] = b"\xff\x1a\x03ROM_A001TEST0002"
    return data


class FlufLayoutTests(unittest.TestCase):
    def test_reads_mirrored_revisions_and_limits_observation_to_header(self):
        image = bot_image()
        expected = {
            "header_size": 1024, "eb_version": 4, "bot_revision": 3,
            "product_id": "example_perf", "vcs_id": "0x0000FeED",
            "rom_version": "ROM_A001", "flash_version": "TEST0002",
        }
        self.assertEqual(fluf_bot_metadata(image), expected)
        self.assertEqual(fluf_bot_metadata(bytes(image) + b"arbitrary remainder"), expected)

    def test_partial_headers_unknown_variants_and_revision_disagreement(self):
        image = bot_image()
        for size in (0x1e2, 0x200, 0x2f8, 0x3ff):
            with self.subTest(size=size):
                self.assertIsNone(fluf_bot_metadata(image[:size]))
        for offset in (0, 0x1e2, 0x206, 0x211, 0x2ed, 0x2f0, 0x2f8, 0x3ff):
            changed = bytearray(image)
            changed[offset] ^= 1
            with self.subTest(offset=offset):
                self.assertIsNone(fluf_bot_metadata(changed))

    def test_rejects_duplicate_fields_invalid_text_and_marker_in_payload(self):
        self.assertIsNone(fluf_bot_metadata(bot_image(b"ProductId: other\n")))
        image = bot_image()
        for wrong in (b"example/perf", b"example\x00perf"):
            self.assertIsNone(fluf_bot_metadata(image.replace(b"example_perf", wrong)))
        self.assertIsNone(fluf_bot_metadata(b"\x00" * 512 + image))

    def test_two_sector_header_with_pkcs1_v15_and_separate_record_signature(self):
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
        from atlas_re.decoders import builtins
        from atlas_re.decoders.framing import embedded_updates
        from atlas_re.containers.signed_ranges import fluf_ranges
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1)
        data = bot_image()+bytes(512)
        cert = len(data)
        record = b'\x30\x82'+len(der).to_bytes(2, 'big')+der
        data += record.ljust(0x2400, b'\0')
        for start, end, at in ((0, cert, cert+0x700), (cert, cert+512, cert+512)):
            data[at:at+256] = key.sign(bytes(data[start:end]), padding.PKCS1v15(), hashes.SHA256())
        meta = fluf_bot_metadata(data)
        self.assertEqual(meta['signature_algorithm'], 'RSA-PKCS1v15-SHA256')
        self.assertEqual([(r['offset'], r['size'], r['signature_size']) for r in fluf_ranges(data, meta)],
                         [(0, cert, 256), (cert, 512, 256)])
        self.assertEqual(embedded_updates(b'abc'+data+b'end', builtins()), [(3, len(data)+3)])
        for at in (0x458, cert+8, cert+512, cert+0x7ff):
            bad = data.copy()
            bad[at] ^= 1
            self.assertNotIn('signed_prefix_bytes', fluf_bot_metadata(bad))
            self.assertFalse(embedded_updates(b'abc'+bad+b'end', builtins()))

    def test_maia2_signatures_require_both_exact_ranges(self):
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
        key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
        der=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.PKCS1)
        # Preserve the fixed-width text mirrors while re-padding the descriptor.
        head=bot_image();s=bytes(head[0x200:0x2ed]).rstrip().replace(b'example_perf',b'maia2_perf');head[0x200:0x2ed]=s.ljust(0xed,b' ')
        c=len(head)+512;data=head+bytes(512+0x1c00)
        data[c:c+4]=b'\x30\x82'+len(der).to_bytes(2,'big');data[c+4:c+4+len(der)]=der
        alg=hashes.SHA384();pss=padding.PSS(mgf=padding.MGF1(alg),salt_length=48)
        for a,b,off in [(0,c,c+0xe80),(c,c+0x480,c+0x480)]:
            data[off:off+384]=key.sign(bytes(data[a:b]),pss,alg)
        self.assertEqual(fluf_bot_metadata(data)['signed_prefix_bytes'],c)
        from pathlib import Path
        import tempfile
        from atlas_re.triage import Extractor
        with tempfile.TemporaryDirectory() as name:
            path = Path(name)/'input'
            path.write_bytes(data)
            result = Extractor(Path(name)/'work', {}).run(path)
            root, body = result['artifacts']
            self.assertEqual(body['method'], 'fluf_body')
            self.assertEqual(Path(body['path']).read_bytes(), data[1024:c])
            self.assertEqual(root['transport_regions'][-1]['offset'], c)
            self.assertEqual([(r['offset'], r['size'], r['signature_size']) for r in root['signed_ranges']],
                             [(0, c, 384), (c, 0x480, 384)])
            self.assertFalse(result['modules'])
        for off in [0x410,c+0x220,c+0x481,c+0xe81]:
            bad=data.copy();bad[off]^=1
            self.assertNotIn('signed_prefix_bytes',fluf_bot_metadata(bad))
        data[-1]^=1  # neither signature covers all trailing bytes
        self.assertIn('signed_prefix_bytes',fluf_bot_metadata(data))
