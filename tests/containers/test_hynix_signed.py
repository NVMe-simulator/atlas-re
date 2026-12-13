import hashlib
import struct
import unittest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from atlas_re.containers.hynix_layout import hynix_sections


# Synthetic signed group, independent of the corpus. No vendor key material.
def fixture():
    def table(magic, payload):
        h = bytearray(48)
        h[:8] = magic
        struct.pack_into('<II', h, 12, 1, len(payload))
        return h + payload
    item=bytearray(48+512+4); item[:16]=b'IKSSCHEPFTL_COD\0'
    struct.pack_into('<4I',item,16,506,6,0x400000,512)
    g=table(b'PKSSCHEP',item);struct.pack_into('<I',g,36,816)
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    marker=b'\x02\0\0\0';mod=key.public_key().public_numbers().n.to_bytes(256,'big')
    pub=marker+mod+struct.pack('<I',65537)
    sig=key.sign(g+marker,padding.PSS(mgf=padding.MGF1(hashes.SHA256()),salt_length=32),hashes.SHA256())
    outer=table(b'EKSSCHEP',g+marker+sig+pub+bytes(32)+marker+bytes(256))
    outer[36:44]=b'ABCD1234'
    return outer+pub+bytes(4)+struct.pack('<I',0x138d), mod


class HynixSignedTests(unittest.TestCase):
    def test_signed_extent_and_length_are_not_code(self):
        image,mod=fixture()
        result=hynix_sections(image)
        self.assertEqual(result['verification']['embedded_key_groups'],1)
        self.assertEqual(result['verification']['modulus_sha256'],hashlib.sha256(mod).hexdigest())
        self.assertEqual(result['directory'][0]['declared_length'],506)
        self.assertEqual(result['directory'][0]['padding_bytes'],6)
        from atlas_re.containers.signed_ranges import check_rows, hynix_ranges
        rows = hynix_ranges(image, result)
        check_rows(dict(container='hynix_eksschep', signed_ranges=rows, size=len(image)))
        self.assertEqual(rows[0]['signature_offset'], len(image)-272-812)
        self.assertEqual(rows[0]['offset'], result['header_offsets'][1])

    def test_bad_group_and_malformed_suffix_are_rejected(self):
        image,_=fixture(); tail=len(image)-272; trailer=tail-816
        for off in (2*48+48, trailer, trailer+4, trailer+260, trailer+524, tail+4, tail+260, tail+268):
            with self.subTest(offset=off):
                b=image[:];b[off]^=1
                with self.assertRaises(ValueError):hynix_sections(b)
        for b in (image+b'A',image[:-1],image[:-272]):
            with self.assertRaises(ValueError):hynix_sections(b)


class PaddingEvidenceTests(unittest.TestCase):
    def test_selects_reference_without_fixed_tag_or_file_digest(self):
        from atlas_re.containers.hynix_layout import _padding_evidence
        ref = b''.join(bytes([i])*16 for i in range(32))
        data = bytearray()
        rows = []
        for seq, pad in enumerate((16, 48, 96)):
            # Three sectors per section: common reference, distinct sector,
            # and partly filled final sector. Most frequent tag > fixture size.
            off = len(data)
            last = bytes([80+seq])*(512-pad)+ref[-pad:]
            data += bytes(48)+ref+bytes([40+seq])*512+last+struct.pack('<3I',65001,210+seq,310+seq)
            rows.append(dict(offset=off,size=len(data)-off,data_offset=off+48,tags_offset=len(data)-12,
                             sector_count=3,tag_max=65001,padding_bytes=pad))
        ok = _padding_evidence(data, rows)
        self.assertEqual((ok['common_sector_tag_hex'],ok['common_sector_copies'],ok['matched_padding_blocks_16b']),
                         ('0xfde9',3,10))
        for offset in (rows[0]['data_offset'], rows[0]['tags_offset']-1):
            corrupted = data[:]; corrupted[offset] ^= 1
            self.assertEqual(_padding_evidence(corrupted,rows), {})
        for r in rows:
            data[r['data_offset']:r['data_offset']+512] = bytes(512)
            pad=r['padding_bytes'];data[r['tags_offset']-pad:r['tags_offset']] = bytes(pad)
        self.assertEqual(_padding_evidence(data,rows),{})  # rotated control matches
