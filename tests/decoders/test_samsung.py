"""Samsung container recognition, image directories and mapped banks."""
import struct
import unittest

from atlas_re.decoders.cxm830 import bank_map as map_cxm830
from atlas_re.decoders.cxm830 import normalize_member
from atlas_re.decoders.exm850 import bank_map as map_exm850
from atlas_re.decoders.exm850 import directory, known_members


class Cxm830Tests(unittest.TestCase):
    def test_not_selected_by_suffix_or_size(self):
        self.assertIsNone(normalize_member(b''))
        self.assertIsNone(normalize_member(bytes(524288)))
        self.assertIsNone(normalize_member(bytes.fromhex('1d10102a') + bytes(524284)))

    def test_bank_requires_absolute_string_users_and_thumb_branch(self):
        x = bytearray(0x2000)
        struct.pack_into('<7I',x,0,0xea000022,*([0xea000011]*4),0xeafffffe,0xea000010)
        struct.pack_into('<II',x,0x264,0xe59f0060,0xe12fff10)
        struct.pack_into('<I',x,0x2cc,0x441)
        x[0x440:0x444] = bytes.fromhex('00f030f8')
        for i, name in enumerate((b'Handle_CpuInt', b'Handle_WDInt', b'Handle_ParErrInt')):
            p=0xa00+i*32; x[p:p+len(name)]=name
            struct.pack_into('<I', x, 0x800+i*4, p)
        for i in range(3):
            struct.pack_into('<I',x,0x910+4*i,0x501+16*i)
            x[0x500+16*i:0x502+16*i]=b'\x10\xb5'
        self.assertEqual(map_cxm830(x)['base'],0)
        broken=bytearray(x);broken[0x800:0x80c]=bytes(12)
        self.assertIsNone(map_cxm830(broken))
        x[0x2cc] ^= 1
        self.assertIsNone(map_cxm830(x))


class ExmDirectoryTests(unittest.TestCase):
    def test_only_exact_outer_and_six_inners(self):
        rows = list(known_members().values())
        self.assertEqual(len(rows),7)
        self.assertEqual(sum(r['out'].endswith('.zip') for r in rows),1)
        self.assertIsNone(directory(bytes(1048576)))
        self.assertIsNone(map_exm850(bytes(1024),0))

    def test_meta_checks_all_extents_including_last(self):
        x=bytearray(1048576);x[0x2000:0x2028]=b'FW_IMAGE_META_SIGNATURE_________EXM04B6Q'
        for i in range(7):
            struct.pack_into('<5I',x,0x2040+20*i,0x2000000+i*0x4000,32,1,i+1,1)
        self.assertEqual([r['offset'] for r in directory(x)],[0x4000*i for i in range(1,8)])
        for field,value in ((0,0),(1,33),(2,0),(3,1),(3,64),(4,2)):
            y=bytearray(x);struct.pack_into('<I',y,0x2040+20*6+4*field,value)
            with self.subTest(field=field,value=value), self.assertRaises(ValueError):directory(y)

    def test_mex_rejects_bad_owner_and_noncontiguous_extents(self):
        x=bytearray(1048576);x[:16]=b'SAMSUNG_SSD_BIN\0';x[20:28]=b'EXM04B6Q'
        for o,v in ((60,512),(64,len(x)),(76,4)):struct.pack_into('<I',x,o,v)
        for i in range(4):struct.pack_into('<5I',x,0x100+20*i,1,i,i*512,512,0x800000+i*512)
        self.assertEqual(len(directory(x)),4)
        for o in (0x100,0x104,0x108,0x10c):
            y=bytearray(x);y[o]^=1
            with self.subTest(offset=o), self.assertRaises(ValueError):directory(y)
