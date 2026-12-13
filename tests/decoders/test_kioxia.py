from pathlib import Path
import struct
import tempfile
import unittest

from atlas_re.decoders.kioxia import id_pages, slots
from atlas_re.scan import inspect_source


def five():
    data = bytearray(0x14000)
    data[0x104] = 1
    data[0x203] = 128
    struct.pack_into('<I',data,0x100,2048)
    struct.pack_into('<II',data,0x204,3,65537)
    struct.pack_into('<I',data,0x30c,len(data)-0x30c)
    offsets = (0x360,0x1800,0xf000,0x10000,0x12000)
    sizes = [b-a for a,b in zip(offsets, (*offsets[1:],len(data)))]
    struct.pack_into('<11I',data,0x320,5,*offsets,*sizes)
    struct.pack_into('<5I',data,0x360,sizes[0],1,32,0x1400,0x800800)
    return data


def identifier(v):
    start, count, stride, addresses = (15,11,52,0xe284) if v else (17,9,20,0xe0ec)
    data = bytearray((start+count+(1 if v else 3))*4096)
    data[:4] = b'ID'+bytes([v,0])
    data[0xe020:0xe030] = bytes.fromhex('00776b80562e084a450733b505663b11')
    pos = 0xe2f4 if v else 0xe150
    data[pos:pos+8] = b'TEST0102'
    struct.pack_into('<I',data,0xe2d4 if v else 0xe130,0x50010001)
    struct.pack_into('<H',data,0xe032,len(data)//512-v*8)
    if not v:
        struct.pack_into('<II',data,0xe034,15,2)
    for i in range(count):
        fields = (3000,1096) if i == count-1 else (1024,1024,2020 if v else 2048)
        struct.pack_into(f'<{2+len(fields)}I',data,0xe03c+stride*i,start+i,1,*fields)
        struct.pack_into('<I',data,addresses+4*i,0x100000+i*8192)
        data[(start+i)*4096] = 10+i
    return data


class DirectoryTests(unittest.TestCase):
    def assert_rejects(self, fmt, data, positions):
        self.assertIsNone(fmt(b''))
        for p in positions:
            bad = data.copy()
            bad[p] ^= 1
            with self.subTest(p=p), self.assertRaises(ValueError):
                fmt(bad)
        self.assertRaises(ValueError, fmt, data[:-1])

    def test_kioxia_offsets_and_lengths(self):
        data = five()
        layout = slots(data)
        self.assertEqual(len(layout.banks), 5)
        self.assertEqual(layout.banks[-1].offset,0x12000)
        self.assert_rejects(slots,data,[0x104,0x30c,0x324,0x330,0x344,0x348,0x360,0x390])

    def test_id_variants_and_non_executable_scope(self):
        for v in (0,1):
            data = identifier(v)
            banks = id_pages(data).banks
            self.assertEqual(len(banks), 9+v*2)
            self.assertEqual(banks[2].transport_address,0x104000)
            self.assertEqual(banks[1].offset,0x10000 if v else 0x12000)
            self.assert_rejects(id_pages,data,[2,0xe032,0xe034,0xe03c,0xe040,0xe0ec if not v else 0xe284,-1])
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)/'opaque'
                path.write_bytes(data)
                result = inspect_source(path,{})
                self.assertFalse(result['candidates'])
                self.assertEqual(len(result['targets']), len(banks))
