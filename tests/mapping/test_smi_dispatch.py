import struct
import unittest
from atlas_re.mapping.smi_dispatch import dispatch_slot, refine_banks
from mapping.test_smi_overlay import thumb_call


def images():
    body=bytearray(4096); resident=bytearray(4096);base=4096
    resident[0x90:0x94]=bytes.fromhex('00bf7047')
    for i, t in enumerate([0x91]*8+[base+0x101,base+0x201]):
        struct.pack_into('<I',body,4*i,t)
    for off,target in [(0x100,0x400),(0x200,0x500)]:
        resident[target:target+4]=bytes.fromhex('10b510bd')
        body[off:off+8]=b'\x10\xb5'+thumb_call(base+off+2,target)+b'\x10\xbd'
    return body,resident


class DispatchTests(unittest.TestCase):
    def test_default_and_two_cross_slot_targets(self):
        body,resident=images();c=dispatch_slot(body,4096,resident)
        self.assertEqual(c['seeds'],[0x1100,0x1200]);self.assertTrue(c['thumb'])
        self.assertIsNone(dispatch_slot(body,8192,resident))
        self.assertIsNone(dispatch_slot(body,4096,bytes(4096)))
        body[0x202:0x206]=thumb_call(0x1202,0x400)
        self.assertIsNone(dispatch_slot(body,4096,resident))

    def test_unreachable_calls_and_partial_table_do_not_count(self):
        body,resident=images();body[0x102:0x104]=b'\x70\x47'
        self.assertIsNone(dispatch_slot(body,4096,resident))
        body,resident=images();body[28:32]=bytes(4)
        self.assertIsNone(dispatch_slot(body,4096,resident))
        self.assertEqual(refine_banks(body,[]),[])
