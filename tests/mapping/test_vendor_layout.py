import hashlib
from pathlib import Path
import struct
import tempfile
import unittest

from atlas_re.containers.package_layout import archive_kind, arm_banks, digest_directory, literal_vector_bank, mas_directory, vendor_envelope
from atlas_re.triage import Extractor
from atlas_re.common import write_json
from atlas_re.dossier.handoff import simulator_index
from atlas_re.dossier.render import render
from atlas_re.validator import validate
from atlas_re.workflow.loader import inspect
from support import elf, export_for, sample


class VendorLayoutTests(unittest.TestCase):
    def test_digest_requires_all_rows_and_allows_exact_alias_only(self):
        data = bytearray(4096); data[244:256] = b'SM123456HEAD'
        def row(at, tag, off, size):
            struct.pack_into('<4I48s',data,at,tag,off,size,0,hashlib.sha384(data[off:off+size]).digest())
        row(256, 1, 2048, 1024); row(320, 2, 2048, 1024)
        self.assertEqual(len(digest_directory(data)),2)
        data[2111] = 1
        with self.assertRaisesRegex(ValueError,'SHA384'): digest_directory(data)
        data[2111] = 0; row(320, 3, 2500, 100)
        with self.assertRaisesRegex(ValueError,'overlap'): digest_directory(data)

    def test_transport_directory_and_corruption(self):
        data = bytearray(4096+2*16384); data[:16]=b'MAS09_FWTAG_V001'
        struct.pack_into('<H',data,18,2);struct.pack_into('<I',data,0x420,2)
        for i in range(2):
            struct.pack_into('<HHIII',data,0x70+16*i,i,i,16384,0,4096+16384*i)
            struct.pack_into('<II',data,0x430+8*i,0,16384)
        self.assertEqual([r['offset'] for r in mas_directory(data)],[4096,20480])
        for at in (0x430,0x420,0x8c,0x82):
            bad=bytearray(data);bad[at]^=1
            with self.subTest(at=at),self.assertRaises(ValueError):mas_directory(bad)
        with self.assertRaises(ValueError):mas_directory(data[:-1])

    def test_literal_vectors_need_corroborating_pointers(self):
        data=bytearray(4096);data[:32]=bytes.fromhex('18f09fe5')*8
        struct.pack_into('<8I',data,32,128,160,192,224,256,288,320,352)
        self.assertIsNone(literal_vector_bank(data,0))
        # Vector literals pointing to real prologues are not independent pointers.
        for a in (128,160,192):data[a:a+4]=bytes.fromhex('10402de9')
        self.assertIsNone(literal_vector_bank(data,0))
        for i in (0,1,2):
            struct.pack_into('<I',data,512+4*i,769+i*16);data[768+16*i:770+16*i]=b'\x10\xb5'
        bank=literal_vector_bank(data,0x2000000)
        self.assertEqual(bank['base'],0);self.assertTrue(bank['seed_modes']['768'])
        self.assertFalse(arm_banks(data));self.assertIsNone(archive_kind(data))

    def test_envelopes_do_not_decode_payloads_as_instructions(self):
        self.assertIsNone(vendor_envelope(b'FLUF Format 002\nrest'))
        for head in (b'MSCFxxx',b'MAS09_FWTAG_'):
            self.assertIsNone(archive_kind(head));self.assertIsNone(mas_directory(head))
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);image=root/'input.bin';image.write_bytes(b'FLUF Format 002\nCreated 000\x1a'+bytes(8192))
            triage=Extractor(root/'work',{}).run(image)
            self.assertEqual(triage['status'],'package_format_unresolved');self.assertEqual(triage['modules'],[])
            self.assertEqual(triage['unresolved_packages'],['m000'])

    def test_partial_loader_read_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);w=root/'runs/one';pointer=root/'current';write_json(pointer,{'work':'runs/one'})
            write_json(w/'meta.json',{'phase':'READY','coverage':{'unplaced':[{'module':'m000'}]}})
            write_json(w/'extracted.json',[]);self.assertEqual(inspect(pointer,'artifact_tree',{}),[])
            for name in ('expand_artifact','probe_map'):
                with self.assertRaises(ValueError):inspect(pointer,name,{})

    def test_handoff_keeps_local_observation_not_as_found_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); binary=root/'fw.elf'; binary.write_bytes(elf()); ex=export_for(root,binary)
            unit=sample();unit['status']='not_found';out=root/'out'
            render(out,binary,{},dict(gc=unit),ex,root/'evidence')
            section=next(s for s in simulator_index(out)['sections'] if s['id']=='gc')
            self.assertEqual(section['observed_fragment'],unit['logic'])
            self.assertIsNone(section['logic']); self.assertEqual(section['status'],'not_found')

    def test_handoff_proofs_and_hashes_match_rendered_dossier(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);binary=root/'fw.elf';binary.write_bytes(elf());ex=export_for(root,binary);unit=sample()
            unit['proofs'][0]['claim']='alpha | beta';out=root/'out'
            render(out,binary,{},dict(gc=unit),ex,root/'evidence');index=simulator_index(out)
            section=next(s for s in index['sections'] if s['id']=='gc')
            self.assertEqual(section['proofs'][0]['claim'],'alpha | beta');self.assertEqual(section['logic'],unit['logic'])
            self.assertEqual(section['proofs'][0]['module'],'m000');self.assertEqual(index['coverage']['mapped'],['m000'])
            self.assertTrue(all(not s['logic'] for s in index['sections'] if s!=section))
            write_json(out/'simulator.json',index);self.assertTrue(validate(out,ex)['ok'])
            section['logic']='invented';write_json(out/'simulator.json',index)
            with self.assertRaisesRegex(ValueError,'handoff'):validate(out,ex)
