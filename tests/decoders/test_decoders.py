"""A contributor's toy length-prefixed transport, no OEM firmware required."""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock

from atlas_re.dossier.artifacts import location
from atlas_re.decoders import Bank, Layout, Member, Decoder, Registry, builtins
from atlas_re.triage import Extractor

BODY = b'unit test data'*32
BLOB = len(BODY).to_bytes(4, 'little') + BODY
sha = lambda x: sha256(x).hexdigest()


def unpack(data, member, work):
    if int.from_bytes(data[:4], 'little') != len(data)-4:
        raise ValueError('bad length')
    return data[4:]


def example():
    return Decoder('toy', {sha(BLOB): Member('payload.bin', len(BODY), sha(BODY))}, unpack)


class DecoderTests(unittest.TestCase):
    def extract(self, blob, decoder, **limits):
        with TemporaryDirectory() as tmp:
            path = Path(tmp)/'same.enc'; path.write_bytes(blob)
            tool = Extractor(Path(tmp)/'work', limits, decoders=Registry([decoder]))
            tool.extract(path)
            return tool.records

    def test_exact_input_and_separate_provenance(self):
        root, output = self.extract(BLOB,example())
        self.assertEqual(root['container'],'toy_transport')
        self.assertEqual((output['sha256'],output['parent'],output['method']), (sha(BODY),root['id'],'toy_normalize'))
        self.assertEqual(location(output['method'],0),{'kind':'decoded_payload'})
        decoder=replace(example(),decode=Mock(side_effect=AssertionError('unexpected invocation')))
        self.assertEqual(len(self.extract(BLOB[::-1],decoder)),1)

    def test_fail_closed_on_wrong_output_or_budget(self):
        for decoder in [replace(example(),decode=lambda *_: BODY[::-1]),
                        replace(example(),decode=lambda *_: BODY[:-1]),
                        replace(example(),decode=lambda *_: bytearray(BODY))]:
            root,=self.extract(BLOB,decoder)
            self.assertTrue(root['extraction_issues']); self.assertFalse(root['children'])
        decoder=replace(example(),decode=Mock(side_effect=AssertionError('budget must precede decoder')))
        root,=self.extract(BLOB,decoder,max_total_bytes=len(BLOB)+1)
        self.assertTrue(root['extraction_issues'])

    def test_layout_validated_before_emitting_any_bank(self):
        bad=Layout('toy_slots',(Bank(0,40,'first.bin',None),Bank(32,40,'second.bin',None)))
        root,out=self.extract(BLOB,replace(example(),layout=lambda *_: bad))
        self.assertFalse(out['children']);self.assertTrue(out['extraction_issues'])
        # Valid extents without evidence are not mapped.
        ok=Layout('toy_slots',(Bank(16,32,'first.bin',None),))
        _,out=self.extract(BLOB,replace(example(),layout=lambda *_: ok))
        self.assertEqual(out['unplaced'],[{'offset':0,'size':len(BODY)}])

    def test_reject_ambiguous_dispatch_and_unsafe_names(self):
        for decoders in ([example(),example()],[example(),replace(example(),id='other')],
                         [replace(example(),members={sha(BLOB):Member('../x',3,sha(b'123'))})]):
            with self.assertRaises(ValueError):Registry(decoders)
        self.assertTrue({'cxm830','exm04b6q'} <= {d['id'] for d in builtins().describe() if d['kind']=='pinned'})

    def test_pinned_depth_respects_explicit_limit(self):
        decoder=replace(example(),package_depths={sha(BLOB):7})
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/'input';p.write_bytes(BLOB)
            for opts, expected in (({},7),({'max_depth':1},1)):
                ext=Extractor(Path(tmp)/str(expected), opts, decoders=Registry([decoder]))
                ext.extract(p);self.assertEqual(ext.max_depth,expected)
            p.write_bytes(BLOB[::-1]);ext=Extractor(Path(tmp)/'sibling',{},decoders=Registry([decoder]))
            ext.extract(p);self.assertEqual(ext.max_depth,5)
        with self.assertRaises(ValueError):Registry([replace(decoder, package_depths={sha(BLOB):100})])
