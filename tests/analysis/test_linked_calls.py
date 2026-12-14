"""Cross-bank links have to survive Ghidra and a second decoding of archived bytes."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from atlas_re.ghidra_worker import full_probe_block
from atlas_re.analysis.linked_calls import archived_peers, direct_calls, final_calls, peer_module, verify_peer
from atlas_re.mapping.load_map import region
from mapping.test_smi_overlay import thumb_call

LANG = 'ARM:LE:32:v7'
BASE = 0x18000
EDGES = [(4*i, BASE + 4*i, 0x1000 + 8*i) for i in range(3)]


def program(thumb=True):
    api = Mock()
    api.toAddr.side_effect = lambda x: int(x, 16)
    p = api.getCurrentProgram.return_value
    p.getProgramContext.return_value.getValue.return_value.intValue.return_value = int(thumb)
    ins = p.getListing.return_value.getInstructionAt.return_value
    ins.getLength.return_value = 4
    ins.getFlowType.return_value.isComputed.return_value = False
    ins.getMnemonicString.return_value = 'bl'
    func = p.getFunctionManager.return_value.getFunctionAt.return_value
    func.isExternal.return_value = False
    func.getBody.return_value.getNumAddresses.return_value = 6
    return api, ins, func


def address(n):
    addr = Mock()
    addr.getOffset.return_value = n
    return addr


def programs():
    source, call, _ = program()
    dest, _, function = program()
    targets = {site:address(target) for _, site, target in EDGES}

    def instruction(site):
        call.getAddress.return_value = site
        call.getFlows.return_value = [targets[site]]
        return call

    source.getCurrentProgram().getListing().getInstructionAt.side_effect = instruction
    return source, dest, call, function


class PeerTests(unittest.TestCase):
    def setUp(self):
        self.layout = dict(language=LANG, load_status='inferred', base=0x1000, regions=[region(0, 80, 0x1000)])
        self.page = dict(isa='ARM', language=LANG, endian='little', base=BASE, regions=[region(0, 16384, BASE)],
                         pointer_targets=[0x10, 0x14, 0x18], linked_bank=dict(base=0x1000, sha256='a'*64))

    def test_full_probe_needs_a_small_backed_block_with_local_targets(self):
        self.assertTrue(full_probe_block(self.page))
        for change in [dict(isa='RISC-V'), dict(pointer_targets=[1, 2, 2]),
                       dict(regions=[region(0, 16388, BASE)]), dict(regions=[dict(self.page['regions'][0], memory_size=16385)])]:
            self.assertFalse(full_probe_block(self.page | change))

    def test_only_one_previously_confirmed_bank_with_same_owner(self):
        member = dict(id='m003', parent='m002')
        dest = dict(id='m001', parent='m000', sha256='a'*64)
        triage = dict(artifacts=[dict(id='m000', container='zip'), dest, dict(id='m002', parent='m000'), member])
        selected = {'m001': self.layout}
        self.assertEqual(peer_module(triage, selected, member, self.page), 'm001')
        self.assertIsNone(peer_module(triage, selected, member, self.page | dict(override=True)))
        for change in [dict(language='ARM:BE:32:v7'), dict(load_status='user_override'),
                       dict(linked_bank=self.page['linked_bank']), dict(base=0), dict(regions=self.page['regions'])]:
            self.assertIsNone(peer_module(triage, {'m001': self.layout | change}, member, self.page))
        triage['artifacts'].append(dict(dest, id='m004'))
        selected['m004'] = self.layout
        self.assertIsNone(peer_module(triage, selected, member, self.page))
        triage['artifacts'][0]['container'] = 'unknown'
        self.assertIsNone(peer_module(triage, {'m001': self.layout}, member, self.page))

    def test_reject_wrong_mode_computed_wrong_target_and_missing_body(self):
        source, peer, ins, func = programs()
        links = lambda: direct_calls(source, peer, self.layout, EDGES)
        self.assertEqual(links(), EDGES)
        self.assertFalse(direct_calls(source, peer, self.layout, EDGES[:2]*4))
        self.assertFalse(direct_calls(source, peer, self.layout, EDGES[:2]+[(8, BASE+8, 0x1020)]))
        ins.getFlowType.return_value.isComputed.return_value = True
        self.assertFalse(links())
        ins.getFlowType.return_value.isComputed.return_value = False
        ins.getMnemonicString.return_value = 'BLX'
        self.assertFalse(links())
        peer.getCurrentProgram().getProgramContext().getValue.return_value.intValue.return_value = 0
        self.assertEqual(links(), EDGES)
        func.getBody.return_value.getNumAddresses.return_value = 2
        self.assertFalse(links())
        func.getBody.return_value.getNumAddresses.return_value = 6
        peer.getCurrentProgram().getProgramContext().getValue.return_value = None
        self.assertFalse(links())

    def archive(self, root):
        (root/'catalog').mkdir()
        (root/'evidence').mkdir()
        source, peer, _, _ = programs()
        calls = final_calls(source, peer, self.layout, [(s, t) for _, s, t in EDGES])
        maps = {'m003':dict(self.page, peer=dict(module='m001', calls=calls)), 'm001':self.layout}
        evidence = {}
        body = ['// source']
        for _, pc, target in EDGES:
            body.append(f'{pc:#x}: {thumb_call(pc, target).hex()}  bl {target:#x}')
            name = f'm001_fn_{target:x}.asm'
            (root/'evidence'/name).write_text(f'// peer\n{target:#x}: 10b5  push {{r4,lr}}\n')
            evidence[name] = dict(module='m001', address=hex(target), directory='evidence')
        name = f'm003_fn_{BASE:x}.asm'
        (root/'catalog'/name).write_text('\n'.join(body))
        evidence[name] = dict(module='m003', address=hex(BASE), directory='catalog')
        return dict(modules={m:dict(load_status='inferred') for m in maps}, load_map=maps, evidence=evidence)

    def test_short_thunk_requires_distinct_confirmed_destinations(self):
        source, peer, _, func = programs()
        func.getBody.return_value.getNumAddresses.return_value = 2
        func.isThunk.return_value = True
        impl = func.getThunkedFunction.return_value
        impl.isExternal.return_value = impl.isThunk.return_value = False
        impl.getBody.return_value.getNumAddresses.return_value = 10
        listing = peer.getCurrentProgram().getListing()
        thunk = Mock()
        thunk.getLength.return_value = 2
        thunk.getMnemonicString.return_value = 'b'
        aligned = {pc: address(pc+6) for _, _, pc in EDGES}

        def find(pos):
            if isinstance(pos, int):
                impl.getEntryPoint.return_value = aligned[pos]
                thunk.getFlows.return_value = [aligned[pos]]
            return thunk

        listing.getInstructionAt.side_effect = find
        calls = final_calls(source, peer, self.layout, [(s, t) for _, s, t in EDGES])
        self.assertEqual([c['thunk_target'] for c in calls], [0x1006, 0x100e, 0x1016])
        impl.isThunk.return_value = True
        self.assertFalse(direct_calls(source, peer, self.layout, EDGES))
        impl.isThunk.return_value = False
        aligned[0x1008] = aligned[0x1000]
        self.assertFalse(direct_calls(source, peer, self.layout, EDGES))

    def test_archive_checks_branch_bytes_and_the_third_listing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            doc = self.archive(root)
            calls = doc['load_map']['m003']['peer']['calls']
            calls[0]['thunk_target'] = 0x1006
            verify_peer(doc, 'm003')
            thunk = root/'evidence/m001_fn_1000.asm'
            thunk.write_text('// thunk\n0x1000: 01e0  b 0x1006\n')
            self.assertFalse(dict(archived_peers(root, doc)))
            name = 'm001_fn_1006.asm'
            doc['evidence'][name] = dict(module='m001', address='0x1006', directory='catalog')
            (root/'catalog'/name).write_text('// callee\n0x1006: 0fb4  push {r0,r1,r2,r3}\n')
            row = dict(archived_peers(root, doc))['m003']['calls'][0]
            self.assertEqual(row['thunk_target_asm'], 'catalog/'+name+'#L2')
            from atlas_re.dossier.catalog import store_catalog
            (root/'provenance.json').write_text('{}')
            store_catalog(root)
            self.assertFalse((root/'catalog'/name).exists())
            self.assertEqual(dict(archived_peers(root, doc))['m003']['calls'][0], row)
            thunk.write_text('// thunk\n0x1000: 02e0  b 0x1006\n')
            with self.assertRaisesRegex(ValueError, 'peer thunk'):
                list(archived_peers(root, doc))
            calls[0]['thunk_target'] = calls[1]['target']
            with self.assertRaisesRegex(ValueError, 'insufficient'):
                verify_peer(doc, 'm003')
            calls[0]['thunk_target'] = 0x1000
            with self.assertRaisesRegex(ValueError, 'invalid Thumb'):
                verify_peer(doc, 'm003')

    def test_archive_requires_two_listings_and_matching_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            doc = self.archive(root)
            verify_peer(doc, 'm003')
            links = dict(archived_peers(root, doc))
            third = links['m003']['calls'][2]
            self.assertEqual(third['source_asm'], 'catalog/m003_fn_18000.asm#L4')
            self.assertEqual(third['target_asm'], 'evidence/m001_fn_1010.asm#L2')
            self.assertEqual(third['caller'], BASE)
            path = root / 'evidence/m001_fn_1010.asm'
            raw = path.read_text()
            path.write_text(raw.replace('10b5', '00f0'))
            with self.assertRaisesRegex(ValueError, 'destination instruction'):
                list(archived_peers(root, doc))
            path.write_text(raw)
            target = doc['evidence'].pop('m001_fn_1010.asm')
            self.assertFalse(list(archived_peers(root, doc)))
            doc['evidence']['m001_fn_1010.asm'] = target
            calls = doc['load_map']['m003']['peer']['calls']
            calls[2]['mode'] = 'arm'
            with self.assertRaisesRegex(ValueError, 'archived bytes'):
                list(archived_peers(root, doc))
            calls[2]['target'] = 0x1080
            with self.assertRaisesRegex(ValueError, 'cross-bank'):
                verify_peer(doc, 'm003')
            doc['load_map']['m001']['peer'] = {'module':'m003', 'calls':calls}
            with self.assertRaisesRegex(ValueError, 'peer bank'):
                verify_peer(doc, 'm003')
