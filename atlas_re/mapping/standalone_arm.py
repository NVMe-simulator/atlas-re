"""Identify isolated ARM banks without trusting an enclosing transport or file name."""
import re
import struct
from collections import defaultdict
from pathlib import Path

from .arm_vectors import arm_candidate, literal_vectors, thumb_callees, thumb_entry, word_at
from ..containers.archives import MEMBER_FAMILY
from .callbacks import arm_calls
from ..decoders import hiur, maxio, micron, micron_program, nvm, pm9b1, smi, smi_dram, smi_ech, smi_extension
from ..decoders import micron_overlay, smi_service
from ..decoders.micron_service import service
from . import smi_soft
from .maxio_vectors import exception_stubs, irq_pair
from ..containers.package_layout import arm_banks, literal_vector_bank
from .smi_dispatch import initial_slot, sparse_slot
from .smi_pages import isolated_page, local_page
from .smi_overlay import _boot, _resident


_RESET = re.compile(rb'...\xeb\xd1\xf0\x21\xe3....\xd2\xf0\x21\xe3', re.S)
_AUX = struct.pack('<3I', 0xe321f0df, 0xe59fd004, 0xe59fa004)
_MASKS = bytes(1 << n for n in range(8)) + struct.pack('<16H', *(1 << n for n in range(16)))
_LOW_BITS = struct.pack('<8I', *((1 << n)-1 for n in range(8)))


def _mask_bank(data):
    """Place a branch-only vector bank using absolute references to bit tables."""
    vectors = smi.branch_startup(data)
    if not vectors:
        return None
    table = data.find(_MASKS)
    if table < 0 or table % 4 or data.find(_MASKS, table+1) >= 0:
        return None
    # Each instruction loads a literal, then uses it as the base of an
    # indexed LDRB. A second table can be accessed by LDR ..., [r, i, LSL #2].
    # Two distinct lookup sites must agree, independent of the vector offsets.
    byte_loads, word_loads = set(), set()
    extra = data[table+48:table+80] == _LOW_BITS
    for at in range(0, len(data)-19, 4):
        w = word_at(data, at)
        if w & 0xffff0000 != 0xe59f0000 or w & 3:
            continue
        reg = (w >> 12) & 15
        literal = at+8+(w & 4095)
        if reg > 12 or literal > len(data)-4:
            continue
        target = word_at(data, literal)
        if target != table and not (extra and target == table+48):
            continue
        for site in range(at+4, at+20, 4):
            op = word_at(data, site)
            if op & 0xffff0ff0 == (0xe7d00000 | reg << 16) and target == table:
                byte_loads.add(site)
            if op & 0xffff0ff0 == (0xe7900100 | reg << 16) and target == table+48:
                word_loads.add(site)
            if op >> 24 in (0xea, 0xeb) or (op >> 12) & 15 == reg:
                break
    if not byte_loads or len(byte_loads | word_loads) < 2:
        return None
    calls = arm_calls(data)
    if len(calls) < 12:
        return None
    entries = dict.fromkeys([0, *vectors, *sorted(calls)[:64]], False)
    return arm_candidate(0, entries, calls,
                         'A32 branch vectors, IRQ returns, indexed bit masks at literal addresses and local calls')


def _split_reset(data):
    """Place the reset bank using only pointers that target local instructions."""
    if data[:32] != bytes.fromhex('18f09fe5') * 8:
        return None
    reset, *handlers = struct.unpack_from('<8I', data, 32)
    if (reset % 4 or not 64 <= reset <= len(data)-24 or len(set(handlers)) != 7
            or any(t % 4 for t in handlers)
            or struct.unpack_from('<6I', data, reset) != (
                0xee110f10, 0xe3c00005, 0xe3c00a01, 0xf57ff04f, 0xee010f10, 0xf57ff06f)):
        return None
    if any(t < len(data) for t in handlers[:5]):
        # A complete local table can be checked without any siblings. Five
        # exception stubs set distinct bits before joining the same handler.
        if (min(handlers) >= 64 and exception_stubs(data, 0, handlers) is not None
                and irq_pair(data, 0, handlers[-2:])
                and (candidate := literal_vector_bank(data, 0))):
            candidate['reason'] = 'Local A32 SCTLR reset, five converging exception stubs, IRQ pair and callbacks'
            return candidate
        return None
    if any(t < len(data) for t in handlers[-2:]):
        # Five exception slots point into a peer, while IRQ and FIQ can be
        # proved from this file alone. Keep the external addresses unplaced.
        if (min(handlers[-2:]) < 64 or handlers[:5] != [handlers[0]+i*8 for i in range(5)]
                or not (irqs := irq_pair(data, 0, handlers[-2:]))):
            return None
        entries = dict.fromkeys([0, reset, *irqs], False)
        return arm_candidate(0, entries, [reset, *handlers[-2:]],
                             'A32 SCTLR reset, five external slots and paired local IRQ saves, calls and returns')
    # Require local Thumb veneers independently of the A32 reset literal:
    # STR LR,[SP,#-4]! / SUB SP,#12 ... ADD SP,#12 / LDR PC,[SP],#4.
    targets = {ptr-1 for ptr in smi._veneers(data, len(data)) if ptr & 1 and
               64 <= ptr-1 <= len(data)-24 and data[ptr-1:ptr+5] == bytes.fromhex('4df804ed83b0')
               and bytes.fromhex('03b05df804fb') in data[ptr+15:ptr+31]}
    if len(targets) < 3:
        return None
    entries = dict.fromkeys([0, reset], False)
    entries.update(dict.fromkeys(sorted(targets)[:64], True))
    return arm_candidate(0, entries, targets | {reset},
                         'Local A32 SCTLR reset, external vector literals and local Thumb veneers with matched returns')


def _literal_candidates(data):
    """Derive a base from an absolute reset pointer and the matching startup sequence."""
    reserved = word_at(data, 20)
    if reserved == 0xeafffffe:
        starts = [60]
    elif reserved == 0xe320f000:
        starts = [m.start() for m in _RESET.finditer(data, 60) if m.start() % 4 == 0]
    else:
        return
    for start in starts:
        base = (word_at(data, 32) & ~1) - start
        if base < 0 or base % 4096:
            continue
        candidate = literal_vectors(data, base, reserved)
        if candidate and (reserved == 0xeafffffe or len(nvm._pointers(data, data, base)) >= 3):
            yield candidate


def reset_bank(data):
    """Use only signatures whose independent address and code checks survive separation."""
    if not 96 <= len(data) <= 2 << 20:
        return None
    first = word_at(data, 0)
    if first in (0xe59ff018, 0xe59ff01c):
        if not len(data) % 4 and (candidate := hiur._core(data)):
            return candidate
        if first == 0xe59ff018:
            if candidate := _split_reset(data):
                return candidate
            candidates = list(_literal_candidates(data))
            if len(candidates) == 1:
                return candidates[0]
    if first == 0xe59ff000 and not len(data) % 4 and word_at(data, 4) == 0x12345678:
        start = data.find(_AUX, 32)
        base = word_at(data, 8) - start
        if start >= 32 and 0 <= base <= 2**32-len(data) and not base % 4096:
            return hiur._auxiliary(data, base)
    if first == 0xe51ff004:
        base = word_at(data, 4) - 8
        if base >= 0 and not base % 4 and base+len(data) <= 2**32:
            if candidate := nvm._loader(data, base):
                return dict(candidate, code_scope='boot_loader')
    if first == 0xe59ff098:
        return _resident(data, allow_literal_prefix=True)
    if first >> 24 == 0xea:
        return _boot(data, table_end=len(data)) or _mask_bank(data)
    if first == 0x4c12b510:
        return hiur.erom_body(data)
    return (micron._thumb_slot(data) or micron_program.compact(data) or service(data) or smi_soft.library(data)
            or pm9b1.standalone_loader(data) or initial_slot(data) or sparse_slot(data) or local_page(data)
            or isolated_page(data))


def vector_bank(data):
    """A raw file has no next-bank stride. Require an IRQ mirror and local Thumb calls."""
    if not 4096 <= len(data) <= 1 << 20 or len(data) % 4 or data[3] != 0xea:
        return None
    banks = arm_banks(data, standalone=True)
    if not banks:
        return None
    _, _, candidate = banks[0]
    base = candidate['base']
    links = {va for va in candidate['pointer_targets'] if thumb_entry(data, va-base)}
    if len(links) < 3 or max(links)-base < len(data)//3:
        return None
    # In isolation, the independently read Thumb pointers and the IRQ mirror
    # must be accompanied by many local BL destinations which actually save LR.
    if len(thumb_callees(data, base, 32, len(data))) < 16:
        return None
    return candidate


def unplaced_calls(body):
    """Local BL displacements and a run of calls to *another* bank give no load VA."""
    if not 4096 <= len(body) <= 65536 or body[:4] != bytes.fromhex('04f01fe5'):
        return False
    targets = set()
    for pos in range(0, 512, 8):
        instruction, address = struct.unpack_from('<2I', body, pos)
        if instruction != 0xe51ff004 or address % 4 or address >= 0x20000:
            break
        targets.add(address)
    if len(targets) < 12 or any(smi._arm_entry(body, p) for p in targets):
        return False
    return len(arm_calls(body)) >= 12


def required_peer(body):
    if smi_soft.reset_shape(body):
        return 'smi_dispatch'
    if maxio.detached_page(body):
        return 'v001_resident'
    if micron_program.needs_reset(body):
        return 'micron_reset'
    if micron_overlay.needs_resident(body):
        return 'micron_program'
    if unplaced_calls(body):
        return 'a32_branch_vectors'
    if smi_ech.missing_main(body):
        return 'ech_main'
    if smi_dram.needs_boot(body):
        return 'smi_boot_extension'


def _linked(low, high):
    back = {p for p in smi._veneers(high, 512) if smi._arm_entry(low, p)}
    if len(back) < 3 or not smi.branch_startup(low):
        return None
    groups = defaultdict(set)
    for ptr in smi._veneers(low, len(low)):
        base = ptr & ~0xffff
        if base >= len(low) and smi._arm_entry(high, ptr-base):
            groups[base].add(ptr)
    viable = [(base, group) for base, group in groups.items() if len(group) >= 3]
    if len(viable) != 1:
        return None
    base, calls = viable[0]
    return arm_candidate(base, dict.fromkeys(sorted(calls)[:64], False), calls,
                         f'{len(calls)} A32 calls from the vector bank and {len(back)} calls back')


def linked_banks(low, high, layouts=()):
    """Reconstruct the placement proof without relying on stored labels."""
    kind = required_peer(high)
    if kind == 'smi_dispatch':
        return smi_soft.linked_reset(low, high)
    if kind == 'v001_resident':
        return maxio.archived(low, high)
    if kind == 'micron_reset':
        return micron_program.program(low, high)
    if kind == 'micron_program' and len(layouts) == 1:
        return micron_overlay.linked(low, high, layouts[0])
    if kind == 'a32_branch_vectors':
        return _linked(low, high)
    if kind == 'ech_main':
        return smi_ech.linked_high(low, high)
    if kind == 'smi_boot_extension':
        return smi_extension.linked_dram(low, high)
    if kind is None:
        if micron_program.interworking_header(high) and len(layouts) == 1 and micron_program.needs_reset(low):
            return micron_program.interworking(high, low, require_peer=True)
        return (smi_service.linked(low, high)
                or maxio.archived_vectors(low, high) or maxio.archived_vectors(high, low, reset=True)
                or maxio.archived_service(low, high))


def _assign_peer(rec, other, candidate):
    candidate['reason'] += ' (peer '+other['id']+')'
    rec['analysis'] = dict(format='raw', candidates=[candidate], load_status='unconfirmed')
    rec['transport_metadata'] = dict(address_peer=other['id'], address_peer_sha256=other['sha256'])
    if candidate.get('code_scope'):
        rec['transport_metadata']['code_scope'] = candidate['code_scope']


def _pages(group, pages, resolve, minimum, maximum=256 << 10):
    residents = [r for r in group if minimum <= r['size'] <= maximum and
                 any(c.get('language') == 'ARM:LE:32:v7' for c in (r['analysis'] or {}).get('candidates', []))]
    if not pages or not residents or len(pages)*len(residents) > 256:
        return
    for rec in pages:
        body = Path(rec['path']).read_bytes()
        matches = [(r, c) for r in residents
                   if r != rec and (c := resolve(Path(r['path']).read_bytes(), body))]
        existing = (rec['analysis'] or {}).get('candidates', ())
        if existing and (len(existing) != 1 or len(matches) != 1
                         or matches[0][1]['base'] != existing[0]['base']):
            continue
        if len({c['base'] for _, c in matches}) == 1:
            other, candidate = max(matches, key=lambda pair: pair[1]['anchors'])
            _assign_peer(rec, other, candidate)


def _paired_vectors(group):
    """Use exact exception stubs in preference to generic literal seeds at the same origin."""
    boots, residents = [], []
    for r in group:
        candidates = (r['analysis'] or {}).get('candidates', ())
        if (len(candidates) != 1 or candidates[0]['language'] != 'ARM:LE:32:v7'
                or not 64 <= r['size'] <= 256 << 10 or r.get('transport_metadata')):
            continue
        if candidates[0]['base'] == 0:
            if r.get('header_hex', '').startswith('18f09fe5' * 8):
                boots.append(r)
        else:
            residents.append(r)
    if not boots or not residents or len(boots)*len(residents) > 256:
        return
    pairs = []
    for boot in boots:
        reset = Path(boot['path']).read_bytes()
        for resident in residents:
            candidate = maxio.archived_vectors(reset, Path(resident['path']).read_bytes())
            if candidate and candidate['base'] == resident['analysis']['candidates'][0]['base']:
                pairs.append((boot, resident, candidate))
    confirmed = []
    for boot, resident, candidate in pairs:
        if sum(a is boot or b is resident for a, b, _ in pairs) == 1:
            _assign_peer(resident, boot, candidate)
            reset = maxio.archived_vectors(Path(boot['path']).read_bytes(), Path(resident['path']).read_bytes(),
                                           reset=True)
            _assign_peer(boot, resident, reset)
            confirmed.append(resident)

    # Only use a resident with a unique, independently matched exception
    # table. Keep the existing map unless exactly one such peer qualifies.
    others = [r for r in residents if r not in confirmed and r['size'] > maxio.PAGE and r['size'] % 4096 == 0]
    if not confirmed or len(others)*len(confirmed) > 256:
        return
    for rec in others:
        body = Path(rec['path']).read_bytes()
        matches = [(r, c) for r in confirmed if (c := maxio.archived_service(Path(r['path']).read_bytes(), body))]
        if len(matches) == 1 and matches[0][1]['base'] == rec['analysis']['candidates'][0]['base']:
            _assign_peer(rec, *matches[0])


def _micron_overlays(group, overlays):
    # A tag-2 resident can itself need the tag-1 reset bank. Resolve that
    # placement first, then check the callback tables in both peer banks.
    overlays.extend(r for r in group if not r.get('transport_metadata')
                    and micron_program.interworking_header(bytes.fromhex(r.get('header_hex', '')))
                    and len((r.get('analysis') or {}).get('candidates', ())) == 1)
    if not overlays:
        return
    residents = [(r, r['analysis']['candidates']) for r in group
                 if r['size'] <= 2 << 20 and r.get('analysis') and r['analysis'].get('candidates')
                 and r['analysis']['candidates'][0].get('language') == 'ARM:LE:32:v7'
                 and len(r['analysis']['candidates'][0].get('regions', ())) >= 2]
    if len(residents)*len(overlays) > 256:
        return
    for rec in overlays:
        body = Path(rec['path']).read_bytes()
        matches = [(r, c) for r, layouts in residents if r is not rec
                   and (c := linked_banks(Path(r['path']).read_bytes(), body, layouts))]
        previous = (rec.get('analysis') or {}).get('candidates', ())
        if len(matches) == 1 and (not previous or previous[0]['base'] == matches[0][1]['base']):
            _assign_peer(rec, *matches[0])


def _archived_pairs(group, far):
    local = [r for r in group if 1024 <= r['size'] <= 0x20000 and
             (r.get('transport_metadata', {}).get('raw_format') == 'smi_boot_extension' or
              any(c.get('base') == 0 and c.get('language') == 'ARM:LE:32:v7'
                  for c in (r['analysis'] or {}).get('candidates', [])))]
    if not local:
        return
    # An isolated program may already have a relocation from two tables.
    # An agreeing reset bank supplies the actual entry. Never replace a
    # competing layout with a guess based on a companion file.
    for rec in group:
        choices = (rec.get('analysis') or {}).get('candidates', ())
        if (len(choices) == 1 and not rec.get('transport_metadata')
                and 2 <= len(choices[0].get('regions', ())) <= 3 and rec['size'] <= 2 << 20
                and choices[0].get('language') == 'ARM:LE:32:v7'
                and micron_program.needs_reset(Path(rec['path']).read_bytes())):
            far.append(rec)
    if len(local)*len(far) > 256:
        return
    pairs = []
    for rec in far:
        high = Path(rec['path']).read_bytes()
        for other in local:
            candidate = linked_banks(Path(other['path']).read_bytes(), high)
            previous = (rec.get('analysis') or {}).get('candidates', ())
            if candidate and (not previous or previous[0].get('regions') == candidate.get('regions')):
                pairs.append((rec, other, candidate))
    for rec, other, candidate in pairs:
        if sum(a is rec or b is other for a, b, _ in pairs) != 1:
            continue
        _assign_peer(rec, other, candidate)


def pair_archived_banks(records):
    """Only join siblings in a single archive. No ordering, file names or model hints."""
    groups = defaultdict(list)
    for rec in records:
        if (rec['method'] in MEMBER_FAMILY and rec['role'] == 'unknown'
                and not rec['children'] and not rec.get('container')):
            groups[rec['parent']].append(rec)
    for group in groups.values():
        _paired_vectors(group)
        slots = [r for r in group if r['size'] == 0x8000
                 and r.get('transport_metadata', {}).get('raw_format') == 'smi_service']
        _pages(group, slots, smi_service.linked, 0x10000, 0x200000)
        far = [r for r in group if r.get('transport_metadata', {}).get('required_peer')]
        for kind, resolve, minimum in (('v001_resident', maxio.archived, 1 << 16),
                                       ('smi_dispatch', smi_soft.linked_reset, 4096)):
            pages = [r for r in far if r['transport_metadata']['required_peer'] == kind]
            if kind == 'v001_resident':
                # An internal callback table may already give the page VA. Check
                # the reciprocal calls too, so the Ghidra probe sees the resident.
                pages.extend(r for r in group if r['size'] == maxio.PAGE and r['analysis']
                             and not r.get('transport_metadata')
                             and maxio.detached_page(Path(r['path']).read_bytes()))
            far = [r for r in far if r['transport_metadata']['required_peer'] != kind]
            _pages(group, pages, resolve, minimum)
        overlays = [r for r in far if r['transport_metadata']['required_peer'] == 'micron_program']
        far = [r for r in far if r['transport_metadata']['required_peer'] != 'micron_program']
        _archived_pairs(group, far)
        _micron_overlays(group, overlays)
