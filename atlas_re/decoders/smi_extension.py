"""Self-contained SMI Thumb boot extensions preceding or following the main banks.

The load bias must follow from fields inside the extension. Locations in the
update and model names never enter the address calculation.
"""
import re
import struct

from .api import Bank, Format, Framing, Layout
from .smi_boot import _CALLBACK, _literals
from . import smi_dram, smi_service
from ..mapping.arm_vectors import arm_candidate, thumb_links, thumb_push, word_at
from ..mapping.load_map import region

_TAGS = {
    b'SM2263AABTA': b'SM2263AAExtTail\0',
    b'65AABTP0': b'SM2265AAExtTail\0',
    b'67AABTP0': b'SM2267AAExtTail\0',
    b'69AABOOT': b'SM2269STExtTail\0',
    b'08ACBOOT': b'SM2508STExtTail\0',
}


def _triple(data, end, refs):
    # Three separately addressed pieces, with calls in both directions.
    if end < 0x3800:
        return None
    addresses = [word_at(data, pos+12) for pos in (0, 0x1800, 0x3000)]
    base = addresses[0]
    if (base % 4096 or addresses != [base, base+0x1800, base+0x3000]
            or data[11] not in b'1O' or data[16:24] != b'BOOTISP:'
            or data[0x17f0:0x180c] != b'SM2263AABOOTTailSM2263AABTRT'
            or data[0x2ff0:0x300c] != b'SM2263AAISPRetrySM2263BoExt\0'
            or base+0x17e0 not in refs or min(refs[base+0x17e0]) >= 0x180):
        return None
    return base, [(32, 0x17f0), (0x1810, 0x2ff0), (0x3010, end)], [], 'three linked boot descriptors'


def _dual(data, end, refs):
    # The same verifier takes literal pointers to the two piece starts.
    # A separate store references the exact first routine following BTDS.
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
    if (data[0x80:0x90] != b'SM2265AABTDS' + bytes(4)
            or data[0xff0:0x1000] != b'SM2265AABTDSTail' or not thumb_push(data, 0x1000)):
        return None
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True

    def checks(w):
        for pos in refs[w]:
            pair = list(md.disasm(data[pos:pos+8], pos, 2))
            if (len(pair) == 2 and pair[0].op_str.startswith('r0, [pc,') and pair[1].mnemonic == 'bl'):
                target = pair[1].operands[0].imm
                if 0x90 <= target < 0xff0 and thumb_push(data, target):
                    yield target

    candidates = [b for b in refs if b and not b % 4096 and b+0x90 in refs and b+0x1000 in refs
                  and b+0x5d in refs and any(pos >= 0x1000 for pos in refs[b+0x90])
                  and set(checks(b)) & set(checks(b+0x1000))]
    if len(candidates) == 1:
        return candidates[0], [(0x90, 0xff0), (0x1000, end)], [0x1000], 'two BTDS buffers checked by one callee'


def _retry(data, end, refs):
    # Both Thumb callbacks are installed at startup in consecutive words.
    retry = data.find(b'SMISSDRetryTable\0SM2267AADRAM\0')
    tail = data.find(b'SM2267AA_ISPTAG_')
    if not 0x100 < retry < tail < end:
        return None
    bases = [p-retry for p in refs if p > retry and not (p-retry) % 4096 and p+17 in refs
             and p+tail-retry in refs]
    if len(bases) != 1:
        return None
    base = bases[0]
    loaded = {site: ptr for ptr, sites in refs.items() for site in sites if site < 0x180}
    for pos, callback in loaded.items():
        other = loaded.get(pos+6, 0)
        dest = loaded.get(pos+2, 0)
        if (callback == other or not (callback & other & 1) or dest < base+end or dest % 4
                or data[pos+1:pos+12:2] != bytes.fromhex('484960484960')
                or loaded.get(pos+8) != dest+4 or data[pos+4:pos+6] != b'\x08\x60'
                or data[pos+10:pos+12] != b'\x08\x60'):
            continue
        targets = [callback-1-base, other-1-base]
        if all(0x180 <= t < retry-8 and data[t:t+2] == b'\xdf\xf8' and
               data[t+4:t+6] == b'\x01\x78' for t in targets):
            return base, [(0x70, end)], targets, 'three retry data references and paired Thumb callbacks'


def _table(data, end, refs):
    cb = data.find(_CALLBACK)
    if cb < 0x100 or cb % 4 or data.count(_CALLBACK) != 1:
        return None
    if data.startswith(b'08ACBOOT'):
        pos = data.find(b'SM2508AC CIDPAGE\0')
        positions = struct.pack('<12H', *(0x1c4+36*i for i in range(12)))
        if data[pos-56:pos-32] != positions or data[pos-32:pos] != struct.pack('<16H', *(1 << i for i in range(16))):
            return None
        sites = [pos-56, pos, pos+17]
    else:
        pos = data.find(b'SM2269AA')
        if (not re.fullmatch(rb'[0-9]{8}', data[pos+8:pos+16])
                or data[pos+16:pos+24] != bytes.fromhex('0d08070403060100')):
            return None
        sites = [pos-8, pos, pos+16, pos+24]
    if pos < 0x100:
        return None
    bases = [p-1-cb for p, hits in refs.items() if p > cb and not (p-1-cb) % 4096 and min(hits) < 0x500
             and all(p-1-cb+x in refs for x in sites)]
    if len(bases) == 1:
        return bases[0], [(0x70, end)], [cb], 'Thumb callback and absolute boot table references'


def _end(data, start):
    for marker, tail in _TAGS.items():
        if data.startswith(marker, start):
            pos = data.find(tail, start+0x1000, start+0x10000)
            if pos >= 0 and not (pos-start) % 16:
                return pos+len(tail)


def _extension(data):
    if not 0x1000 <= len(data) <= 0x10000 or _end(data, 0) != len(data):
        return None
    end = len(data)-16
    refs = _literals(data, 0, end)
    if data.startswith(b'SM2263AABTA'):
        proof = _triple(data, end, refs)
    elif data.startswith(b'65AABTP0'):
        proof = _dual(data, end, refs)
    elif data.startswith(b'67AABTP0'):
        proof = _retry(data, end, refs)
    else:
        proof = _table(data, end, refs)
    if not proof:
        return None
    base, pieces, extra, reason = proof
    start = pieces[0][0]
    if base+end > 2**32 or not thumb_push(data, start):
        return None
    # Header fields and tags are never entry points. BTDS passes addresses
    # across pieces. Only the three-piece format uses reciprocal calls.
    def piece(va):
        return next((i for i, (a, b) in enumerate(pieces) if a <= va-base <= b-4), None)

    pairs, callees = set(), set()
    for site, target in thumb_links(data, base, start, end):
        a, b = piece(site), piece(target)
        if a is not None and b is not None:
            pairs.add((a, b))
            callees.add(target)
    if len(callees) < 16:
        return None
    if len(pieces) == 3 and not {(0, 1), (1, 0), (1, 2), (2, 1)} <= pairs:
        return None
    if len(pieces) == 2 and any(sum(piece(v) == i for v in callees) < 6 for i in range(2)):
        return None
    callbacks = {base+x for x in extra}
    entries = dict.fromkeys([base+start, *sorted(callbacks), *sorted(callees)[:96]], True)
    candidate = arm_candidate(base+start, entries, callbacks | callees,
                              reason + ', local BL targets with PUSH', thumb=True)
    candidate['regions'] = [region(a, b-a, base+a) for a, b in pieces]
    return Layout('smi_boot_extension', (Bank(0, len(data), 'boot_extension.bin', candidate),),
                  code_scope='boot_loader')


def linked_dram(boot, body):
    if smi_dram.needs_boot(body) and _extension(boot):
        return smi_dram.linked(boot, body)


def _auxiliary(data):
    """A second boot slot with a stored address and Thumb references into the slot."""
    if len(data) != 0x8000 or not data.startswith(b'SM2508_DICE_') or not thumb_push(data, 16):
        return None
    base = word_at(data, 12)
    if not base or base % 2048 or base + len(data) > 2**32:
        return None
    refs = _literals(data, 16, len(data))
    # An early literal points back to the Thumb entry. Other literal
    # loads must independently agree about code and string boundaries.
    if base+17 not in refs or min(refs[base+17]) >= 512:
        return None
    labels = {m.start() for m in re.finditer(rb'[ -~]{8,99}\0', data) if base+m.start() in refs}
    callbacks = {v-1 for v in refs if v & 1 and v > base+16 and thumb_push(data, v-1-base)}
    if len(labels) < 3 or len(callbacks) < 2:
        return None
    calls = {addr for _, addr in thumb_links(data, base, 16, len(data))}
    if len(calls) < 32 or len(callbacks) > 24:
        return None
    entries = dict.fromkeys([base+16, *sorted(callbacks), *sorted(calls)[:96]], True)
    candidate = arm_candidate(base+16, entries, callbacks | calls,
                              'SM2508 auxiliary boot slot, entry literal, local strings, callbacks and BL', thumb=True)
    candidate.update(regions=[region(16, len(data)-16, base+16)], code_scope='boot_loader')
    return candidate


def _companion(data, start, end, stop):
    # The slot following a short, zero-padded boot extension starts on
    # the next sector boundary relative to the start of that extension.
    offset = start + ((end-start+511) & ~511)
    if data.startswith(b'08ACBOOT', start) and offset+0x8000 <= stop and not any(data[end:offset]):
        base = word_at(data, start+0x18)
        bank = data[offset:offset+0x8000]
        if (word_at(bank, 12) == base and word_at(data, start+0x44) == base+len(bank)
                and (candidate := _auxiliary(bank))):
            return Bank(offset, len(bank), 'boot_auxiliary.bin', candidate)
    if (offset+smi_dram.SIZE <= stop and not any(data[end:offset])
            and data.startswith((b'65AABTP0', b'67AABTP0'), start)):
        bank = data[offset:offset+smi_dram.SIZE]
        if candidate := linked_dram(data[start:end], bank):
            return Bank(offset, len(bank), 'dram_init.bin', candidate)


def parse(data):
    if not 0x1000 <= len(data) <= 0x10000+smi_dram.SIZE:
        return None
    if candidate := _auxiliary(data):
        return Layout('smi_boot_auxiliary', (Bank(0, len(data), 'auxiliary.bin', candidate),),
                      code_scope='boot_loader')
    end = _end(data, 0)
    if end == len(data):
        return _extension(data)
    if end and (bank := _companion(data, 0, end, len(data))) and bank.offset+bank.size == len(data):
        boot = Bank(0, end, 'boot_extension.bin', autodetect=True)
        return Layout('smi_boot_pair', (boot, bank), directory=True, code_scope='boot_loader')


def prefix(data, stop):
    """Recognize a complete extension only inside a gap in an established layout."""
    matches = []
    for marker in _TAGS:
        pos = data.find(marker, 0, stop)
        if pos < 0:
            continue
        end = _end(data, pos)
        if end and end <= stop and parse(data[pos:end]):
            matches.append(Bank(pos, end-pos, 'boot_extension.bin', autodetect=True))
    if len(matches) != 1:
        return []
    boot = matches[0]
    if bank := _companion(data, boot.offset, boot.offset+boot.size, stop):
        matches.append(bank)
    return matches


def suffix(data, begin=0):
    """Some revisions place their boot extension after the service slots."""
    banks = [b for b in prefix(data, len(data)) if b.offset >= begin]
    services = smi_service.banks(data, begin)
    if services and (not banks or services[-1].offset+services[-1].size <= banks[0].offset):
        banks = services + banks
    return banks


def gap(data, section):
    if section.method != 'untested_span':
        return None
    banks = suffix(data)
    if banks and banks[0].size < len(data):
        family = 'smi_boot_slot' if any(bank.autodetect for bank in banks) else 'smi_service_slots'
        return Layout(family, tuple(banks))


def _frame_size(data, start):
    end = _end(data, start)
    if not end:
        return None
    # An aligned extension next to a vector table is a secondary component.
    # Preserve the enclosing vector map and find the extension in its gap.
    if not start % 512 and (data[:12] == struct.pack('<3I', 6, 0xa1, 0x10000)
                            or data[3:32:4] == b'\xea'*8):
        from ..containers.package_layout import arm_banks
        from ..mapping.smi_overlay import smi_overlay_banks
        if arm_banks(data) or smi_overlay_banks(data):
            return None
    if bank := _companion(data, start, end, len(data)):
        return bank.offset+bank.size-start
    return end-start


SMI_EXTENSION = Format('smi_boot_extension', parse, tuple(Framing(tag, 0, _frame_size) for tag in _TAGS))
