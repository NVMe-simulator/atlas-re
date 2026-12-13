"""ECH Thumb overlays selected through a common table in a dual-core SMI image.

MAIN and INIT occupy the first mapped bank. Further overlays reuse the INIT
address range. Their common handler calls back into MAIN at the same two
addresses, even when its own slot offset changes. Labels identify stored
components, never the meaning of a controller operation.
"""
from collections import Counter, defaultdict
import re

from .api import Bank, Format, Layout
from ..mapping.arm_vectors import arm_candidate, thumb_callees, thumb_entry, thumb_push, word_at
from ..mapping.load_map import region

SLOT = 1 << 16
_DATA = SLOT-48
_STAMP = (b'\x11'*5 + bytes(11))*2
_TAG = re.compile(rb'ECH ([A-Za-z][A-Za-z0-9 ]{11})')
_JUMP = b'\xdf\xf8\0\xf0'


def _label(data, start):
    end = start+SLOT
    if end > len(data) or data[end-32:end] != _STAMP:
        return None
    match = _TAG.fullmatch(data[end-48:end-32])
    if match:
        return match[1].decode('ascii').rstrip()


def extent(data, start):
    """Stop at the last full consecutive tagged slot. Preserve the two reset banks."""
    cursor = start+4*SLOT
    if (_label(data, start) == 'MAIN' and _label(data, start+SLOT) == 'INIT'
            and data[cursor-32:cursor] == _STAMP):
        end = cursor+SLOT
        while end-start < 32*SLOT and _label(data, end):
            end += SLOT
        if end > cursor+SLOT:
            cursor = end
    return cursor-start


def _calls(data, address):
    """The repeated table entry saves r0-r4 and LR, calls twice and pops into PC."""
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_GRP_CALL, CS_GRP_JUMP
    from capstone.arm import ARM_REG_PC

    offset = address-SLOT
    if not data.startswith(b'\x1f\xb5', offset):
        return None
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    targets = []
    for ins in md.disasm(data[offset:offset+96], address):
        if ins.mnemonic == 'bl':
            dest = ins.operands[0].imm
            if dest & 1 or not 32 <= dest < _DATA:
                return None
            targets.append(dest)
        elif ins.bytes == b'\x1f\xbd':
            if len(targets) == 2 and targets[0] != targets[1]:
                return tuple(targets)
            break
        elif ins.group(CS_GRP_JUMP) or ins.group(CS_GRP_CALL) or ARM_REG_PC in ins.regs_access()[1]:
            break


def _table(data):
    entries = []
    for i in range(129):
        ptr = word_at(data, 4*i)
        if ptr == 0:
            break
        if not ptr & 1:
            return None
        entries.append(ptr-1)
    if not 16 <= len(entries) <= 128:
        return None
    default, count = Counter(entries).most_common(1)[0]
    start = SLOT+4*(len(entries)+1)
    if count*2 <= len(entries) or not start <= default < SLOT+_DATA:
        return None
    local = {p for p in entries if start <= p < SLOT+_DATA and thumb_entry(data, p-SLOT)}
    if len(local) < 2 or not (calls := _calls(data, default)):
        return None
    return len(entries), calls, local


def _candidate(data, table):
    n, calls, local = table
    targets = thumb_callees(data, SLOT, (n+1)*4, _DATA)
    if len(targets) < 16:
        return None
    entries = dict.fromkeys([*sorted(local), *sorted(targets)[:64]], True)
    reason = (f'{n} ECH entries, local Thumb callbacks and {len(targets)} local BL targets, '
              f'default entry calls {calls[0]:#x} and {calls[1]:#x}')
    result = arm_candidate(SLOT, entries, local | targets, reason, thumb=True)
    result['regions'] = [region(0, _DATA, SLOT)]
    return result


def standalone(data):
    if len(data) != SLOT or not _label(data, 0) or not (table := _table(data)):
        return None
    if candidate := _candidate(data, table):
        return Layout('smi_ech_slot', (Bank(0, SLOT, 'slot.bin', candidate),))


def _veneers(data):
    """Thumb LDR.W PC,[PC,#0] and an odd absolute pointer, both word aligned."""
    return {word_at(data, at+4)-1 for at in range(0, len(data)-7, 4)
            if data[at:at+4] == _JUMP and data[at+4] & 1}


def missing_main(data):
    if len(data) != SLOT or not thumb_push(data, 0) or data.count(_JUMP) < 16:
        return False
    return sum(dest < _DATA for dest in _veneers(data)) >= 16


def linked_high(low, high):
    """Place the shared piece using reciprocal Thumb calls, including from an anonymous archive."""
    if (len(low) != 2*SLOT or _label(low, 0) != 'MAIN' or _label(low, SLOT) != 'INIT'
            or not missing_main(high)):
        return None
    back = {p for p in _veneers(high) if p < _DATA and thumb_entry(low, p)}
    if len(back) < 12:
        return None
    groups = defaultdict(set)
    for p in _veneers(low):
        offset = p % SLOT
        if p >= len(low) and thumb_entry(high, offset):
            groups[p-offset].add(p)
    candidates = [(base, entries) for base, entries in groups.items() if len(entries) >= 8]
    if len(candidates) != 1:
        return None
    base, entries = candidates[0]
    local = thumb_callees(high, base, 0, len(high))
    if len(local) < 16:
        return None
    seeds = dict.fromkeys([*sorted(entries)[:64], *sorted(local)[:64]], True)
    return arm_candidate(base, seeds, entries | local,
                         f'{len(entries)} incoming ECH Thumb veneers, {len(back)} back, {len(local)} local callees',
                         thumb=True)


def overlay_group(data, section):
    if (section.method != 'untested_span' or section.read_parent is None or section.offset < 4*SLOT
            or len(data) < 2*SLOT or not _label(data, SLOT)):
        return None
    prefix = section.read_parent(section.offset-4*SLOT, 4*SLOT)
    low = prefix[:2*SLOT]
    if (_label(low, 0) != 'MAIN' or _label(low, SLOT) != 'INIT' or prefix[-32:] != _STAMP
            or not (init := _table(low[SLOT:]))):
        return None
    n, calls, _ = init
    for p in calls:
        if not (thumb_entry(low, p) or low[p+1] == 0xb4 and thumb_push(low, p+2)):
            return None
    banks = []
    if high := linked_high(low, data[:SLOT]):
        banks.append(Bank(0, SLOT, 'ech_shared.bin', high))
    for pos in range(SLOT, min(28*SLOT, len(data)-SLOT+1), SLOT):
        label = _label(data, pos)
        if not label:
            break
        body = data[pos:pos+SLOT]
        table = _table(body)
        if not table or table[:2] != (n, calls):
            continue
        if candidate := _candidate(body, table):
            name = 'ech_' + label.replace(' ', '_').lower() + '.bin'
            banks.append(Bank(pos, SLOT, name, candidate))
    if banks:
        return Layout('smi_ech_slots', tuple(banks), directory=True)


ECH_SLOT = Format('smi_ech_slot', standalone)
