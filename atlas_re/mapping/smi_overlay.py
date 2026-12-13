"""Recognize tagged resident code and Thumb overlays in a Silicon Motion image.

Each tuple describes one independent Ghidra program. The two reset banks can
both use VA zero. Only the initialized prefix before a long padding run or a
footer is offered, so a following table or overlay needs its own evidence.
"""

import struct

from capstone import CS_ARCH_ARM, CS_GRP_CALL, CS_GRP_INT, CS_GRP_JUMP, CS_MODE_ARM, CS_MODE_THUMB, Cs
from capstone.arm import ARM_OP_IMM, ARM_REG_PC

from .arm_vectors import arm_candidate, branch, branch_vector, thumb_push, word_at
from ..common import digest
from .smi_dispatch import dispatch_slot, initial_slot, small_slot
from .smi_slots import _content, _odd_tables, _slots, compact_slots


def _literal_site(word, site):
    # Unconditional ARM LDR PC, [PC, #+/-imm12], with no writeback.
    if word & 0xff7ff000 != 0xe51ff000:
        return None
    disp = word & 0xfff
    return site + 8 + (disp if word & 0x800000 else -disp)


def _startup(data, reset, *, allow_literal_prefix=False):
    """Follow the observed straight-line register init to its Thumb transfer."""
    if (reset < 0 or reset & 3 or reset + 16 > len(data) or
            struct.unpack_from('<4I', data, reset) != tuple(0xe3a00000 | r << 12 for r in range(4))):
        return None
    cs = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    cs.detail = True
    site, visited = reset, set()
    while 0 <= site <= len(data) - 4 and site not in visited and len(visited) < 512:
        visited.add(site)
        word = word_at(data, site)
        literal = _literal_site(word, site)
        if literal is not None:
            if literal & 3 or not 0 <= literal <= len(data) - 4:
                return None
            target = word_at(data, literal)
            if target & 1 and thumb_push(data, target - 1):
                return target - 1
            # Thumb-2 LDR.W rN,[PC,#imm12] immediately before the save.
            if (allow_literal_prefix and target & 1 and thumb_push(data, target+3)
                    and data[target-1:target+1] == b'\xdf\xf8'):
                arg = struct.unpack_from('<H', data, target+1)[0]
                pool = (target+3 & ~3) + (arg & 0xfff)
                if arg >> 12 < 13 and not pool & 3 and pool <= len(data)-4:
                    return target - 1
            return None
        if word >> 24 == 0xea:
            site = branch(word, site)
        else:
            ins = next(cs.disasm(data[site:site + 4], site), None)
            if (not ins or word >> 28 not in (0xe, 0xf) or
                    any(ins.group(g) for g in (CS_GRP_JUMP, CS_GRP_CALL, CS_GRP_INT)) or
                    ARM_REG_PC in ins.regs_access()[1]):
                return None
            site += 4
    return None


def _boot(data, *, table_end=None):
    handlers = branch_vector(data, 0)
    if len(handlers) < 16 or len(set(handlers)) < 8 or handlers[5] != 20:
        return None
    entry = _startup(data, handlers[0])
    if entry is None:
        return None
    tables = _odd_tables(data, 4 * len(handlers), table_end or min(handlers[0], 16384))
    matches = max(({p for p in table if thumb_push(data, p)} for _, table in tables), key=len, default=set())
    if len(matches) < 6:
        return None
    entries = dict.fromkeys([0, *handlers], False)
    entries.update(dict.fromkeys([entry, *sorted(matches)[:48]], True))
    return arm_candidate(0, entries, {entry, *matches},
                      'A32 branch vectors, absolute Thumb startup transfer and independent dispatch table')


def _resident(data, *, allow_literal_prefix=False):
    if len(data) < 32:
        return None
    slots, targets = {}, {}
    for site in (0, 4, 8, 12, 16, 28):
        literal = _literal_site(word_at(data, site), site)
        if literal is None or literal & 3 or not 32 <= literal <= len(data) - 4:
            return None
        slots[site] = literal
        targets[site] = word_at(data, literal)
    if any(t & 3 or not 32 <= t <= len(data) - 4 for t in targets.values()):
        return None
    if (any(slots[i] != slots[0] + i for i in (4, 8, 12, 16)) or slots[28] != slots[0] + 24 or
            word_at(data, 20) != 0xeafffffe or word_at(data, 24) >> 24 != 0xea):
        return None
    irq = branch(word_at(data, 24), 24)
    if not 32 <= irq < len(data) or word_at(data, slots[0] + 20) != irq:
        return None
    external = branch_vector(data, 32)
    if len(set(external)) < 8:
        return None
    entry = _startup(data, targets[0], allow_literal_prefix=allow_literal_prefix)
    if entry is None:
        return None
    entries = dict.fromkeys([0, *targets.values(), irq, *external], False)
    entries[entry] = True
    return arm_candidate(0, entries, {*targets.values(), irq, entry},
                      'A32 literal vectors, IRQ relative branch and absolute mirror, absolute Thumb startup transfer')


def _resident_calls(data, thumb_entries, base, resident):
    """Verify distinct direct calls across the overlay boundary under this map."""
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    cs.detail = True
    calls = set()
    for addr in sorted(thumb_entries):
        off = addr - base
        for ins in cs.disasm(bytes(data[off:off + 96]), addr):
            if ins.mnemonic == 'bl' and ins.operands[0].type == ARM_OP_IMM:
                target = ins.operands[0].imm
                if thumb_push(resident, target):
                    calls.add(target)
                    if len(calls) >= 2:
                        return True
            if ins.mnemonic in ('b', 'b.w', 'bx') or (ins.mnemonic.startswith('pop') and 'pc' in ins.op_str):
                break
    return False


def _overlay(data, base, resident):
    # The resident ends at this VA. Require its neighbour to use that slot,
    # plus independent calls *from* local functions back into the resident.
    # Repeated default entries in the table only count once.
    start, table = next(_odd_tables(data, 0, min(len(data), 512)), (None, None))
    if start != 0:
        return None
    local = {target for target in table if base <= target < base + len(data)}
    push = {target for target in local if thumb_push(data, target - base)}
    if len(push) < 5 or len(push) * 2 < len(local) or not _resident_calls(data, push, base, resident):
        return None
    return arm_candidate(base, dict.fromkeys(sorted(push)[:64], True), push,
                      'Tagged overlay slot, Thumb dispatch pointers and direct calls to resident Thumb entries', thumb=True)


def smi_overlay_banks(data):
    """Return (source offset, byte count, load candidate) in source order."""
    slots = _slots(data, 0)
    if not slots:
        return []
    boot_end, resident_end, stop = slots
    boot = _content(data, 0, boot_end)
    first = _boot(boot)
    if not first:
        return []
    banks = [(0, len(boot), first)]
    if not resident_end:
        return banks
    resident = _content(data, boot_end, resident_end)
    second = _resident(resident)
    if not second:
        return banks
    banks.append((boot_end, len(resident), second))
    stride = resident_end - boot_end
    for start in range(resident_end, stop, stride):
        body = _content(data, start, start+stride)
        candidate = _overlay(body, stride, resident) or dispatch_slot(body, stride, resident)
        if candidate:
            candidate['linked_bank'] = dict(base=0, sha256=digest(resident))
            if data[start+stride-9:start+stride-5] == b'BOOT':
                candidate['code_scope'] = 'boot_loader'
            banks.append((start, len(body), candidate))
    size = stride // 4
    base = boot_end-size
    compact = compact_slots(data, boot_end, stride, stop)
    if compact and base >= len(boot):
        body = _content(data, base, boot_end)
        if initial := initial_slot(body, base, boot):
            banks.insert(1, (base, len(body), initial))
        for start in compact:
            body = _content(data, start, start+size)
            candidate = small_slot(body, base, boot)
            if candidate:
                candidate['linked_bank'] = dict(base=0, sha256=digest(boot))
                banks.append((start, len(body), candidate))
    return banks
