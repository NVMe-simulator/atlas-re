"""SMI tagged Thumb slots following two independently verified A32 reset banks.

Unlike the CL1 layout these tables mix resident no-op entries with local and
unplaced pointers. Never import an external pointer as local code. A footer or
an opcode match alone cannot place a slot.
"""
from collections import Counter, deque
import re
import struct

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_GRP_CALL, CS_GRP_JUMP
from capstone.arm import ARM_CC_AL, ARM_CC_INVALID, ARM_OP_IMM, ARM_REG_PC

from .arm_vectors import arm_candidate, thumb_callees, thumb_entry, thumb_push
from ..common import digest
from .smi_slots import _BOOT_FOOTER, _content, _odd_tables

_BOARD = re.compile(rb'[A-Z0-9]{1,2} [A-Z0-9]{1,2} +[A-Za-z0-9]+ *')
_ROLE = re.compile(rb'(BOOT[1-9]|NVME|ISP[0-9]?|SMIVU) *')


def _calls(body, seeds, base, resident, minimum=2):
    """Only follow direct Thumb edges starting at local table targets."""
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB); cs.detail = True
    work = deque(sorted(seeds)); seen = set(); targets = set()
    while work and len(seen) < 1536:
        pc = work.popleft()
        if pc in seen or not base <= pc <= base+len(body)-2 or pc & 1:
            continue
        seen.add(pc)
        off = pc-base
        ins = next(cs.disasm(body[off:off+4], pc, 1), None)
        if not ins:
            continue
        if ins.group(CS_GRP_JUMP) or ins.group(CS_GRP_CALL):
            target = ins.operands[-1].imm if ins.operands and ins.operands[-1].type == ARM_OP_IMM else None
            if ins.mnemonic == 'bl' and target is not None and thumb_entry(resident, target):
                targets.add(target)
                if len(targets) >= minimum:
                    return True
            if target is not None and ins.mnemonic != 'blx':
                work.append(target)
            if (not ins.group(CS_GRP_CALL) and ins.cc in (ARM_CC_INVALID, ARM_CC_AL)
                    and ins.mnemonic not in ('cbz','cbnz')):
                continue
        elif ARM_REG_PC in ins.regs_access()[1] or ins.mnemonic in ('udf', 'svc', 'bkpt'):
            continue
        work.append(pc+ins.size)
    return False


def front_table(body):
    """Some revisions mix low and high slots in a single 128-entry table."""
    words = []
    for (p,) in struct.iter_unpack('<I',body[:min(len(body)//4,160)*4]):
        if not p & 1 or (p >= 1 << 20 and not 0x10000000 <= p < 0x10200000
                        and not 0x40000000 <= p < 0x41000000):
            return words
        words.append(p-1)
    return []  # no end of the table within the search window


def dispatch_slot(body, base, resident):
    if len(body) < 64:
        return None
    words = front_table(body)
    # The repeated default must point at a real Thumb no-op/return in the
    # *resident*, and distinct local table entries must lead to saved-LR code.
    if not any(n >= 8 and resident[p:p+4] == b'\x00\xbf\x70\x47' for p,n in Counter(words).items()):
        return None
    local = {p for p in words if base+4*len(words) <= p < base+len(body)}
    entries = {p for p in local if thumb_entry(body, p-base)}
    if len(entries) < 2:
        return None
    # Some slots have a second dispatch array after the mixed one. Admit a
    # separate run only when at least three distinct local prologues agree.
    start = (len(words)+1)*4
    for _, table in _odd_tables(body,start,min(len(body),1024)):
        matches = {p for p in table if base+start <= p < base+len(body) and thumb_entry(body, p-base)}
        if len(matches) >= 3:
            entries.update(matches)
    if len(entries) > 96 or not _calls(body, entries, base, resident):
        return None
    callees = set()
    if len(entries) < 3:
        # Two boot callbacks can share 92 other table entries with the
        # resident program. Independently follow local BL destinations.
        callees = thumb_callees(body, base, 4*len(words), len(body))
    seeds = dict.fromkeys([*sorted(entries), *sorted(callees)[:64]], True)
    return arm_candidate(base, seeds, entries | callees,
                         'Revision-tagged Thumb slot, resident default return, local dispatch prologues '
                         'and two distinct cross-slot BL targets', thumb=True)


def refine_banks(data, banks):
    if len(banks) != 2 or any(c['base'] != 0 for _,_,c in banks):
        return banks
    boot, resident = [a for a,_,_ in banks]
    tag = _BOOT_FOOTER.fullmatch(data[resident-16:resident])
    if not tag:
        return banks
    rev = tag[1]
    for stride in range(4096, min(len(data)-resident, 512*1024)+1, 4096):
        end = resident+stride
        footer = data[end-16:end]
        if footer.startswith(rev) and _BOARD.fullmatch(footer[6:]):
            break
    else:
        return banks
    # The second verified map already includes BOOT1 at the correct local
    # VA (stride). Do not count those bytes a second time. This does not
    # establish that BOOT1 is the first slot loaded by hardware.
    if (boot+banks[0][1] != resident or banks[1][1] != 2*stride or
            data[end+stride-16:end+stride] != rev+b' BOOT1    '):
        return banks
    resident_body = memoryview(data)[resident:end-16]
    if not dispatch_slot(_content(data,end,end+stride),stride,resident_body):
        return banks
    refined = list(banks)
    for start in range(end+stride, min(len(data),end+32*stride), stride):
        stop = start+stride; footer = data[stop-16:stop]
        if stop > len(data) or not footer.startswith(rev+b' ') or not _ROLE.fullmatch(footer[7:]):
            break
        body = _content(data,start,stop)
        c = dispatch_slot(body,stride,resident_body)
        if c:
            refined.append((start,len(body),c))
    return refined


def _compact_table(body):
    if len(body) < 120:
        return None
    start, table = next(_odd_tables(body, 0, 120), (None, ()))
    if start != 0 or len(table) != 29:
        return None
    first = min(table)
    defaults = [first+d for d in (0, 12, 24, 42, 60)]
    if not set(defaults) <= set(table) or table.count(first) < 4:
        return None
    return table, defaults


def _default_targets(resident, defaults):
    """Five adjacent status stubs supply different IDs to the same resident function."""
    if defaults[-1]+16 > len(resident):
        return False
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    cs.detail = True
    targets = set()
    for i, site in enumerate(defaults):
        linked = i in (2, 3)
        if linked:
            if resident[site:site+2] != b'\x80\xb5' or resident[site+14:site+18] != b'\x00\x20\x02\xbd':
                return False
            site += 2
        # MOVS R0,#index / LDR R1,literal / STRH.W R0,[R1,#offset]
        literal = ((site+6) & ~3) + resident[site+2]*4
        if (resident[site:site+2] != bytes([0x12+i, 0x20]) or resident[site+3] != 0x49
                or literal != defaults[-1]+12 or resident[site+4:site+8] != b'\xa1\xf8\xac\0'):
            return False
        jump = next(cs.disasm(resident[site+8:site+12], site+8), None)
        if not jump or jump.mnemonic != ('bl' if linked else 'b.w'):
            return False
        targets.add(jump.operands[0].imm)
    return len(targets) == 1 and thumb_entry(resident, next(iter(targets)))


def initial_slot(body, base=None, resident=None):
    """The compact page stored before the BOOT footer has its own callbacks."""
    parsed = _compact_table(body)
    if not parsed or not 512 <= len(body) <= 64 << 10:
        return None
    table, defaults = parsed
    a, b, c, d, e = defaults
    local = set(table).difference(defaults)
    if (len(local) < 10 or table[3:6] != [a]*3 or table[7:10] != [a,b,b]
            or table[16:24] != [b]*7+[c] or table[25:] != [d,d,e,e]):
        return None
    # Callback 10 immediately follows the 29-word dispatch table.
    origin = table[10]-116
    if (origin <= e or origin % 4096 or base is not None and origin != base
            or min(local) != origin+116 or max(local) >= origin+len(body)):
        return None
    entries = {p for p in local if thumb_entry(body, p-origin)}
    if len(entries) < 9 or table[10] not in entries:
        return None
    callees = thumb_callees(body, origin, 116, len(body)) - entries
    if len(callees) < 6:
        return None
    targets = entries | callees
    result = arm_candidate(origin, dict.fromkeys(sorted(targets)[:64], True), targets,
                           'Compact BOOT slot, first handler at table end, '
                           f'{len(entries)} callbacks and {len(callees)} additional Thumb callees', thumb=True)
    result['code_scope'] = 'boot_loader'
    if resident is not None:
        if (len(resident) > origin or not _default_targets(resident, defaults)
                or not _calls(body, entries, origin, resident, minimum=8)):
            return None
        refs = {p for p, in struct.iter_unpack('<I', resident[:len(resident)//4*4])
                if origin <= p < origin+116 and p % 4 == 0}
        if origin not in refs or len(refs) < 3:
            return None
        result['linked_bank'] = dict(base=0, sha256=digest(resident))
        result['reason'] += ', five resident stubs, table references and calls back into resident code'
    return result


def small_slot(body, base, resident):
    parsed = _compact_table(body)
    if not parsed:
        return None
    table, defaults = parsed
    local = set(table).difference(defaults)
    if (not local or not all(base+116 <= p < base+len(body) for p in local)
            or not _default_targets(resident, defaults)):
        return None
    entries = {p for p in local if thumb_entry(body, p-base)}
    if not entries or not _calls(body, entries, base, resident):
        return None
    callees = thumb_callees(body, base, 116, len(body))
    if len(callees) < 12:
        return None
    seeds = dict.fromkeys([*sorted(entries), *sorted(callees)[:64]], True)
    return arm_candidate(base, seeds, entries | callees,
                         'Compact Thumb table, five resident stubs, two cross-bank BL targets and local BL callees',
                         thumb=True)


def _sparse_anchors(body):
    """Recognize dispatch layouts too sparse for a generic pointer vote."""
    pos, table = next(_odd_tables(body, 0, min(len(body), 95*4)), (None, ()))
    if pos != 0:
        return None
    if len(table) == 94:
        # Two boot overlays differ in the index of the first callback.
        default = table[2]
        if (table[:2].count(default) != 1 or table[2:45] != [default]*43
                or table[45:47] != [default+10]*2 or len(set(table[48:])) < 16
                or max(table[48:]) >= min(max(table[:2]), table[47])):
            return None
        return [max(table[:2]), table[47]], max(table[48:]), 4*len(table), True
    if len(table) == 29 and (parsed := _compact_table(body)):
        _, (a, b, c, d, e) = parsed
        if table[:8] == [a]*8 and table[9:] == [b]*14 + [c, d, d, d, e, e] and table[8] > e:
            return [table[8]], e, 4*len(table), False


def sparse_slot(body):
    """Place an isolated sparse table only with an unambiguous callback prologue."""
    if not 1024 <= len(body) <= 65536 or len(body) % 4:
        return None
    anchors = _sparse_anchors(body)
    if not anchors:
        return None
    entries, floor, start, loader = anchors
    candidates = []
    for pos in range(entries[0] % 4096, len(body), 4096):
        base = entries[0] - pos
        if base <= floor or not all(start <= p-base < len(body) and thumb_push(body, p-base) for p in entries):
            continue
        if loader:
            shared = entries[1]-base
            if (entries[0] == entries[1] or body[shared:shared+6] != b'\x2d\xe9\xf0\x47\x82\xb0'
                    or body[pos:pos+2] not in (b'\xf8\xb5', b'\xf0\xb5')):
                continue
        else:
            # One callback. Both it and the code immediately after the table
            # start with PUSH and have direct BL instructions into a lower slot.
            if (len(body) > 16384 or body[pos:pos+4] != b'\x7c\xb5\x04\x46'
                    or body[start:start+2] != b'\x10\xb5'):
                continue
            cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
            cs.detail = True
            calls = set()
            for at in (start+2, pos+4):
                ins = next(cs.disasm(body[at:at+4], base+at), None)
                if ins and ins.mnemonic == 'bl' and 0 <= ins.operands[0].imm < base:
                    calls.add(ins.operands[0].imm)
            if len(calls) != 2:
                continue
        candidates.append(base)
    if len(candidates) != 1:
        return None
    base = candidates[0]
    local = thumb_callees(body, base, start, len(body))
    if len(local) < 12:
        return None
    seeds = dict.fromkeys([*entries, *sorted(local)[:64]], True)
    result = arm_candidate(base, seeds, set(entries) | local,
                           f'Sparse Thumb dispatch layout, unique callback placement and {len(local)} local callees',
                           thumb=True)
    if loader:
        result['code_scope'] = 'boot_loader'
    return result
