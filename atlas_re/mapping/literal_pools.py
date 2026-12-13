"""Corroborate detached A32 / Thumb banks using local PC-relative loads."""
from collections import defaultdict
import re

from .arm_vectors import arm_candidate, thumb_branches, thumb_callees, thumb_push, word_at
from .callbacks import _arm_save, _starts, arm_calls

_SOURCE = re.compile(rb'[a-zA-Z0-9_./\\-]{3,159}\.c\x00')
_MASK = 4095
_SPAN = re.compile(rb'.\x4b(?:.\xa0)?.\x4a.\x49(?:.\x48)?', re.S)


def reported_extent(data):
    """A Thumb routine reports (label, start, end, size) to a shared callee."""
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    cs.detail = True
    bases = set()
    for i, match in enumerate(_SPAN.finditer(data)):
        if i >= 32:
            return None
        start, stop = match.span()
        if start % 2 or stop-start != 8:
            continue
        # R0 is set by ADR after R3 or LDR after R1.
        site = start+4 if data[start+3] == 0xa0 else start+2
        literals = [((p+4) & ~3) + data[p]*4 for p in (start, site, site+2)]
        if literals[2]+4 > len(data) or literals != [literals[0]+4*i for i in range(3)]:
            continue
        size, end, base = (word_at(data, p) for p in literals)
        if not (0 < base <= 2**32-len(data) and not base % 4096 and
                base+size == end and abs(size-len(data)) < 4096):
            continue
        jump = next(cs.disasm(data[stop:stop+4], base+stop), None)
        if not jump or jump.mnemonic not in ('b.w', 'bl'):
            continue
        # An independent BL must reach the same target before the argument setup.
        previous = thumb_branches(data, base, max(start-64, 0), start)
        if any(dest == (jump.operands[0].imm & 0xffffffff) for _, dest in previous):
            bases.add(base)
    if len(bases) == 1:
        base = bases.pop()
        calls = thumb_callees(data, base, 0, len(data))
        if len(calls) >= 16:
            return arm_candidate(base, dict.fromkeys(sorted(calls)[:64], True), calls,
                                 'Thumb start/end/size literals, repeated call destination and local BL callees',
                                 thumb=True)


def _literals(data):
    """Keep the sites, so a repeated access to one pool entry is counted once."""
    for at in range(0, len(data)-3, 2):
        ins = word_at(data, at)
        if ins & 0xf800 == 0x4800:  # T1 LDR Rt, [PC, #imm]
            dest = (at & ~3)+4+4*(ins & 255)
        elif ins & 0xffff == 0xf8df:  # T2
            dest = (at & ~3)+4+((ins >> 16) & 4095)
        elif at % 4 == 0 and ins & 0xffff0000 == 0xe59f0000:  # A1
            dest = at+8+(ins & 4095)
        else:
            continue
        if not dest % 4 and dest <= len(data)-4:
            yield at, dest, word_at(data, dest)


def _assertions(data, name, sites):
    """Trace the arguments of repeated Thumb assertion calls to a shared A32 veneer.

    The file name and expression are adjacent. The *code* must independently
    supply their exact distance, the file pointer, and different line numbers.
    """
    if len(sites) < 3 or data[name.end():name.end()+6] != b'FALSE\0':
        return False
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
    from capstone.arm import ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_OP_IMM, ARM_OP_REG
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    decoder.detail = True
    targets = defaultdict(dict)
    for at in sites[:128]:
        if data[at+1] != 0x49:  # LDR r1,[PC,...]
            continue
        line, expression = None, False
        for ins in decoder.disasm(data[at+2:at+22], at+2):
            op = ins.operands
            if (ins.mnemonic == 'movw' and len(op) == 2 and op[0].reg == ARM_REG_R2
                    and op[1].type == ARM_OP_IMM):
                line = op[1].imm
            elif (ins.mnemonic == 'add.w' and len(op) == 3 and op[0].reg == ARM_REG_R0
                  and op[1].type == ARM_OP_REG and op[1].reg == ARM_REG_R1 and op[2].type == ARM_OP_IMM):
                expression = op[2].imm == len(name[0])
            elif ins.mnemonic == 'blx' and len(op) == 1 and op[0].type == ARM_OP_IMM:
                dest = op[0].imm & 0xffffffff
                if (line and expression and dest <= len(data)-8 and word_at(data, dest) == 0xe51ff004):
                    literal = (at & ~3)+4+4*data[at]
                    targets[dest].setdefault(literal, set()).add(line)
                break
            elif ins.mnemonic not in ('ldr', 'ldr.w') or op[0].reg in (ARM_REG_R0, ARM_REG_R1, ARM_REG_R2):
                break
    return any(len(pools) >= 3 and len(set.union(*pools.values())) >= 2 for pools in targets.values())


def _placement(data, starts):
    names = defaultdict(list)
    for m in _SOURCE.finditer(data):
        if b'/' in m[0] or b'\\' in m[0]:
            names[m.start() & _MASK].append(m)
    callbacks = defaultdict(dict)
    sources = defaultdict(dict)
    budget = 1 << 18
    for site, literal, address in _literals(data):
        if address in (0, 1, 0xffffffff):
            continue
        candidates = starts.get(address & _MASK, ())
        files = names.get(address & _MASK, ())
        budget -= 1+len(candidates)+len(files)
        if budget < 0:
            return None
        for off in candidates:
            target = address & ~1
            base = target-off
            if 0 <= base <= 2**32-len(data):
                callbacks[base][target] = bool(address & 1)
        for match in files:
            base = address-match.start()
            if 0 <= base <= 2**32-len(data):
                sources[base].setdefault(match, []).append(site)
    winners = []
    for base in callbacks.keys() | sources.keys():
        hits = callbacks.get(base, {})
        paths = sources.get(base, {})
        thumb = sum(hits.values())
        mixed = len(hits) >= 8 and min(thumb, len(hits)-thumb) >= 3
        distinct = len({m[0] for m in paths})
        if (mixed or (len(hits) >= 6 and distinct >= 2) or distinct >= 5 or
                any(_assertions(data, m, sites) for m, sites in paths.items())):
            winners.append((base, hits, distinct, mixed))
    return winners[0] if len(winners) == 1 else None


def literal_bank(data):
    """Separate evidence for the VA (literals) and code (at least twelve local callees)."""
    if not 1024 <= len(data) <= 512 << 10:
        return None
    if len(data) % 4096 == 0 and (reported := reported_extent(data)):
        return reported
    if not (_arm_save(data, 0) or thumb_push(data, 0) or word_at(data, 0) == 0xe51ff004):
        return None
    starts = _starts(data)
    if len(starts) < 12 or not (placement := _placement(data, starts)):
        return None
    base, hits, paths, mixed = placement
    arm = {base+x for x in arm_calls(data)}
    thumb = thumb_callees(data, base, 0, len(data))
    if max(len(arm), len(thumb)) < 12 or (mixed and min(len(arm), len(thumb)) < 12):
        return None
    entries = {addr: hits[addr] for addr in sorted(hits)[:64]}
    for calls, mode in ((thumb, True), (arm, False)):
        if len(calls) >= 12:
            for dest in sorted(calls)[:24]:
                entries.setdefault(dest, mode)
    detail = ('repeated assertion calls with matching path and expression addresses' if paths == 1 and not hits
              else f'{len(hits)} callbacks and {paths} distinct source paths')
    return arm_candidate(base, entries, set(hits) | arm | thumb,
                         f'PC-relative loads agree on {detail}, '
                         f'{len(arm)} A32 and {len(thumb)} Thumb local call targets save LR',
                         thumb=entries[next(iter(entries))])
