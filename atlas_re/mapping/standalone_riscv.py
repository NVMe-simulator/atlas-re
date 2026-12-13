"""Place a raw RISC-V bank from internally called functions and a matching callback table."""
import re

from .frame_tables import callback_tables

# Negative, 16-byte aligned stack adjustment and an adjacent save of ra.
# Filter byte patterns first so that random data rarely reaches Capstone.
_FRAME = re.compile(rb'(?:\x13\x01\x01[\x80-\xff]|[\x01\x41]\x11|[\x01-\x7d]\x71)'
                    rb'(?:[\x06\x86][\xc0-\xff]|[\x23\xa3][\x20-\x3f]\x11[\x00-\x7f])')


def _adjustment(ins, sp):
    if ins is None:
        return None
    op = ins.operands
    if ins.mnemonic == 'addi' and len(op) == 3 and op[0].reg == op[1].reg == sp:
        return op[2].imm
    if ins.mnemonic in ('c.addi', 'c.addi16sp') and len(op) == 2 and op[0].reg == sp:
        return op[1].imm
    return None


def _stack_slot(ins, name, sp, ra):
    if ins is None:
        return None
    op = ins.operands
    if ins.mnemonic == name and len(op) == 2 and op[0].reg == ra and op[1].mem.base == sp:
        return op[1].mem.disp
    if ins.mnemonic == 'c.'+name+'sp' and len(op) == 3 and op[0].reg == ra and op[2].reg == sp:
        return op[1].imm
    return None


def _instructions(decoder, data, at):
    """Follow short compiler-outlined sequences linked through t0, at most two per frame."""
    from capstone.riscv import RISCV_REG_T0 as t0
    inlined = 0
    for ins in decoder.disasm(data[at:at+384], at, count=96):
        if ins.mnemonic != 'jal' or len(ins.operands) != 2 or ins.operands[0].reg != t0:
            yield ins
            continue
        dest = ins.address+ins.operands[1].imm
        if inlined == 2 or not 0 <= dest <= len(data)-4:
            return
        inlined += 1
        for operation in decoder.disasm(data[dest:dest+48], dest, count=12):
            if operation.mnemonic in ('jr', 'c.jr') and operation.operands[0].reg == t0:
                break
            if operation.mnemonic.startswith(('j', 'b', 'c.j', 'c.b', 'ret')):
                return
            yield operation
        else:
            return


def _frame(decoder, data, at, width):
    """Match save, restore, balanced stack and return within a short function."""
    from capstone.riscv import RISCV_REG_SP as sp, RISCV_REG_RA as ra
    code = _instructions(decoder, data, at)
    adjustment = _adjustment(next(code, None), sp)
    if not adjustment or adjustment >= 0 or adjustment % 16:
        return None
    store, load = ('sw', 'lw') if width == 4 else ('sd', 'ld')
    slot = _stack_slot(next(code, None), store, sp, ra)
    if slot is None or slot != -adjustment-width:
        return None
    restored = False
    calls = set()
    for ins in code:
        if ins.mnemonic in ('ret', 'c.jr', 'c.unimp', 'unimp'):
            return None
        if _stack_slot(ins, load, sp, ra) == slot:
            restored = True
        if ins.mnemonic in ('jal', 'c.jal') and len(ins.operands) == 1:
            calls.add(ins.address + ins.operands[0].imm)
        delta = _adjustment(ins, sp)
        if delta:
            if restored and delta == -adjustment:
                end = next(code, None)
                if end and (end.mnemonic == 'ret' or end.mnemonic == 'c.jr' and end.operands[0].reg == ra):
                    return calls
            return None
    return None


def riscv_bank(data):
    if not 128 <= len(data) <= 8 << 20:
        return None
    sites = []
    for m in _FRAME.finditer(data):
        if not m.start() % 2:
            sites.append(m.start())
            if len(sites) > 2048:
                return None
    if len(sites) < 2:
        return None
    # A JAL using t0 as the link register can replace several register
    # saves in size-optimised builds. Keep the same restore and table tests.
    for match in re.finditer(rb'\xef', data):
        i = match.start()
        if i % 2 == 0 and i+4 <= len(data) and data[i+1] & 15 == 2:
            sites.append(i)
            if len(sites) > 2048:
                return None
    if len(sites) < 4:
        return None
    from capstone import Cs, CS_ARCH_RISCV, CS_MODE_RISCV32, CS_MODE_RISCV64, CS_MODE_RISCVC
    candidates = []
    for width, mode in ((4, CS_MODE_RISCV32), (8, CS_MODE_RISCV64)):
        decoder = Cs(CS_ARCH_RISCV, mode | CS_MODE_RISCVC)
        decoder.detail = True
        starts, calls = set(), set()
        for at in sites:
            targets = _frame(decoder, data, at, width)
            if targets is not None:
                starts.add(at)
                calls.update(targets)
        if len(starts) < 4 or len(calls & starts) < 3:
            continue
        for base, hits in callback_tables(data, width, starts).items():
            matched = calls & hits
            if len(matched) < 3:
                continue
            # The bias is established by words in the input. The direct calls
            # are PC-relative and independently test those exact targets.
            pointers = [base+off for off in sorted(hits)]
            seeds = list(dict.fromkeys([base+min(starts), *pointers, *(base+s for s in sorted(calls & starts))]))[:96]
            candidates.append(dict(isa='RISC-V', language=f'RISCV:LE:{width*8}:default', endian='little',
                                   base=base, entry=seeds[0], seeds=seeds, thumb=False, score=1,
                                   anchors=len(hits), pointer_targets=pointers[:96],
                                   reason=f'{len(hits)} RV{width*8} table entries save and restore ra on the stack, '
                                          f'{len(matched)} reached by local JAL calls'))
    return candidates[0] if len(candidates) == 1 else None
