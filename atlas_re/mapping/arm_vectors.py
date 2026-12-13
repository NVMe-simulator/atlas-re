"""Checks shared by ARM bank parsers. Addresses are local to one Ghidra program."""
import struct

_LDR = bytes.fromhex('18f09fe5') * 5
_NOP = 0xe320f000


def word_at(data, offset):
    return struct.unpack_from('<I', data, offset)[0]


def thumb_push(data, offset):
    if offset < 0 or offset & 1 or offset + 4 > len(data):
        return False
    half, regs = struct.unpack_from('<HH', data, offset)
    # PUSH of LR and at least one other register, in Thumb or Thumb-2.
    return ((half & 0xff00 == 0xb500 and half & 0xff != 0) or
            (half == 0xe92d and regs & 0xe000 == 0x4000 and regs & 0xfff != 0))


def thumb_entry(body, off):
    """Some callbacks load a PC-relative literal immediately before saving LR."""
    if thumb_push(body, off):
        return True
    if not 0 <= off <= len(body)-8:
        return False
    half = struct.unpack_from('<H', body, off)[0]
    return ((half & 0xf800 == 0x4800 and thumb_push(body, off+2)) or
            (half == 0xf8df and thumb_push(body, off+4)))


def thumb_branch_at(stub, at, mnemonic):
    """Direct target offset of a particular Thumb branch in the same address range."""
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
    from capstone.arm import ARM_OP_IMM
    if not 0 <= at <= len(stub)-4 or at & 1:
        return None
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    cs.detail = True
    ins = next(cs.disasm(stub[at:at+4], at), None)
    if ins and ins.mnemonic == mnemonic and len(ins.operands) == 1 and ins.operands[0].type == ARM_OP_IMM:
        return ins.operands[0].imm & 0xffffffff


def thumb_interworking(data, base, start, stop):
    """Direct Thumb BL or BLX sites, destinations and destination ISA mode."""
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
    from capstone.arm import ARM_OP_IMM
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    cs.detail = True
    for site in range(start, stop-3, 2):
        if data[site+1] & 0xf8 != 0xf0 or data[site+3] & 0xc0 != 0xc0:
            continue
        ins = next(cs.disasm(data[site:site+4], base+site), None)
        if ins and ins.mnemonic in ('bl', 'blx') and ins.operands[0].type == ARM_OP_IMM:
            yield base+site, ins.operands[0].imm & 0xffffffff, ins.mnemonic == 'bl'


def thumb_branches(data, base, start, stop):
    """Direct Thumb BL sites and destinations, including cross-bank calls."""
    for site, va, thumb in thumb_interworking(data, base, start, stop):
        if thumb:
            yield site, va


def thumb_links(data, base, start, stop):
    """Local Thumb BL sites and destinations with independent PUSH evidence."""
    for site, va in thumb_branches(data, base, start, stop):
        if start < va-base <= stop-4 and thumb_push(data, va-base):
            yield site, va


def thumb_callees(data, base, start, stop):
    return {va for _, va in thumb_links(data, base, start, stop)}


def branch(word, site):
    return site + 8 + (((word & 0x7fffff) - (word & 0x800000)) << 2)


def branch_vector(data, start):
    targets = []
    for site in range(start, min(len(data) - 3, 64 * 4), 4):
        word = word_at(data, site)
        if word >> 24 != 0xea:
            break
        target = branch(word, site)
        if not 0 <= target < len(data) - 3:
            return []
        targets.append(target)
    return targets


def arm_candidate(base, entries, pointers, reason, *, thumb=False):
    seeds = list(entries)
    return dict(isa='ARM', language='ARM:LE:32:v7', endian='little', base=base,
                entry=seeds[0], seeds=seeds, thumb=thumb,
                seed_modes={str(addr): mode for addr, mode in entries.items()},
                pointer_targets=sorted(pointers), score=1.1, anchors=len(pointers), reason=reason)


def literal_vectors(body, base, reserved):
    """Seven A32 LDR PC slots with one gap. Literal addresses establish handler modes."""
    if len(body) < 96 or bytes(body[:20]) != _LDR or base+len(body) > 2**32:
        return None
    if struct.unpack_from('<3I', body, 20) != (reserved, 0xe59ff014, 0xe59ff014):
        return None
    slots = struct.unpack_from('<7I', body, 32)
    if len(set(slots)) < 6 or any(not 60 <= (w&~1)-base <= len(body)-4 or w&3 == 2 for w in slots):
        return None
    reset = (slots[0]&~1)-base
    if reserved == _NOP:
        if (slots[0] & 1 or reset > len(body)-16 or word_at(body, reset) >> 24 != 0xeb
                or word_at(body, reset+4) != 0xe321f0d1 or word_at(body, reset+12) != 0xe321f0d2):
            return None
    elif (reset != 60 or bytes(body[60:64]) not in
          (bytes.fromhex('3c0f19ee'), bytes.fromhex('19ee110f'), bytes.fromhex('4ff00003'))):
        return None
    entries = dict.fromkeys((base+i for i in (0, 4, 8, 12, 16, 24, 28)), False)
    entries.update({va&~1: bool(va&1) for va in slots})
    pointers = sorted({w-1 for w, in struct.iter_unpack('<I', body[60:min(2 << 20, len(body)&~3)])
                       if w&1 and w-1-base >= 60 and thumb_push(body, w-1-base)})
    for va in pointers[::max(1, len(pointers)//72)][:80]:
        entries.setdefault(va, True)
    return arm_candidate(base, entries, {*(w&~1 for w in slots), *pointers[:128]},
                      'Seven A32 exception literals with a checked reset sequence and per-target ISA modes')
