"""Find ordinary NVMe response writes in Thumb code, in file coordinates."""
import re
import struct
from itertools import islice
from typing import NamedTuple

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from capstone.arm import ARM_OP_IMM, ARM_OP_REG
from capstone.arm import ARM_REG_R0, ARM_REG_R2


class _CopyCall(NamedTuple):
    base_register: int
    address_setup: int
    target: int
    call_site: int


def queue_field_sites(data):
    """Look for two consecutive byte stores at reply + 512 with SQES/CQES encodings."""
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    cs.detail = True
    for match in re.finditer(rb'[\x44\x66][\x20-\x27]', data):
        i = match.start()
        if i < 4 or i % 2 or i + 8 > len(data):
            continue
        values, writes = {}, {}
        base = None
        for word, in struct.iter_unpack('<H', data[i:i+8]):
            if word & 0xf800 == 0x2000:
                values[(word >> 8) & 7] = word & 255
            elif word & 0xf800 == 0x7000:
                reg = (word >> 3) & 7
                if base is not None and reg != base or reg in values:
                    break
                base = reg
                writes[(word >> 6) & 31] = values.get(word & 7)
            else:
                break
        else:
            if writes != {0: 0x66, 1: 0x44}:
                continue
            add = next(cs.disasm(data[i-4:i], i-4, 1), None)
            if (add and add.size == 4 and add.mnemonic in ('add.w', 'addw') and len(add.operands) == 3
                    and add.operands[0].type == ARM_OP_REG and cs.reg_name(add.operands[0].reg) == f'r{base}'
                    and add.operands[2].type == ARM_OP_IMM and add.operands[2].imm == 512):
                yield i-4


def called_prologues(data, sites):
    """Offer nearby Thumb entries only where a relative BL targets a saved-LR prologue.

    The listing must still associate the store with its actual owning function.
    No VA or instruction mode is inferred for an unplaced transport span.
    """
    ranges = [(max(0, site - 2048), site) for site in sites]
    if not ranges:
        return []
    calls = set()
    for site in range(0, len(data)-3, 2):
        first, second = struct.unpack_from('<HH', data, site)
        if first & 0xf800 != 0xf000 or second & 0xd000 != 0xd000:
            continue
        s = (first >> 10) & 1
        i1, i2 = 1 ^ s ^ ((second >> 13) & 1), 1 ^ s ^ ((second >> 11) & 1)
        delta = (i1 << 23) | (i2 << 22) | ((first & 1023) << 12) | ((second & 2047) << 1)
        target = site + 4 + delta - (s << 24)
        if any(lo <= target < hi for lo,hi in ranges):
            push, regs = struct.unpack_from('<HH', data, target)
            if (push & 0xff00 == 0xb500 and push & 255 or
                    push == 0xe92d and regs & 0xe000 == 0x4000 and regs & 0xfff):
                calls.add(target)
    return sorted({max(entries) for lo,hi in ranges if (entries := [v for v in calls if lo <= v < hi])})


def identity_copy_sites(data):
    """Find three calls with the NVMe SN, MN and FR destinations in one buffer."""
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    cs.detail = True

    def destination_call(start, offset):
        destination = None
        for ins in cs.disasm(data[start:start+18], start, 5):
            ops = ins.operands
            if ins.mnemonic == 'bl' and ops[0].type == ARM_OP_IMM:
                if destination:
                    return _CopyCall(*destination, ops[0].imm, ins.address)
                break
            if ins.mnemonic.startswith('b') or ins.mnemonic.startswith('it'):
                break
            writes = ins.regs_access()[1]
            if ARM_REG_R2 in writes:
                break
            if ARM_REG_R0 in writes:
                destination = None
                if (ins.mnemonic in ('add','adds','add.w','addw') and len(ops) == 3 and
                        ops[0].reg == ARM_REG_R0 and ops[1].type == ARM_OP_REG and
                        ops[2].type == ARM_OP_IMM and ops[2].imm == offset):
                    destination = (ops[1].reg, ins.address)
        return None

    for serial in re.finditer(rb'\x14\x22', data):  # MOVS r2, #20 (third AAPCS argument)
        at = serial.start()
        if at % 2:
            continue
        mn = data.find(b'\x28\x22', at+2, at+192)
        if mn < 0 or mn % 2:
            continue
        serial_call = destination_call(at+2, 4)
        model_call = destination_call(mn+2, 24)
        if (not serial_call or not model_call or serial_call.base_register != model_call.base_register
                or serial_call.target != model_call.target):
            continue
        for pos in range(model_call.call_site+4, min(len(data)-1,model_call.call_site+96), 2):
            # Start on ADD, so an unrelated instruction cannot provide the third candidate.
            revision_call = destination_call(pos, 64)
            if (revision_call and revision_call.address_setup == pos and revision_call.target == model_call.target
                    and revision_call.base_register == model_call.base_register):
                yield (at, serial_call.address_setup, serial_call.call_site, mn, model_call.address_setup,
                       model_call.call_site, pos, revision_call.call_site)
                break


def add_protocol_seeds(data, candidate):
    sites = list(islice(queue_field_sites(data), 16))
    sites += [row[0] for row in islice(identity_copy_sites(data), 16)]
    for offset in called_prologues(data, sites):
        va = candidate['base'] + offset
        if va not in candidate['seeds']:
            candidate['seeds'].append(va)
            candidate.setdefault('seed_modes', {})[str(va)] = True
