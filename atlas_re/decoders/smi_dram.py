"""Position a Thumb DRAM initialization block using its companion boot extension."""
import re

from .smi_boot import _literals
from ..mapping.arm_vectors import arm_candidate, thumb_callees, word_at
from ..mapping.load_map import region

SIZE = 0x8000
_ENTRY = re.compile(rb'\x10\xb5.\x4c\x20\x78\x00\x06.\xd4\x00\x20', re.S)
# MOV.W R3,#0x8000 / LDR R2,literal / LDR R0,[Rn] / MOV.W R1,#0x18000
# ADD R1,R0 / set R0 / BL <veneer>. R2 is the proposed destination.
_TRANSFER = re.compile(rb'\x4f\xf4\x00\x43.\x4a[\x28\x30]\x68\x4f\xf4\xc0\x31\x01\x44'
                       rb'(?:\x00\x20|\x38\x46)', re.S)
# R0=0, LDR R1,literal / BLX R1, with no transfer of control in between.
_ENTER = re.compile(rb'\x00\x20.\x49\x88\x47', re.S)


def needs_boot(body):
    if len(body) != SIZE or not _ENTRY.match(body, 16):
        return False
    if body[:16] == b'SM2267AADRAM'+b'\xff'*4:
        return body[-16:] == b'SM2267AADRAMTail'
    return body[:16] == body[-16:] == b'\xff'*16


def _executable_end(body):
    end = len(body[:-16].rstrip(b'\xff'))
    returns = b'\x00\x20\x70\x47'*4
    if end >= 4096 and end % 2 == 0 and body[:end].endswith((returns, returns+b'\x70\x47')):
        return end


def _destination(boot, refs):
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    cs.detail = True
    sites = {site: ptr for ptr, positions in refs.items() for site in positions}
    targets = set()
    for hit in _TRANSFER.finditer(boot):
        pos = hit.start()
        base = sites.get(pos+4)
        if pos % 2 or not base or base % 512 or base+SIZE > 2**32:
            continue
        call = next(cs.disasm(boot[pos+16:pos+20], pos+16), None)
        if not call or call.mnemonic != 'bl':
            continue
        veneer = call.operands[0].imm
        if (not 0 <= veneer <= len(boot)-8 or veneer % 4
                or boot[veneer:veneer+4] != b'\xdf\xf8\0\xf0' or not word_at(boot, veneer+4) & 1):
            continue
        for enter in _ENTER.finditer(boot, pos+20, pos+44):
            # The intervening instructions in the older form only update
            # status bytes. Reject other instructions or a broken fallthrough.
            gap = boot[pos+20:enter.start()]
            if gap and not re.fullmatch(rb'\x00\x20\x28\x70.\x48\x87\x70\x80\xf8\x03\x80', gap, re.S):
                continue
            if sites.get(enter.start()+2) == base+17:
                targets.add(base)
    if len(targets) == 1:
        return targets.pop()


def linked(boot, body):
    """The caller checks the boot extension separately. The block has no own VA."""
    if not needs_boot(body) or not (end := _executable_end(body)):
        return None
    if body.startswith(b'SM2267'):
        if not boot.startswith(b'67AABTP0') or b'SM2267AADRAM\0' not in boot:
            return None
    elif not boot.startswith(b'65AABTP0'):
        return None
    refs = _literals(boot, 0, len(boot)-16)
    base = _destination(boot, refs)
    if base is None:
        return None
    # Match the code at this entry to the boot variant, independently of
    # its tag and the address loaded into R1.
    local = _literals(body, 16, 512)
    shared = {addr for addr in local.keys() & refs.keys() if 0x30000 <= addr < 0x40000}
    if len(shared) < 4:
        return None
    callees = thumb_callees(body, base, 16, end)
    if len(callees) < 12:
        return None
    entries = dict.fromkeys([base+16, *sorted(callees)[:64]], True)
    candidate = arm_candidate(base+16, entries, callees | {base+16},
                              f'Boot transfer of {SIZE} bytes and BLX to destination+16, '
                              f'{len(shared)} shared literals and {len(callees)} local Thumb BL targets', thumb=True)
    candidate.update(code_scope='boot_loader', regions=[region(16, end-16, base+16)])
    return candidate
