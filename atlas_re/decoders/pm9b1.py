"""Mirrored A32 loader descriptor observed in Samsung PM9B1 packages."""
import re
import struct

from .api import Bank, Format, Framing, Layout
from ..common import IntegrityError
from ..mapping.arm_vectors import arm_candidate, branch, word_at


_HEADER = struct.Struct('<8I')
_SLOT = 0x4000
_TAG = 0x101005a


def _header(data, offset):
    if offset + _HEADER.size > len(data):
        raise ValueError('truncated PM9B1 descriptor')
    words = _HEADER.unpack_from(data, offset)
    if sum(words[:7]) & 0xffffffff != words[7]:
        raise IntegrityError('PM9B1 header checksum mismatch')
    return words


def _loader(body, base, entry, *, mirrored=True):
    # The descriptor alone is not sufficient. Check an A32 entry that sets
    # CPSR, loads SP from the following literal, then branches to a prologue.
    boot = entry-base
    if not (0 <= boot <= len(body)-16 and boot % 4 == 0):
        raise ValueError('PM9B1 entry outside loader')
    mode, stack, jump, sp = struct.unpack_from('<4I', body, boot)
    if ((mode, stack) != (0xe321f0d3, 0xe59fd000) or jump >> 24 != 0xea
            or not base < sp < base + (1 << 20)):
        return None

    def prologue(pos):
        return 0 <= pos <= len(body)-4 and word_at(body, pos) & 0xffffc000 == 0xe92d4000

    startup = branch(jump, boot+8)
    if not prologue(startup):
        return None
    callees, strings = set(), set()
    for pos in range(0, len(body), 4):
        word = word_at(body, pos)
        if word >> 24 == 0xeb:
            target = branch(word, pos)
            if prologue(target):
                callees.add(base+target)
        if base <= word <= base+len(body)-7 and re.match(rb'[ -~]{6,}', body[word-base:word-base+7]):
            strings.add(word)
    if len(callees) < 8 or len(strings) < 4:
        return None
    entries = dict.fromkeys([entry, base+startup, *sorted(callees)[:96]], False)
    evidence = 'Mirrored A32 boot descriptor' if mirrored else 'Stack literal just above image'
    return arm_candidate(base, entries, entries,
                         evidence + ', in-range literal strings, CPSR setup and local calls to PUSH')


def standalone_loader(body):
    """A detached stage has no boot descriptor. Verify its stack, strings, calls and entry."""
    if not 1024 <= len(body) < 65536 or len(body) % 4:
        return None
    pattern = struct.pack('<2I', 0xe321f0d3, 0xe59fd000)
    boot = body.find(pattern, 0, 2048)
    if (boot < 0 or boot % 4 or boot+16 > len(body)
            or body.find(pattern, boot+1, 2048) >= 0):
        return None
    sp = word_at(body, boot+12)
    base = sp & ~0xffff
    if not base or sp % 4 or not 0 < sp-base-len(body) <= 4096:
        return None
    candidate = _loader(body, base, base+boot, mirrored=False)
    if candidate:
        return dict(candidate, code_scope='boot_loader')


def parse(data):
    if not (data.startswith(b'\x5a\x00\x02\x00') and data[32:36] == b'[\0\0\0'
            and data[44:48] == b'\x4d\x14\0\0' and data[88:92] == struct.pack('<I', _TAG)):
        return None
    _, reserved, used, offset, _, _, trailer, _ = _header(data, 0)
    if (offset != 32 or offset+reserved != len(data) or not _SLOT < trailer < used <= reserved
            or data[offset+trailer:offset+trailer+4] != b'GISD'):
        raise ValueError('PM9B1 size or trailer mismatch')
    mirror = _header(data, 88)
    if mirror != _header(data, _SLOT):
        raise ValueError('PM9B1 loader descriptor mismatch')
    _, length, relative, header, base, entry, _, _ = mirror
    start = _SLOT + relative
    end = start + length
    if (header != 256 or relative < header or length < 16 or length > 1 << 20
            or (relative | length | base) & 3 or base+length > 2**32 or end > trailer+offset
            or data[_SLOT+32:start].strip(b'\xff')):
        raise ValueError('invalid PM9B1 loader extent')
    candidate = _loader(data[start:end], base, entry)
    bank = Bank(start, length, 'loader.bin', candidate, _SLOT, base)
    return Layout('pm9b1_loader', (bank,), directory=True, code_scope='boot_loader')


def _size(data, at):
    if data[at:at+4] == b'\x5a\0\x02\0':
        return 32 + word_at(data, at+4)


PM9B1 = Format('pm9b1', parse, (Framing(struct.pack('<I', _TAG), 88, _size),))
