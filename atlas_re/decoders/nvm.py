"""Independently checksummed 0x5A boot records and 0x99 per-core images."""
import struct
import zlib

from .api import Bank, Format, Framing, Layout
from ..mapping.arm_vectors import arm_candidate, branch, literal_vectors, thumb_push, word_at
from ..common import IntegrityError

_HEADER = struct.Struct('<8I')


def _record(data, at):
    if at+32 > len(data):
        raise ValueError('truncated boot record')
    kind, length, size, offset, base, entry, _, _ = _HEADER.unpack_from(data, at)
    if (kind & 255 not in (0x5a, 0x99) or offset != 32 or base != entry or size < 4 or
            length-size not in (1, 4) or at+offset+length > len(data) or base+size > 2**32):
        raise ValueError('boot record header or size mismatch')
    if sum(data[at:at+31]) & 255 != data[at+31]:
        raise IntegrityError('boot record header byte checksum mismatch')
    stop = at + offset + length
    # The 0x2005A tag has a different representation. Do not treat it as a
    # plaintext section or apply the payload checksum from 0x1005A.
    if kind != 0x2005a and sum(memoryview(data)[at+offset:stop-1]) & 255 != data[stop-1]:
        raise IntegrityError('boot record payload checksum mismatch')
    return kind, base, memoryview(data)[at+offset:at+offset+size], stop


def _pointers(source, target, base):
    return {w-1 for w, in struct.iter_unpack('<I', source[:min(2 << 20, len(source)&~3)])
            if w&1 and thumb_push(target, w-1-base)}


def _far_bank(local, body, base):
    if len(body) < 64 or not base:
        return None
    # Absolute veneers link back to the paired low image. Require Thumb
    # prologues in both directions independently of the transport address.
    if any(word_at(body, pos) != 0xe51ff004 for pos in range(0, 32, 8)):
        return None
    reverse = set()
    # Thumb veneers can interrupt the A32 sequences. Look at aligned
    # instructions throughout the prefix and count each low target once.
    for pos in range(0, min(len(body)-7, 2048), 4):
        if word_at(body, pos) != 0xe51ff004:
            continue
        ptr = word_at(body, pos+4)
        if ptr&1 and thumb_push(local, ptr-1):
            reverse.add(ptr-1)
    pointers = _pointers(local, body, base)
    if len(reverse) < 5 or len(pointers) < 5:
        return None
    return arm_candidate(base, dict.fromkeys(sorted(pointers)[:80], True), pointers,
                      'Absolute calls to the low bank and reverse Thumb pointers at the declared high VA', thumb=True)


def _bootstrap(body, base):
    """Small A32 stage with a version accessor and a local Thumb division stub."""
    if not 384 <= len(body) <= 4096 or base % 4 or branch(word_at(body, 16), 16) != 24:
        return None
    data = bytes(body)
    # ADR r2, version / LDM / STR pair / STRB / BX LR, then a second
    # accessor whose literal points at another copy of that same record.
    code = struct.pack('<7I', 0xe28f2020, 0xe3a03000, 0xe8920006, 0xe5801000,
                       0xe5802004, 0xe5c03008, 0xe12fff1e)
    fn = data.find(code, 32)
    version = fn+40
    if (fn < 0 or fn % 4 or version+60 > len(data)
            or struct.unpack_from('<3I', data, fn+28) != (0xe59f0010, 0xe590001a, 0xe12fff1e)
            or word_at(data, version+12) != base+version+52
            or data[version:version+8] != data[version+52:version+60]
            or not all(32 <= c < 127 for c in data[version:version+8])):
        return None
    target = version+16
    # A direct BLX in the reset routine changes the ISA at UDIV / BX LR.
    if (data[target:target+6] != bytes.fromhex('b0fbf1f07047') or
            not any(data[site+3] == 0xfa and branch(word_at(data, site), site) == target
                    for site in range(24, fn, 4))):
        return None
    entries = dict.fromkeys((base, base+8, base+24, base+fn, base+fn+28), False)
    entries[base+target] = True
    return arm_candidate(base, entries, {base, base+8, base+24, base+target},
                         'Checked reset literal and version pointer, A32 reset branch and BLX to Thumb UDIV')


def _loader(body, base):
    if (len(body) < 32 or struct.unpack_from('<5I', body)[:4] != (0xe51ff004, base+8, 0xe321f0d3, 0xe59fd000)
            or word_at(body, 16) >> 24 != 0xea
            or not 24 <= branch(word_at(body, 16), 16) <= len(body)-4):
        return None
    pointers = _pointers(body, body, base)
    if len(pointers) < 4:
        return _bootstrap(body, base)
    entries = {base: False, base+8: False}
    entries.update(dict.fromkeys(sorted(pointers)[:48], True))
    return arm_candidate(base, entries, pointers | {base+8},
                      'Boot loader reset literal, CPSR setup and independent local Thumb pointers')


def _serial_size(data, start):
    """Three records with a separately checksummed CDEF tail."""
    at = start
    for kind in (0x1005a, 0x1005a, 0x2005a):
        if at+32 > len(data) or word_at(data, at) != kind or word_at(data, at+12) != 32:
            return None
        end = at-start + 32 + word_at(data, at+4)
        at = start + ((end+511)&~511)
    trailer = ((end+15)&~15)+0x300
    if data[start+trailer:start+trailer+4] == b'CDEF':
        return (trailer+8+511)&~511


def _core_size(data, start):
    if data[start+40:start+44] != b'RSA2':
        return None
    # The word at the end of a 4-KiB page covers bytes after the first page.
    # Accumulate incrementally to avoid hashing the same prefix at every page.
    reg = 0
    lo = 4096
    for size in range(8192, min(len(data)-start, 16 << 20)+1, 4096):
        field = start+size-4
        reg = zlib.crc32(memoryview(data)[start+lo:field], reg)
        if reg == word_at(data, field):
            return size
        lo = size-4


def _serial(data):
    banks = []
    at = 0
    for _ in range(32):
        kind, base, body, stop = _record(data, at)
        if kind == 0x2005a:
            # In the three-record layout only the final header is checked.
            # Preserve the complete encoded extent including the extra byte.
            if len(banks) == 2 and stop < len(data):
                banks.append(Bank(at+32, stop-at-32, 'stored.bin', table_offset=at))
                if len(data)-stop > 15 or any(data[stop:]):
                    field = ((stop+15)&~15)+0x304
                    if (_serial_size(data, 0) != len(data) or any(data[field+4:])
                            or sum(memoryview(data)[:field]) & 0xffffffff != word_at(data, field)):
                        raise IntegrityError('CDEF footer or package byte sum mismatch')
            break
        if kind != 0x1005a:
            raise ValueError('unexpected boot record type')
        banks.append(Bank(at+32, len(body), f'loader_{at:x}.bin', _loader(body, base), at, base))
        at = (stop + 511) & ~511
        if at >= len(data) or data[at] != 0x5a:
            break
    return Layout('serial_boot_records', tuple(banks), directory=True, code_scope='boot_loader')


def _cores(data):
    kind, base, body, stop = _record(data, 4096)
    if kind != 0x5a:
        raise ValueError('missing boot record')
    # The boot processor has a local alias. Accept it only when the reset
    # sequence, literal vectors and independent callbacks agree there.
    local = base & 0xfffff
    boot = literal_vectors(body, local, 0xe320f000) if len(_pointers(body, body, local)) >= 3 else None
    banks = [Bank(4096+32, len(body), 'boot.bin', boot, 4096, base)]
    for at in range((stop+511)&~511, min(len(data)-31, stop+65536), 512):
        if word_at(data, at) == 0x99 and word_at(data, at+12) == 32:
            break
    else:
        raise ValueError('missing core directory')
    for core in range(16):
        tag = 0x99 | (core << 8)
        if at+32 > len(data) or word_at(data, at) != tag:
            if at+4 <= len(data) and data[at] == 0x99:
                raise ValueError('nonconsecutive core tags')
            break
        start = at
        _, base, low, at = _record(data, start)
        if base:
            raise ValueError('expected zero-based local vector record')
        candidate = literal_vectors(low, 0, 0xe320f000)
        banks.append(Bank(start+32, len(low), f'core{core}_local.bin', candidate, start, base))
        for name in ('data', 'high'):
            start = at
            kind, base, body, at = _record(data, start)
            if kind != tag:
                raise ValueError('inconsistent core record owner')
            c = _far_bank(low, body, base) if candidate and name == 'high' else None
            banks.append(Bank(start+32, len(body), f'core{core}_{name}.bin', c, start, base))
    if at < len(data) and (len(data)%4096 or len(data)-at < 4 or data[at:-4].strip(b'\xff')
                          or zlib.crc32(memoryview(data)[4096:-4]) != word_at(data, len(data)-4)):
        raise IntegrityError('NVM package padding or CRC mismatch')
    return Layout('nvm_core_records', tuple(banks), directory=True)


def parse(data):
    if data.startswith(b'nvm\0\x00\x04\x00\x00') and data[40:44] == b'RSA2':
        return _cores(data)
    if data.startswith(b'\x5a\x00\x01\x00') and data[12:16] == b'\x20\0\0\0':
        return _serial(data)
    return None


NVM_RECORDS = Format('nvm_records', parse, (Framing(b'nvm\0\x00\x04\x00\x00', 0, _core_size),
                                            Framing(b'\x5a\x00\x01\x00', 0, _serial_size)))
