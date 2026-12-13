"""Read-only recognition of the CXM03B1Q medium; no generic .enc handler."""
import hashlib
import struct

# The byte representation in this particular member folds the upper nibble;
# byte order, lower nibble and length are unchanged. Only the pinned revision
# has a verified bank layout. Do not apply a plausible transform to siblings.
ENCODED_SHA256 = '0799a3352871b4812219e17aab0a4f1f90e3f83828de7409e11fbe8e66d30690'
NORMAL_SHA256 = 'e5ccbea77c48b535525cf394240f454c00aaba1928707fad8dd060b9c38fb5ba'
_TABLE = bytes(((v >> 5 if v & 16 else 15 - (v >> 5)) << 4) | (v & 15) for v in range(256))
BANK_EXTENTS = ((0x8000, 0x20000), (0x20000, 0x40000), (0x40000, 0x60000))


def normalize_member(data):
    if len(data) != 0x80000 or hashlib.sha256(data).hexdigest() != ENCODED_SHA256:
        return None
    result = data.translate(_TABLE)
    if hashlib.sha256(result).hexdigest() != NORMAL_SHA256 or result[0x13804:0x1380c] != b'CXM03B1Q':
        raise ValueError('CXM03B1Q normalization differs from verified release')
    return result


def bank_map(data):
    """Local map at zero. Branch at reset, absolute Thumb startup, names and pointers."""
    if len(data) < 0x300 or len(data) % 4:
        return None
    words = struct.unpack_from('<7I',data)
    if words != (0xea000022, *([0xea000011]*4), 0xeafffffe, 0xea000010):
        return None
    if struct.unpack_from('<2I', data, 0x264) != (0xe59f0060,0xe12fff10):
        return None
    start, = struct.unpack_from('<I',data,0x2cc)  # LDR r0, [pc, #96]; BX r0
    dest = start & ~1
    if not start & 1 or dest+4 > len(data) or data[dest+1] & 0xf8 != 0xf0 or data[dest+3] & 0xd0 != 0xd0:
        return None
    pointers = set(w for w, in struct.iter_unpack('<I',data))
    for name in (b'Handle_CpuInt\x00', b'Handle_ParErrInt\x00', b'Handle_WDInt\x00'):
        off = data.find(name)
        if off < 0 or off not in pointers:
            return None
    functions = {}
    for word in sorted(pointers):
        off = word & ~1
        if off < 0x100 or off+4 > len(data):
            continue
        if word & 1 and data[off+1] == 0xb5:
            functions[off] = True
        elif not word & 3 and data[off+2:off+4] == b'\x2d\xe9':
            functions[off] = False
    if len(functions) < 3:
        return None
    modes = {a:functions[a] for a in list(functions)[::max(1,len(functions)//24)][:32]}
    modes.update({a:False for a in (0,0x50,0x54,0x58,0x5c,0x60,0x90)})
    modes[dest] = True
    return dict(isa='ARM', language='ARM:LE:32:v7', endian='little', base=0, entry=0,
                seeds=sorted(modes), thumb=False, seed_modes={str(k):v for k,v in modes.items()},
                pointer_targets=sorted(functions), anchors=len(functions), score=1.1,
                reason='CXM exception branches; reset loads absolute Thumb entry; three absolute '
                       'handler-name pointers and independent callable pointer/prologue matches at base zero')
