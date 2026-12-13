"""Bounded, passive package/overlay recognition. File offsets are never VAs."""
import hashlib
import re
import struct

from ..mapping.arm_vectors import thumb_entry
from ..common import IntegrityError


def archive_kind(data):
    if data.startswith(b'MSCF\0\0\0\0'):
        return 'cab'
    # FAT12/16 boot record: jump, boot signature, BPB geometry and extent.
    if (len(data) >= 512 and data[0] in (0xeb, 0xe9) and data[510:512] == b'\x55\xaa'
            and data[54:62] in (b'FAT12   ', b'FAT16   ')):
        sector = int.from_bytes(data[11:13], 'little')
        sectors = int.from_bytes(data[19:21], 'little') or int.from_bytes(data[32:36], 'little')
        if sector in (512, 1024, 2048, 4096) and sectors and sector*sectors <= len(data) and data[16] in (1, 2):
            return 'fat'
    return None


def digest_directory(data):
    """64-byte <tag,offset,length,reserved,SHA384> records; validate ALL rows.
    Bound total hashed data; allow exact aliases, never partial overlaps.
    Only recognize the directory variant with its identifying header.
    """
    if not re.fullmatch(rb'SM[0-9A-Z]{6}HEAD', data[244:256]):
        return None
    rows, seen = [], {}
    for pos in range(256, min(2048, len(data)-63), 64):
        record = data[pos:pos+64]
        if record in (b'\xff'*64, bytes(64)):
            break
        tag, start, size, reserved = struct.unpack_from('<4I', record)
        stop = start + size
        key = start, stop
        if reserved or start < 2048 or not size or stop > len(data):
            raise ValueError('invalid SHA384 section extent')
        if key not in seen:
            if any(start < b and a < stop for a,b in seen):
                raise ValueError('overlapping SHA384 sections')
            seen[key] = hashlib.sha384(memoryview(data)[start:stop]).digest()
        if seen[key] != record[16:]:
            raise IntegrityError('section SHA384 mismatch')
        rows.append(dict(tag=tag, offset=start, size=size, sha384=record[16:].hex()))
    if not rows:
        raise ValueError('empty SHA384 directory')
    return rows


def arm_banks(data, *, standalone=False):
    """Sector-aligned A32 B vectors, plus an absolute IRQ literal agreeing with
    the relative vector AND a startup LDR pc whose literal points inside the
    bank. Competing banks are separate modules. No claim about peripheral RAM.
    """
    candidates = []
    for start in range(0, len(data)-40, 512):
        if data[start+3] != 0xea:
            continue
        words = struct.unpack_from('<8I', data, start)
        if any(w >> 24 != 0xea for w in words):
            continue
        targets = [4*i+8 + 4*((w & 0x7fffff)-(w & 0x800000)) for i,w in enumerate(words)]
        base = struct.unpack_from('<I',data,start+36)[0] - targets[6]
        if not (0 <= base <= 0xffffffff and base % 4096 == 0 and min(targets) >= 0
                and 32 <= targets[0] <= 4096 and 64 <= targets[6] < 2**20 and len(set(targets)) >= 4):
            continue
        candidates.append((start, base, targets))
        if len(candidates) > 16:
            return []
    result = []
    if standalone and (len(candidates) != 1 or candidates[0][0] != 0 or len(data) > 1 << 20):
        return []
    for i, (start, base, targets) in enumerate(candidates):
        # Never project an unbounded tail. Last bank's extent is provisional;
        # only use up to the nearest observed spacing (or a bounded first island).
        spans = [b[0]-a[0] for a,b in zip(candidates, candidates[1:])]
        n = len(data) if standalone else min(len(data)-start, min(spans) if spans else (max(targets)+4096+511)//512*512, 2**20)
        if max(targets) >= n or base+n > 2**32:
            continue
        reset, modes, literal_sites = targets[0], {}, []
        for pc in range(reset, min(n-8, reset+2048), 4):
            # LDR pc,[pc,#-4] followed by the absolute branch destination.
            if data[start+pc:start+pc+4] != b'\x04\xf0\x1f\xe5':
                continue
            word = struct.unpack_from('<I',data,start+pc+4)[0]; dest = word & ~1
            if base+32 <= dest < base+n-4 and len(set(data[start+dest-base:start+dest-base+4])) > 1:
                modes[dest] = bool(word & 1); literal_sites.append(pc+4)
        if not modes:
            continue
        # The compiler can place a PC-relative LDR immediately before PUSH.
        corroboration = set()
        body = memoryview(data)[start:start+n]
        for (w,) in struct.iter_unpack('<I',body[:n&~3]):
            off = (w & ~1)-base
            if w & 1 and thumb_entry(body, off):
                corroboration.add(w-1)
        if len(corroboration) < 3:
            continue
        modes.update({a:True for a in sorted(corroboration)[::max(1,len(corroboration)//16)][:20]})
        modes.update({base+x:False for x in [0,*targets]})
        seeds = list(dict.fromkeys([base,*sorted(modes)]))
        result.append((start,n,dict(isa='ARM', language='ARM:LE:32:v7', endian='little', base=base,
            entry=base, seeds=seeds, thumb=False, seed_modes={str(k):v for k,v in modes.items()},
            pointer_targets=sorted(corroboration), score=1.1, anchors=len(corroboration),
            reason='relative IRQ target agrees with absolute word; startup PC literal; Thumb pointer/prologue matches',
            irq_literal_offset=36, startup_literal_offsets=literal_sites)))
    return result


def vendor_envelope(data):
    magic = b'CODE BLOCK\x55\xaa\xaa\x55\x00\xff'
    if data.startswith(magic):
        from .phison_layout import detached_header, single_header
        if single_header(data) or detached_header(data):
            return 'phison_code_blocks', [0]
        offsets = [i for i in range(0,len(data)-31,512) if data.startswith(magic,i)
                   and re.fullmatch(rb'PS[0-9]{4}',data[i+24:i+30])][:128]
        if len(offsets) >= 2 and offsets[0]==0:
            return 'phison_code_blocks', offsets
    if data.startswith(b'FLUF Format 002\nCreated ') and b'\x1a' in data[:512]:
        return 'fluf002', [0]
    return None


def _ymtc_extents(data, count):
    """V001 with two counts, a packed body and a separate offset table.

    The logical sector ranges reserve 16 KiB units. The final unit of a
    section can be short. Only the primary sections are covered by +0x270.
    """
    extra = struct.unpack_from('<H', data, 20)[0]
    if not (1 <= count <= count + extra <= 32 and data[0x1000:0x1010] == b'LOADER_CERT_TAG1'):
        raise ValueError('invalid YMTC FWTAG counts or loader tag')
    rows = []
    cursor = 0x2000
    previous = None
    for i in range(count + extra):
        table = 0x70 + 16*i
        first, last, n, va, flags = struct.unpack_from('<HHIII', data, table)
        off = struct.unpack_from('<I', data, 0x290 + 4*i)[0]
        if (off != cursor or not n or n % 4096 or off+n > len(data) or va+n > 2**32
                or last-first+1 != (n+16383)//16384 or previous is not None and first != previous+1
                or flags >> 16 != 0xffff or (flags & 0xffff == 0) != (i >= count)):
            raise ValueError('YMTC FWTAG extent/offset mismatch')
        rows.append(dict(offset=off, size=n, transport_address=va, table_offset=table))
        previous = last
        cursor += n
    if cursor != len(data):
        raise ValueError('YMTC FWTAG trailing bytes outside directory')
    end = rows[count-1]['offset'] + rows[count-1]['size']
    if hashlib.sha256(memoryview(data)[0x2000:end]).digest() != data[0x270:0x290]:
        raise IntegrityError('YMTC FWTAG primary SHA256 mismatch')
    return rows


def mas_directory(data):
    """Observed V001 extent list. Cross-check mirrored (address,size) table,
    contiguous file extents and counted 16-KiB units. Addresses may alias
    across processors/overlays; do not make a single flat Ghidra program.
    """
    if not data.startswith(b'MAS09_FWTAG_V001'):
        return None
    if len(data)<4096:raise ValueError('truncated FWTAG header')
    count=struct.unpack_from('<H',data,18)[0]
    if data[0x400:0x410] == b'YMTC_AUTH_VER001':
        return _ymtc_extents(data, count)
    if not 1<=count<=30 or count!=struct.unpack_from('<I',data,0x420)[0]:
        raise ValueError('FWTAG directory count mismatch')
    rows=[];cursor=4096
    for i in range(count):
        first,last,n,va,off=struct.unpack_from('<HHIII',data,0x70+16*i)
        if ((va,n)!=struct.unpack_from('<II',data,0x430+8*i) or last<first or n!=(last-first+1)*16384 or
                off!=cursor or off+n>len(data) or va+n>2**32):
            raise ValueError('FWTAG extent/mirror mismatch')
        rows.append(dict(offset=off,size=n,transport_address=va));cursor+=n
    if cursor!=len(data):raise ValueError('FWTAG trailing bytes outside directory')
    return rows


def literal_vector_bank(data, transport_base):
    # The second processor may see its vectors at a local alias. Only offer
    # such a map with local literal destinations AND matching pointer words.
    if len(data)<128 or data[:32]!=bytes.fromhex('18f09fe5')*8:return None
    targets = struct.unpack_from('<8I', data, 32)
    # Sample at most 2 MiB. Never allocate one Python integer per firmware word.
    words = memoryview(data)[:min(2 << 20, len(data) & ~3)]
    for base in dict.fromkeys((transport_base,0)):
        valid={w for w in targets if base+64 <= (w&~1)<base+len(data)-4}
        if targets[0] not in valid or len(valid)<3:continue
        modes={base+i:False for i in range(0,32,4)}; pointers={}
        independent = set()
        for i, (w,) in enumerate(struct.iter_unpack('<I', words)):
            off=(w&~1)-base
            if not 0<=off<len(data)-4:continue
            thumb=bool(w&1)
            if ((thumb and (data[off+1]==0xb5 or data[off:off+2]==b'\x2d\xe9')) or
                    (not thumb and off%4==0 and data[off+2:off+4]==b'\x2d\xe9')):
                pointers[w&~1]=thumb
                if i >= 16: independent.add(w & ~1)
        if len(independent)<3:continue
        modes.update({a:pointers[a] for a in sorted(pointers)[::max(1,len(pointers)//20)][:24]})
        modes.update({w&~1:bool(w&1) for w in valid});seeds=sorted(modes)
        return dict(isa='ARM',language='ARM:LE:32:v7',endian='little',base=base,entry=base,
                    seeds=seeds,seed_modes={str(k):v for k,v in modes.items()},thumb=False,
                    anchors=len(valid),score=1.1,pointer_targets=sorted(pointers)[:128],
                    reason='dual extent tables; A32 literal vectors and independent callable pointer matches')
    return None
