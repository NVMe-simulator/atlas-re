"""Passive EXM04B6Q file transport and two observed image directories."""
from functools import lru_cache
from pathlib import Path
import struct
import sys

from ..common import RESOURCES, command, digest, read_json

HELPER = Path('/opt/atlas-tools/samsung-magic.py')
HELPER_SHA = '82b98defccb6c73ab35c90d23ddb5d4839a48b849828032418f18686c0c49408'


@lru_cache(maxsize=1)
def known_members():
    return read_json(RESOURCES / 'exm04b6q.json')


def unpack(data, row, work):
    if not HELPER.is_file() or digest(HELPER.read_bytes()) != HELPER_SHA:
        raise ValueError('EXM04B6Q: pinned offline format reader missing or changed; build the Atlas image')
    out = command([sys.executable, '-I', str(HELPER)], work, stdin=data, timeout=60, max_bytes=len(data)+1024)
    if len(out) != row['size'] or digest(out) != row['sha256']:
        raise ValueError('EXM04B6Q: decoded member identity mismatch')
    return out


def directory(data):
    if len(data) != 0x100000:
        return None
    u32 = lambda p: struct.unpack_from('<I',data,p)[0]
    rows = []
    if data.startswith(b'SAMSUNG_SSD_BIN\0') and data[20:28] == b'EXM04B6Q':
        if u32(60) != 512 or u32(64) != len(data) or u32(76) != 4:
            raise ValueError('EXM section header lengths')
        p, cursor = 0x100, 512
        for group in range(4):
            count = u32(p); p += 4
            if not 1 <= count <= 4 or p + 16*count > 0x1fc:
                raise ValueError('EXM section count')
            for _ in range(count):
                owner, offset, size, address = struct.unpack_from('<4I',data,p)
                if owner != group or offset+512 != cursor or not size or size%512 or size > len(data)-cursor:
                    raise ValueError('EXM contiguous extent mismatch')
                rows.append(dict(table_offset=p, offset=cursor, size=size, transport_address=address))
                p += 16; cursor += size
    elif data[0x2000:0x2028] == b'FW_IMAGE_META_SIGNATURE_________EXM04B6Q':
        for p in range(0x2040,0x2108,20):
            a,n,blocks,first,flag = struct.unpack_from('<5I',data,p)
            if (a,n,blocks,first,flag) in ((0,0,0,0,0),(0,0x666666,0xcccccccc,0xcccccccc,1)):
                continue
            if flag != 1 or not a or not n or (n+31)//32 != blocks or not 1 <= first < first+blocks <= 64:
                raise ValueError('EXM META sector/slot mismatch')
            rows.append(dict(table_offset=p, offset=first*16384, size=n*512, transport_address=a))
        if len(rows) != 7:
            raise ValueError('EXM META has unexpected section count')
    else:
        return None
    rows.sort(key=lambda r:r['offset'])
    if any(a['offset']+a['size']>b['offset'] for a,b in zip(rows,rows[1:])):
        raise ValueError('EXM overlapping sections')
    return rows


def bank_map(data, address):
    """Use reset/exception branches and matching absolute & relative calls, not storage VA alone."""
    if len(data)<512 or len(data)%4:
        return None
    vec = struct.unpack_from('<8I',data)
    if vec[5] not in (0xe320f000,0xe1a00000) or any(v>>24!=0xea for i,v in enumerate(vec) if i!=5):
        return None
    targets = [i*4+8+4*((v&0x7fffff)-(v&0x800000)) for i,v in enumerate(vec) if i!=5]
    if min(targets)<0 or max(targets)>len(data)-4 or not 32<=targets[0]<512:
        return None
    words = set(w for w, in struct.iter_unpack('<I',data))
    # BL or BLX from the local instruction stream; keep Thumb BL destinations.
    calls = set()
    for i in range(0,len(data)-3,2):
        a,b = struct.unpack_from('<HH',data,i)
        if a&0xf800==0xf000 and b&0xd000==0xd000:
            s=a>>10&1
            imm=(s<<24) | ((1^(b>>13&1)^s)<<23) | ((1^(b>>11&1)^s)<<22) | ((a&1023)<<12) | ((b&2047)<<1)
            calls.add(i+4+imm-(s<<25))
    maps=[]
    for base in dict.fromkeys((0,address)):
        hits={w-1 for w in words if w&1 and 0x40 < w-base < len(data)-3 and data[w-base]==0xb5}
        both={v for v in hits if v-base in calls}
        if len(hits)<8 or len(both)<2:
            continue
        modes={a:True for a in sorted(hits)[::max(1,len(hits)//16)][:20]}
        modes.update({a:True for a in sorted(both)[:8]})
        modes.update({base+a:False for a in (0,*targets)})
        maps.append(dict(isa='ARM',language='ARM:LE:32:v7',endian='little',base=base,entry=base,
                         thumb=False,seeds=sorted(modes),seed_modes={str(k):v for k,v in modes.items()},
                         anchors=len(both),score=1.1,pointer_targets=sorted(hits),
                         reason='EXM counted section; exception targets; local BL targets also referenced '
                                'by absolute Thumb pointers landing on PUSH'))
    return maps[0] if len(maps)==1 else None
