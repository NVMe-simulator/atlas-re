"""Registration for the two verified Samsung deliveries, not all .enc files."""
from pathlib import Path

from . import cxm830, exm850
from .api import Bank, Decoder, Layout, Member


def cxm_layout(data, _name):
    return Layout('cxm830_banks', tuple(
        Bank(lo, hi-lo, f'cxm_bank_{lo:x}.bin', cxm830.bank_map(data[lo:hi]))
        for lo,hi in cxm830.BANK_EXTENTS))


def exm_layout(data, name):
    if data.startswith(b'PK\x03\x04'):
        return None   # return to ordinary ZIP extraction; entries can have their own transforms
    rows = exm850.directory(data)
    if not rows:
        raise ValueError('unrecognized directory in a pinned EXM image')
    banks=[]
    for row in rows:
        a, n = row['offset'], row['size']
        banks.append(Bank(a,n,f'{Path(name).stem}_{a:x}.bin',exm850.bank_map(data[a:a+n],row['transport_address']),
                          row['table_offset'],row['transport_address']))
    return Layout('exm04b6q_sections',tuple(banks),directory=True)


def samsung_decoders():
    members = {k: Member(v['out'],v['size'],v['sha256']) for k,v in exm850.known_members().items()}
    return (
        Decoder('cxm830',{cxm830.ENCODED_SHA256:Member('CXM03B1Q.normalized.bin',0x80000,cxm830.NORMAL_SHA256)},
                lambda data, member, work: cxm830.normalize_member(data),cxm_layout),
        Decoder('exm04b6q',members,
                lambda data, member, work: exm850.unpack(data,{'size':member.size,'sha256':member.sha256},work),exm_layout,
                package_depths={'3e1dc64a4bf313ba8891191f228156ed3cd96549f9f8415a32b7a5a802974df1':7}),
    )
