"""Replay a complete read-only 64-entry range scan from EXM04B6Q_10170217."""
from hashlib import sha256
import json
from pathlib import Path
import struct
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_MEM_READ
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_SP


DIGEST='6d0ce0f6828c96338c8afd1e0bd54a42fa87fffbf92a7def3c25ce3842433454'
ENTRY, STACK, STOP = 0x1063e,0x201000,0x300000


def model(query, slots):
    start,n=query; lo,hi=start>>3,(start+n-1)>>3
    seen=[]
    for i in sorted(slots,key=lambda i:(i//32,-(i%32))):
        seen.append(i); origin,length,kind,ready=slots[i]
        if ready!=1 and length==0:return 'wait',seen
        if kind!=0x61 and max(lo,origin>>3)<=min(hi,(origin+length-1)>>3):return 1,seen
    return 0,seen


def replay(record):
    raw=bytes.fromhex(record['evidence']['scan']['hex'])
    if sha256(raw).hexdigest()!=DIGEST:raise ValueError('range scan identity mismatch')
    base,=struct.unpack_from('<I',raw,0x106dc-ENTRY)
    examples={};cases=0; orders=set()
    def run(query,slots):
        nonlocal cases
        mask=sum(1<<i for i in slots);state=bytearray(520)
        for i,desc in slots.items():struct.pack_into('<IHBB',state,i*8,*desc)
        struct.pack_into('<Q',state,512,mask)
        u=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
        for page in (ENTRY&~4095,base&~4095,STACK-4096,STOP):u.mem_map(page,4096)
        u.mem_write(ENTRY,raw);u.mem_write(base,bytes(state));u.reg_write(UC_ARM_REG_SP,STACK)
        u.reg_write(UC_ARM_REG_LR,STOP|1);u.reg_write(UC_ARM_REG_R0,query[0]);u.reg_write(UC_ARM_REG_R1,query[1]);seen=[]
        def read(uc,t,a,n,v,d):
            if base<=a<base+512 and (a-base)%8==7 and n==1:seen.append((a-base)//8)
        u.hook_add(UC_HOOK_MEM_READ,read);u.emu_start(ENTRY|1,STOP,count=3500)
        pc=u.reg_read(UC_ARM_REG_PC)
        answer='wait' if pc in (0x10682,0x10684,0x10686,0x10688,0x1068a) else u.reg_read(UC_ARM_REG_R0)
        if (answer,seen)!=model(query,slots) or (answer!='wait' and pc!=STOP) or bytes(u.mem_read(base,520))!=state:
            raise ValueError(f'EXM range mismatch for {query}, {slots}, result {answer}/{pc:#x}/{seen}')
        cases+=1;orders.add(tuple(seen));return dict(result=answer, visited=seen)
    for s in (0,1,7,8,15,16,24,32):
        for n in (1,8,17):
            for k in (0,0x61):run((s,n),{31:(7,1,k,1),2:(16,4,0,0),63:(32,8,0,1)})
    for i in range(64):run((0,1),{i:(32,1,0,1)})
    examples['same_group']=run((0,1),{4:(7,1,0,1)})
    examples['next_group']=run((0,1),{4:(8,1,0,1)})
    examples['word_then_msb']=run((0,1),{i:(32,1,0,1) for i in (0,31,32,63)})
    examples['wait']=run((0,1),{2:(16,0,0,0)});run((0,1),{})
    return dict(cases=cases,observed_orders=len(orders),examples=examples,
                scope='Positive nonwrapping query lengths; stable slot fields. No external completion, NAND or timing model.')


if __name__=='__main__':
    print(json.dumps(replay(json.loads(Path(__file__).with_name('evidence.json').read_text())),indent=2))
