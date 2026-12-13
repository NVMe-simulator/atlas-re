"""Bounded Identify writers from two BOOT2 slots and one SSSTC NVMe slot."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import struct

from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R8


def replay(record):
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    code = record['evidence']; spans = []
    for item in code.values():
        start, size, raw = item['va'], item['size'], bytes.fromhex(item['hex'])
        if len(raw) != size or start // 4096 != (start+size-1)//4096:
            raise ValueError('invalid Identify window')
        cpu.mem_map(start & ~4095,4096,UC_PROT_READ | UC_PROT_EXEC)
        cpu.mem_write(start,raw); spans.append((start,start+size))
    if sha256(b''.join(bytes.fromhex(r['hex']) for r in code.values())).hexdigest() != record['evidence_sha256']:
        raise ValueError('unexpected instruction digest')
    def guard(_, address, size, __):
        if not any(a <= address < address+size <= b for a,b in spans):
            raise ValueError('left archived instructions')
    cpu.hook_add(UC_HOOK_CODE, guard)
    reply, source, flags = 0x300000, 0x301000, 0x302000
    for p in (reply,source,flags):
        cpu.mem_map(p,4096,UC_PROT_READ | (UC_PROT_WRITE if p == reply else 0))
    canary = b'\xa5'*4096; cases = 0
    def compare(key, expected):
        nonlocal cases
        cpu.mem_write(reply,canary)
        s = code[key]; stop = s['va']+s['size']
        cpu.emu_start(s['va']|1,stop,timeout=200000,count=512)
        if cpu.reg_read(UC_ARM_REG_PC) != stop or cpu.mem_read(reply,4096) != expected:
            raise ValueError('Identify page or stop PC differs')
        cases += 1
    if 'fields' in code:
        for oacs,nn,maxcmd in product((0,7,8,15,0xfff7,65535),(0,1,3,128,255),(0,1,255,256,0x1234,65535)):
            for reg,val in ((UC_ARM_REG_R8,reply),(UC_ARM_REG_R5,source),(UC_ARM_REG_R6,flags)):
                cpu.reg_write(reg,val)
            cpu.mem_write(source+31,bytes([nn]));cpu.mem_write(source+34,struct.pack('<H',maxcmd))
            cpu.mem_write(flags,struct.pack('<H',oacs)); page=bytearray(canary)
            struct.pack_into('<BBHI',page,512,0x66,0x44,maxcmd,nn if oacs&8 else 1)
            compare('fields',page)
        return dict(operation='SQES/CQES/MAXCMD/NN',pages_compared=cases,bytes_per_page=4096,
                    example='NN=3, flag bit 3 clear/set -> 1/3')
    # Start with r5=0 (initial index); source contains exactly 20 test bytes.
    seq = bytes(range(65,85))
    patterns = [bytes(20),seq,bytes(range(20)),bytes(range(255,235,-1)),bytes([32])*20,
                *(seq[:i]+b'\0'+seq[i+1:] for i in range(20)),
                *(bytes(0 if (k+i)%3==0 else v for k,v in enumerate(seq)) for i in range(3))]
    for data in patterns:
        cpu.reg_write(UC_ARM_REG_R4,reply);cpu.reg_write(UC_ARM_REG_R8,source);cpu.reg_write(UC_ARM_REG_R5,0)
        cpu.mem_write(source,data);page=bytearray(canary);page[4:24]=data.replace(b'\0',b' ')
        compare('serial',page)
    return dict(operation='20-byte serial: replace each NUL with a space',pages_compared=cases,bytes_per_page=4096,
                example='A NUL B keeps B; it does not truncate at the first NUL')


if __name__ == '__main__':
    print(json.dumps(replay(json.loads(Path(__file__).with_name('evidence.json').read_bytes())),indent=2))
