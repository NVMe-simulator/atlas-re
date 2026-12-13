"""CXM03B1Q IRQ priority, starting after the IRQ register save; no device access."""
from hashlib import sha256
import json
from pathlib import Path
import struct
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_MEM_READ
from unicorn.arm_const import UC_ARM_REG_PC


def replay(record):
    chunks = [bytes.fromhex(record['evidence'][k]['hex']) for k in ('dispatch','literals')]
    if sha256(b''.join(chunks)).hexdigest() != DIGEST:
        raise ValueError('IRQ evidence identity mismatch')
    masks = [0,0xffffffff,0x80000001,0x40000002] + [1<<i for i in range(32)]
    masks += [(1<<i)|(1<<j) for i in range(32) for j in range(i)]
    for mask in masks:
        u=Uc(UC_ARCH_ARM,UC_MODE_ARM)
        slot, table = struct.unpack_from('<I',chunks[1])[0], struct.unpack_from('<I',chunks[1],12)[0]
        state, stop = 0x200000, 0x300000
        for page in (0,slot&~4095,state,stop):u.mem_map(page,4096)
        u.mem_write(0x68,chunks[0]);u.mem_write(0x26c,chunks[1]);u.mem_write(slot,struct.pack('<I',state))
        u.mem_write(state+4,struct.pack('<I',mask))
        u.mem_write(table,struct.pack('<32I',*(stop+4*i for i in range(32))))
        reads=[]
        u.hook_add(UC_HOOK_MEM_READ,lambda uc,t,a,n,v,d:reads.append(a))
        # Stop just after BLX using an instruction count; no handler executes.
        u.emu_start(0x68,stop+4095,count=9 if mask else 24)
        pc=u.reg_read(UC_ARM_REG_PC); index=32-mask.bit_length() if mask else None
        if pc != (stop+4*index if mask else 0x7c) or reads.count(state+4)!=1 or (
                [p for p in reads if table<=p<table+128] != ([table+4*index] if mask else [])):
            raise ValueError(f'IRQ dispatch mismatch for {mask:#x}: {pc:#x}')
    return dict(cases=len(masks), inputs='zero, all 32 one-hot masks and every two-bit pair, plus controls',
                example={'mask':'0x80000001','handler_index':0}, zero='self-branch after one status read',
                scope='Priority at indirect branch; no callee, NAND scheduling or interrupt completion executed.')


DIGEST = 'c3c226bd40e94ccea04bdc4c7141aa93d38f16c92ddad243ff26b9506be1c053'
if __name__ == '__main__':
    print(json.dumps(replay(json.loads(Path(__file__).with_name('evidence.json').read_text())),indent=2))
