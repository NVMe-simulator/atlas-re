"""SSSTC CL1 capacity and model-number replay; read only adjacent evidence.json."""
from bisect import bisect_right
import json
from pathlib import Path
import struct

from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R4, UC_ARM_REG_SP

from hashlib import sha256


# Tuple (VA, end VA exclusive, VA-to-file delta). The copy function lives in
# the resident bank. All other code and constants belong to the NVMe overlay.
SPANS = {
    'copy': (0xc354, 0xc36a, 0x20000),
    'classify': (0x170c8, 0x17186, 0x50000),
    'format': (0x1718c, 0x17254, 0x50000),
    'capacity_pointer': (0x176dc, 0x176e0, 0x50000),
    'thresholds_and_pointers': (0x17a94, 0x17ad8, 0x50000),
    'write_reply': (0x17d04, 0x17d16, 0x50000),
    'labels': (0x19f64, 0x19fc4, 0x50000),
}
DIGEST = '8d9790e680a02424f84212a50abbe0b4ec6f3899e12f7962f7474a03e70ecf68'
THRESHOLDS = (
    0x01dd40b1, 0x02cbb7b1, 0x03ba2eb1, 0x05971cb1, 0x07740ab1,
    0x0950f8b1, 0x0b2de6b1, 0x0d0ad4b1, 0x0df94bb1, 0x0ee7c2b1,
    0x1bf244b1, 0x1dcf32b1, 0x37e436b1, 0x3b9e12b1, 0x6fc81ab1,
)
LABELS = '16 24 32 48 64 80 96 112 120 128 240 256 480 512 960 1024'.split()
FAMILIES = {b'CR': 'CL1-3D', b'CS': 'CL1-4D', b'CT': 'CL1-8D', b'E9': 'CL1-8D'}
PREFIXES = (*FAMILIES, b'CU', b'ER', b'C9', b'XT', b'\0\0')
REPLY, STACK, STOP = 0x300000, 0x301000, 0x302000
CANARY = bytes([0xa5]) * 4096


def model_number(value, prefix):
    family = FAMILIES.get(prefix, 'CL1SSD')
    suffix = LABELS[bisect_right(THRESHOLDS, value)]
    return f'SSSTC {family}{suffix}'.encode('ascii').ljust(40, b' ')


class Replay:
    def __init__(self, blocks):
        if (any(len(blocks[k]) != end-start for k, (start, end, _) in SPANS.items())
                or sha256(b''.join(blocks[k] for k in SPANS)).hexdigest() != DIGEST):
            raise ValueError('CL1 code, constants or source span lengths differ from pinned evidence')
        self.cpu = cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        code = ('copy', 'classify', 'format', 'write_reply')
        self.input_slot = struct.unpack('<I', blocks['capacity_pointer'])[0]
        *thresholds, self.prefix_slot, labels = struct.unpack('<17I', blocks['thresholds_and_pointers'])
        if tuple(thresholds) != THRESHOLDS or labels != SPANS['labels'][0]:
            raise ValueError('literal table differs from the model')
        pages = {}
        def reserve(address, permissions):
            page = address & ~4095
            pages[page] = pages.get(page, 0) | permissions
        read, write, execute = UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
        for key, (start, end, _) in SPANS.items():
            for page in range(start & ~4095, end, 4096):
                reserve(page, read | execute if key in code else read)
        for slot in (self.input_slot, self.prefix_slot):
            reserve(slot, read)
        for page in (REPLY, STACK):
            reserve(page, read | write)
        reserve(STOP, read | execute)
        for page, perms in pages.items():
            cpu.mem_map(page, 4096, perms)
        for key, block in blocks.items():
            cpu.mem_write(SPANS[key][0], block)
        ranges = [SPANS[k][:2] for k in code]
        def check_pc(_, address, size, __):
            if not any(start <= address < address+size <= end for start,end in ranges):
                raise ValueError(f'ran outside pinned instructions at {address:#x}')
        cpu.hook_add(UC_HOOK_CODE, check_pc)

    def execute(self, key, stop):
        self.cpu.emu_start(SPANS[key][0] | 1, stop, timeout=100_000, count=2000)
        if self.cpu.reg_read(UC_ARM_REG_PC) != stop:
            raise ValueError('CL1 routine did not reach expected exit')

    def index(self, value):
        self.cpu.mem_write(self.input_slot, struct.pack('<I', value))
        self.cpu.reg_write(UC_ARM_REG_LR, STOP | 1)
        self.execute('classify', STOP)
        return self.cpu.reg_read(UC_ARM_REG_R0)

    def page(self, value, prefix):
        self.cpu.mem_write(self.input_slot, struct.pack('<I', value))
        self.cpu.mem_write(self.prefix_slot, prefix)
        self.cpu.mem_write(REPLY, CANARY)
        self.cpu.reg_write(UC_ARM_REG_R4, REPLY)
        self.cpu.reg_write(UC_ARM_REG_SP, STACK + 0x800)
        self.execute('write_reply', SPANS['write_reply'][1])
        return self.cpu.mem_read(REPLY, len(CANARY))


def compare(blocks):
    replay = Replay(blocks)
    values = {0, 0x7fffffff, 0x80000000, 0xffffffff}
    for lo, hi in zip((0, *THRESHOLDS), (*THRESHOLDS, 2**32)):
        values.add((lo + hi - 1) // 2)
    for t in THRESHOLDS:
        values.update((t - 1, t, t + 1))
    bins = set()
    for value in sorted(values):
        observed = replay.index(value)
        if observed != bisect_right(THRESHOLDS, value):
            raise ValueError(f'capacity index mismatch at {value:#x}, observed {observed}')
        bins.add(observed)
        for prefix in PREFIXES:
            expected = bytearray(CANARY)
            expected[24:64] = model_number(value, prefix)
            if replay.page(value, prefix) != expected:
                raise ValueError(f'Identify Controller response mismatch at {value:#x}, prefix {prefix!r}')
    return dict(
        coverage=dict(classifier_inputs=len(values), classifier_indices=sorted(bins), lower_and_upper_threshold_neighbors=len(THRESHOLDS),
                      model_number_inputs=len(values)*len(PREFIXES), revision_prefix_hex=[p.hex() for p in PREFIXES],
                      checked_reply_bytes_per_case=len(CANARY)),
        thresholds_with_next_suffix=[dict(first_value=t, suffix=label) for t,label in zip((0, *THRESHOLDS), LABELS)],
        example=[dict(capacity_word=hex(v), prefix='CR', index=bisect_right(THRESHOLDS, v),
                      reply_model=model_number(v, b'CR').decode('ascii')) for v in (0x1bf244b0, 0x1bf244b1)],
    )


def replay(row):
    blocks = {}
    for key, (start, end, delta) in SPANS.items():
        item = row['evidence'][key]
        if (item['va'], item['member_offset'], item['size']) != (start, start+delta, end-start):
            raise ValueError('CL1 span coordinates differ: ' + key)
        blocks[key] = bytes.fromhex(item['hex'])
    return compare(blocks)


if __name__ == '__main__':
    print(json.dumps(replay(json.loads(Path(__file__).with_name('evidence.json').read_bytes())), indent=2))
