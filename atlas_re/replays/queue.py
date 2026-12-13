"""Local descriptor submission model; standalone replay uses adjacent evidence.json."""
from collections import Counter, deque
from dataclasses import dataclass
import itertools
import json
from pathlib import Path
import struct

from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_MODE_ARM
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_SP

from hashlib import sha256


BANK_OFFSET = 0x1000
SPANS = {
    'publish_and_enqueue': (0x6128, 0x6228),
    'queue_literals': (0x672c, 0x6748),
    'scheduler_call': (0xc22c, 0xc23c),
    'scheduler_literal': (0xc35c, 0xc360),
    'drain_table_literal': (0x11224, 0x11228),
    'drain_and_literals': (0x11644, 0x116ec),
    'dispatch_table_literal': (0x130d0, 0x130d4),
    'diagnostic_slot_literal': (0x13104, 0x13108),
    'dispatch_port_literal': (0x13120, 0x13124),
    'dispatch': (0x1323c, 0x132ec),
    'dispatch_type_literal': (0x13304, 0x13308),
}
DIGEST = '85838b9941c3b2dd813a1d35bf85726a1934d9b294d7154154a0e907bb26b5da'
SLOTS, STRIDE = 1024, 48
STACK, STOP = 0x300000, 0x301000
LIMIT = 0x7755  # Synthetic 16-bit comparison value.
SENTINEL = 0xffff


@dataclass(frozen=True)
class Descriptor:
    type_after_dispatch: int
    flags: int
    link_field: int
    value: int
    marker: int


PROFILES = (
    Descriptor(0xc1, 0x03, 1, 0x345689ab, 8),
    Descriptor(0x1e, 0x40, 4, 0x34560000 | LIMIT, 0),
    Descriptor(0x1e, 0x01, 7, 0x1234, 2),
    Descriptor(0x9e, 0x44, 2, 0xabcd1234, 5),
    Descriptor(0x1e, 0x42, 0, 0x11223344, 0x7fffffff),
    Descriptor(0x41, 0x07, 0xfffe, 0x12345678, 0),
)

SCHEDULES = {
    'busy_then_fifo': ('busy', 'A', 'B', 'C', 'service', 'clear', 'service', 'service',
                       'clear', 'service', 'clear', 'service', 'service'),
    'new_arrival_can_pass_backlog': ('busy', 'A', 'clear', 'B', 'service', 'clear', 'service'),
    'initially_available': ('service', 'A', 'B', 'C', 'clear', 'service', 'clear', 'service'),
    'clear_before_each_arrival': ('clear', 'A', 'clear', 'B', 'clear', 'C', 'service'),
}


def u16(data, offset):
    return struct.unpack_from('<H', data, offset)[0]


def u32(data, offset):
    return struct.unpack_from('<I', data, offset)[0]


def initial_table(tags, profiles):
    table = bytearray(b'\xa5' * (SLOTS * STRIDE))
    for i, (tag, desc) in enumerate(zip(tags, profiles)):
        base = tag * STRIDE
        struct.pack_into('<HBBH', table, base, SENTINEL, (0x1e, 0xa0, 0x9e)[i], desc.flags, desc.link_field)
        struct.pack_into('<II', table, base+0x10, desc.value, desc.marker)
    return table


class Reference:
    def __init__(self, table, port):
        self.table = bytearray(table)
        self.pending = deque()
        self.port = port
        self.writes = []

    def publish(self, tag):
        base = STRIDE * tag
        if self.table[base+2] & 0x7f == 0x41:
            code = 0x31
        else:
            field = u32(self.table, base+0x10) & 0xffff
            if u32(self.table, base+0x14) == 0x7fffffff:
                field = LIMIT
            struct.pack_into('<I', self.table, base+0x10, field)
            code = 0x21 if field == LIMIT else (0x2b if self.table[base+3] & 0x40 else 0x29)
        self.port = (tag << 16) | code
        self.writes.append(self.port)

    def dispatch(self, tag, new_type):
        base = STRIDE * tag
        self.table[base+3] |= 0x80
        if u16(self.table, base+4) == 0xfffe:
            return
        self.table[base+2] = new_type & 0x7f
        if self.port & 1:
            if self.pending:
                struct.pack_into('<H', self.table, self.pending[-1] * STRIDE, tag)
            self.pending.append(tag)
        else:
            self.publish(tag)

    def service(self):
        if self.pending and not self.port & 1:
            self.publish(self.pending.popleft())

    def expected_header(self):
        if not self.pending:
            return SENTINEL, SENTINEL, 0, 0
        return self.pending[0], self.pending[-1], len(self.pending), 1


class Replay:
    def __init__(self, blocks, table, port):
        self.cpu = cpu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        self.table, port_base, _, _, context, self.queue, self.ready = struct.unpack('<7I', blocks['queue_literals'])
        self.port = port_base + 0x60
        self.kind = u32(blocks['dispatch_type_literal'], 0)
        drain_queue, drain_port, _, _, drain_ready = struct.unpack('<5I', blocks['drain_and_literals'][-20:])
        if (drain_queue != self.queue or drain_port != port_base or drain_ready != self.ready
                or u32(blocks['dispatch_port_literal'], 0) != port_base
                or u32(blocks['scheduler_literal'], 0) != self.queue
                or any(u32(blocks[key], 0) != self.table for key in ('drain_table_literal','dispatch_table_literal'))):
            raise ValueError('producer, consumer and scheduler literal operands disagree')
        pages = {}
        def reserve(address, size, permissions):
            for page in range(address & ~4095, address+size, 4096):
                pages[page] = pages.get(page, 0) | permissions
        read, write, execute = UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
        for start,end in SPANS.values():
            reserve(start, end-start, read | execute)
        reserve(self.table, len(table), read | write)
        reserve(self.queue, 6, read | write)
        reserve(self.ready, 1, read | write)
        reserve(self.port, 4, read | write)
        reserve(context+0x18, 2, read)
        reserve(self.kind, 1, read)
        reserve(STACK, 4096, read | write)
        reserve(STOP, 4, read | execute)
        for page, perms in pages.items():
            cpu.mem_map(page, 4096, perms)
        for key, block in blocks.items():
            cpu.mem_write(SPANS[key][0], block)
        cpu.mem_write(self.table, bytes(table))
        cpu.mem_write(self.queue, struct.pack('<3H', SENTINEL, SENTINEL, 0))
        cpu.mem_write(self.ready, b'\0')
        cpu.mem_write(context+0x18, struct.pack('<H', LIMIT))
        cpu.mem_write(self.port, struct.pack('<I', port))
        self.writes = []
        cpu.hook_add(UC_HOOK_MEM_WRITE, self.record_publication, begin=self.port, end=self.port+3)
        code = (SPANS['publish_and_enqueue'], SPANS['scheduler_call'], (0x11644, 0x116d8), SPANS['dispatch'])
        def guard(_, address, width, __):
            if not any(start <= address < address+width <= end for start,end in code):
                raise ValueError(f'ran outside pinned queue code at {address:#x}')
        cpu.hook_add(UC_HOOK_CODE, guard)

    def record_publication(self, _, access, address, size, value, user):
        if address != self.port or size != 4:
            raise ValueError('unexpected submission port write')
        self.writes.append(value)

    def call(self, entry, stop):
        self.cpu.reg_write(UC_ARM_REG_SP, STACK + 0x800)
        self.cpu.reg_write(UC_ARM_REG_LR, STOP)
        self.cpu.emu_start(entry, stop, timeout=100_000, count=1024)
        if self.cpu.reg_read(UC_ARM_REG_PC) != stop or self.cpu.reg_read(UC_ARM_REG_SP) != STACK + 0x800:
            raise ValueError('queue operation did not return with a balanced stack')

    def check(self, model):
        header = (*struct.unpack('<3H', self.cpu.mem_read(self.queue, 6)), self.cpu.mem_read(self.ready, 1)[0])
        if (header != model.expected_header() or self.cpu.mem_read(self.table, len(model.table)) != model.table
                or u32(self.cpu.mem_read(self.port, 4), 0) != model.port or self.writes != model.writes):
            raise ValueError(f'queue state mismatch: header={header}, writes={self.writes}')


def compare(blocks):
    if (any(len(blocks[k]) != z-a for k,(a,z) in SPANS.items()) or sha256(b''.join(blocks[k] for k in SPANS)).hexdigest() != DIGEST):
        raise ValueError('queue evidence differs from the pinned firmware')
    scenarios, event_counts, codes, examples = 0, Counter(), set(), {}
    for (name, steps), shift, tags in itertools.product(SCHEDULES.items(), range(len(PROFILES)),
                                                       ((3, 10, 7), (0, 1023, 511))):
        profiles = [PROFILES[(i+shift) % len(PROFILES)] for i in range(len(tags))]
        port = 0x400
        table = initial_table(tags, profiles)
        model = Reference(table, port)
        machine = Replay(blocks, table, port)
        history = []
        for event in steps:
            if event in ('clear', 'busy'):
                event_counts['port_update'] += 1
                # The external device acknowledges between steps. No device action
                # is injected while firmware code is running.
                model.port = (model.port & ~1) | int(event == 'busy')
                observed = u32(machine.cpu.mem_read(machine.port, 4), 0)
                machine.cpu.mem_write(machine.port, struct.pack('<I', (observed & ~1) | int(event == 'busy')))
            elif event == 'service':
                event_counts['scheduler_poll'] += 1
                model.service()
                machine.call(*SPANS['scheduler_call'])
            else:
                event_counts['descriptor_dispatch'] += 1
                i = 'ABC'.index(event)
                tag, kind = tags[i], profiles[i].type_after_dispatch
                model.dispatch(tag, kind)
                machine.cpu.mem_write(machine.kind, bytes([kind]))
                machine.cpu.reg_write(UC_ARM_REG_R0, tag)
                machine.call(SPANS['dispatch'][0], STOP)
            machine.check(model)
            history.append(dict(event=event, pending=list(model.pending), issued=[w >> 16 for w in machine.writes]))
        if shift == 0 and tags[0] == 3 and name in ('busy_then_fifo', 'new_arrival_can_pass_backlog'):
            examples[name] = history
        scenarios += 1
        codes.update(w & 0xffff for w in machine.writes)
    if (codes != {0x21,0x29,0x2b,0x31} or examples['busy_then_fifo'][-1]['issued'] != [3,10,7]
            or examples['new_arrival_can_pass_backlog'][-1]['issued'] != [10,3]):
        raise ValueError('input schedules did not distinguish submission order or descriptor type')
    return dict(validation=dict(scenarios=scenarios, transitions=sum(event_counts.values()), events=dict(event_counts),
                                descriptor_bytes_compared_per_step=SLOTS*STRIDE,
                                queue_state='head, tail, count, ready byte', publication='ordered MMIO writes and final word',
                                observed_low_command_words=[hex(c) for c in sorted(codes)]),
                examples=examples)


def replay(row):
    blocks = {}
    for key, (start, end) in SPANS.items():
        item = row['evidence'][key]
        if (item['va'], item['member_offset'], item['size']) != (start, start+BANK_OFFSET, end-start):
            raise ValueError('queue span coordinates differ: ' + key)
        blocks[key] = bytes.fromhex(item['hex'])
    return compare(blocks)


if __name__ == '__main__':
    row = json.loads(Path(__file__).with_name('evidence.json').read_bytes())
    print(json.dumps(replay(row), indent=2))
