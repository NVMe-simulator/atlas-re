"""Local SMI NVMe Identify model; standalone replay uses adjacent evidence.json."""
from dataclasses import dataclass
import hashlib
import itertools
import json
from pathlib import Path
import struct

from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import (
    UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R7,
    UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R11, UC_ARM_REG_SP,
)


STOP, REPLY, CONTEXT, STACK = 0x300000, 0x301000, 0x302000, 0x303000
INITIAL_PAGE = b'\xa5' * 4096


@dataclass(frozen=True)
class Build:
    cab: str
    fields: tuple[int, int]
    same_fields: int
    list_body: tuple[int, int]
    # File offsets of the three LDR pools, then the eight-byte one-hot table.
    literals: tuple[int, int, int]
    table: int
    gated: bool
    profile_reg: int
    # Direct calls for CNS 01 and CNS 02/10, preamble of the reply, then OACS and SUBNQN stores.
    context_offsets: tuple[int, int, int, int, int]
    digest: str

    def spans(self):
        return {
            'controller_fields': self.fields,
            'namespace_list': self.list_body,
            **{name: (p, p + 4) for name, p in zip(
                ('config_literal', 'table_literal', 'reply_slot_literal'), self.literals)},
            'mask_table': (self.table, self.table + 8),
        }


BUILDS = (
    Build('18682621.cab', (0x7428c, 0x742ae), 0xad748, (0x744f6, 0x74560),
          (0x7473c, 0x74740, 0x74730), 0x48a18, True, UC_ARM_REG_R4,
          (0x732c2, 0x732cc, 0x74096, 0x74176, 0x742d8),
          'b8e035ff6e5bf5fdcd89df27a93125727d2f757103c3642f4bc9c924aa724156'),
    Build('smsynag51200d.cab', (0x7459c, 0x745be), 0xad754, (0x7485e, 0x748c8),
          (0x74abc, 0x74ac0, 0x74ab0), 0x48a24, True, UC_ARM_REG_R7,
          (0x735f2, 0x735fc, 0x7439c, 0x74480, 0x745ee),
          'f076f05565b00d4fec77daa30e144550726bf8b8f25b465cabdb0f9ffd9b2ca5'),
    Build('61401002.cab', (0x738be, 0x738d6), 0xcd598, (0x73b1e, 0x73b68),
          (0x73da0, 0x73da4, 0x73d98), 0x60a68, False, UC_ARM_REG_R5,
          (0x61510, 0x6151a, 0x73686, 0x7379c, 0x73918),
          'c4c3a1542eb1a9d266cd13f359bf300c717c0069a5720d9c6f26d5be28e4d100'),
)


def identify_fields(oacs, nn, maxcmd, gated):
    """Eight Identify Controller bytes at 512, in NVMe wire order."""
    namespace_limit = 1 if gated and not (oacs & 8) else nn
    return struct.pack('<BBHI', 0x66, 0x44, maxcmd, namespace_limit)


def namespace_list(cns, start, nn, active, allocated, oacs, flags, gated):
    """Local status and the uint32 entries appended to the reply, for NN <= 8."""
    if gated and cns == 0x10 and not (oacs & 8):
        return 2, []
    if start > nn and (not gated or not (flags & 1)):
        return 0x0b, []
    mask = active if cns in (2, 7) else allocated
    # The guard above uses the entire saved word. After the optional guard,
    # LDRB reloads the cursor from [sp] for the actual list traversal.
    return 0, [nsid for nsid in range((start & 0xff) + 1, nn + 1) if mask & (1 << (nsid - 1))]


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class Replay:
    def __init__(self, build, blocks):
        spans = build.spans()
        if (any(len(blocks[name]) != b - a for name, (a, b) in spans.items())
                or sha256(b''.join(blocks[name] for name in spans)) != build.digest):
            raise ValueError(f'{build.cab}: archived evidence hash mismatch')
        self.build = build
        self.cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        cpu = self.cpu
        self.config, table, slot = (int.from_bytes(blocks[name], 'little') for name in (
            'config_literal', 'table_literal', 'reply_slot_literal'))
        mapped = set()

        def place(address, data, permissions):
            for page in range(address & ~4095, (address + len(data) + 4095) & ~4095, 4096):
                if page not in mapped:
                    cpu.mem_map(page, 4096, permissions)
                    mapped.add(page)
            cpu.mem_write(address, data)

        read = UC_PROT_READ
        # Replay coordinates preserve PC-relative literal distances inside the overlay.
        for name in ('controller_fields', 'namespace_list'):
            place(spans[name][0], blocks[name], read | UC_PROT_EXEC)
        for name in ('config_literal', 'table_literal', 'reply_slot_literal'):
            place(spans[name][0], blocks[name], read)
        place(table, blocks['mask_table'], read)
        place(slot, struct.pack('<I', REPLY), read)
        place(self.config, bytes(0x300), read)
        place(CONTEXT, bytes(0x100), read)
        place(REPLY, INITIAL_PAGE, read | UC_PROT_WRITE)
        place(STACK, bytes(4096), read | UC_PROT_WRITE)
        place(STOP, bytes(2), read | UC_PROT_EXEC)
        self.active = (0, 0)

        def check_pc(_, address, size, __):
            if not self.active[0] <= address < address + size <= self.active[1]:
                raise ValueError(f'instruction at {address:#x} outside pinned span')

        cpu.hook_add(UC_HOOK_CODE, check_pc)

    def execute(self, span, stop):
        self.active = span
        self.cpu.emu_start(span[0] | 1, stop, timeout=100_000, count=256)
        if self.cpu.reg_read(UC_ARM_REG_PC) != stop:
            raise ValueError('instruction span did not reach its expected exit')

    def fields(self, oacs, nn, maxcmd):
        b, cpu = self.build, self.cpu
        cpu.mem_write(self.config + 0x280, struct.pack('<H', oacs))
        cpu.mem_write(self.config + 0x2d5, bytes([nn]))
        cpu.mem_write(self.config + 0x2d8, struct.pack('<H', maxcmd))
        cpu.mem_write(REPLY, INITIAL_PAGE)
        cpu.reg_write(UC_ARM_REG_R8 if b.gated else UC_ARM_REG_R9, REPLY)
        cpu.reg_write(UC_ARM_REG_R5 if b.gated else UC_ARM_REG_R11,
                      self.config + 0x280 if b.gated else self.config)
        cpu.reg_write(b.profile_reg, self.config + 0x2b6)
        self.execute(b.fields, b.fields[1])
        return cpu.mem_read(REPLY, 4096)

    def ids(self, cns, start, nn, active, allocated, oacs, flags):
        b, cpu = self.build, self.cpu
        cpu.mem_write(self.config + 0x280, struct.pack('<H', oacs))
        cpu.mem_write(self.config + 0x2ae, bytes([flags]))
        cpu.mem_write(self.config + 0x2d5, bytes([nn]))
        cpu.mem_write(CONTEXT + (0x8d if b.gated else 0xa4), bytes([active, allocated]))
        cpu.mem_write(REPLY, INITIAL_PAGE)
        # Start immediately after the context accessor BL. Supply the returned pointer and
        # the stack frame made by the real PUSH {r0,r1,r2,r4,r5,r6,r7,lr}.
        saved = (start, cns << 16 if b.gated else 0, 0 if b.gated else cns, 0, 0, 0, 0, STOP | 1)
        cpu.mem_write(STACK + 0x800, struct.pack('<8I', *saved))
        cpu.reg_write(UC_ARM_REG_SP, STACK + 0x800)
        cpu.reg_write(UC_ARM_REG_R0, CONTEXT)
        self.execute(b.list_body, STOP)
        return cpu.reg_read(UC_ARM_REG_R0), cpu.mem_read(REPLY, 4096)


def compare(build, replay):
    field_cases = 0
    alternative_differs = 0
    field_examples = []
    for oacs, nn, maxcmd in itertools.product(
            (0, 7, 8, 15, 0xfff7, 0xffff), (0, 1, 3, 128, 255), (0, 1, 255, 256, 0x1234, 65535)):
        observed = replay.fields(oacs, nn, maxcmd)
        expected = bytearray(INITIAL_PAGE)
        field_bytes = identify_fields(oacs, nn, maxcmd, build.gated)
        expected[512:520] = field_bytes
        if observed != expected:
            raise ValueError(f'{build.cab}: Identify Controller mismatch at {oacs, nn, maxcmd}')
        alternative_differs += int(identify_fields(oacs, nn, maxcmd, not build.gated) != field_bytes)
        if oacs in (0, 8) and nn == 3 and maxcmd == 0x1234:
            sqes, cqes, actual_maxcmd, actual_nn = struct.unpack_from('<BBHI', observed, 512)
            field_examples.append(dict(config_oacs=oacs, config_nn=nn, config_maxcmd=maxcmd,
                                       sqes=hex(sqes), cqes=hex(cqes), maxcmd=actual_maxcmd, nn=actual_nn))
        field_cases += 1

    statuses = set()
    id_cases = 0
    examples = []
    distinguished = set()
    for cns, (nn, start), (active, allocated), (oacs, flags) in itertools.product(
            (2, 7, 0x10), ((0, 0), (1, 0), (4, 1), (4, 4), (4, 5), (8, 0), (8, 7), (8, 8),
                           (4, 0x100), (4, 0x102)),
            ((0, 0), (0b0101, 0b1010), (0x81, 0x3c), (0xff, 0xff)),
            ((0, 0), (8, 0), (8, 1))):
        if not build.gated and cns == 0x10 and not (oacs & 8):
            continue  # Kingston's upstream pre-validator rejects this request before the list routine.
        case = cns, start, nn, active, allocated, oacs, flags
        status, page = replay.ids(*case)
        expected_status, ids = namespace_list(*case, build.gated)
        expected = bytearray(INITIAL_PAGE)
        struct.pack_into('<' + 'I' * len(ids), expected, 0, *ids)
        if (status, page) != (expected_status, expected):
            raise ValueError(f'{build.cab}: namespace list mismatch at {case}')
        if status:
            distinguished.add('always_success')
        else:
            if cns == 0x10 and ids != namespace_list(
                    2, start, nn, active, allocated, oacs, flags, build.gated)[1]:
                distinguished.add('always_use_active_mask')
            selected = active if cns in (2, 7) else allocated
            if 0 < start <= nn and selected & (1 << (start - 1)):
                distinguished.add('include_starting_nsid')
            if ids != list(range(start + 1, nn + 1)):
                distinguished.add('emit_unselected_ids')
            if len(ids) > 1:
                distinguished.add('emit_descending')
        if (start, nn, active, allocated, oacs, flags) == (1, 4, 5, 10, 8, 0):
            examples.append(dict(cns=hex(cns), start_nsid=start, active=active, allocated=allocated,
                                 config_nn=nn, status=status, emitted_ids=ids))
        statuses.add(status)
        id_cases += 1
    if not alternative_differs or len(distinguished) != 5:
        raise ValueError('input matrix did not distinguish all model alternatives')
    return dict(controller_cases=field_cases, cases_distinguishing_other_writer=alternative_differs,
                controller_examples=field_examples,
                namespace_list_cases=id_cases, local_list_statuses=sorted(statuses),
                namespace_list_examples=examples, namespace_list_alternatives_distinguished=sorted(distinguished))


def replay(row):
    build = next(b for b in BUILDS if b.cab == row['source_file'])
    blocks = {}
    for key, (start, end) in build.spans().items():
        item = row['evidence'][key]
        if (item['member_offset'], item['size']) != (start, end-start):
            raise ValueError('SMI span coordinates differ: ' + key)
        blocks[key] = bytes.fromhex(item['hex'])
    return compare(build, Replay(build, blocks))


if __name__ == '__main__':
    row = json.loads(Path(__file__).with_name('evidence.json').read_bytes())
    print(json.dumps(replay(row), indent=2))
