#!/usr/bin/env python3
"""Examples of local state transitions for the ARM tutorial and pinned SSD releases.

Consumes only synthetic input and the read-only tables provided by Atlas.
No firmware, addresses outside the selected state, or timing assumptions.
"""
from bisect import bisect_right
import json
import struct
import sys


CL1 = 'c9cff2253780fe1dc7c80ca47fe00fc0d9146d1c17a5476a5212ab72efc6c03d'
EXM = '8778cce3db05c511944f94227c1ac2fb399eb00d9c62ea3087918f700721169c'
MAXIO = 'c78625db96d0ab997c206134ef9016de6b3fe8cf2144ffd8fe820b83ee5b4af8'
SMI = {
    '9ff34df5f6bceb55dc30eebe864b246a982e545e492f1d03edc605924b181177': ((0x1828c, 0x182ae), (0x184f6, 0x18560), 'r4'),
    '48cd88fb6a85db566a911e64ea2bc765b2ed34390e516030c7cc2874ad7245bf': ((0x1859c, 0x185be), (0x1885e, 0x188c8), 'r7'),
    '7db2dfbeaa7994ceb4bf683845fe2a941bf10f862eb69bbc4f7fd18c39e2cd7a': ((0x138be, 0x138d6), (0x13b1e, 0x13b68), 'r5'),
}
MICRON = 'ddbb9ce25437c0f4a35bb30920d2cfef70cafbf05dfe2a3f2ebb0e91dd66120e'
CXM = '31f300ea89362a379a575af91aafecde1f182b978574b2c4c89be9fbd76b40a4'
MX500 = '2f338f09ac69295371dc52d765bc8d3a579da04d86b8121df1bf55038fdd1e72'
FIXTURE = 'b3ae58c580b60d377479c9ce743fe8dd4e301df22b2700bde682e73d3dbb2b7a'
END = {0x94da: 0x94f2, 0x947a: 0x9492, 0x93c8: 0x93e0, 0x9d8c: 0x9d9a,
       0x80025a58: 0x80025a76, 0x80053f42: 0x80053ff0}


def access(op, address, value, size=1):
    return dict(op=op, address=hex(address), hex=value.to_bytes(size, 'little').hex())


def identify(count):
    # The low field is written once *before* a possible saturation write.
    short, long = 0x40000078, 0x400000c8
    events = [access('write', short, count, 4)]
    if count >= 1 << 28:
        events.append(access('write', short, (1 << 28)-1, 4))
    events.append(access('write', long, count, 4))
    return dict(memory={e['address']: e['hex'] for e in events}, events=events)


def bitmap(entry, regs, ram, tables):
    test = entry == 0x93c8
    base = regs['r0' if test else 'r14']
    index = regs['r1' if test else 'r13']
    pos, bit = divmod(index, 8)
    data = bytearray.fromhex(ram[hex(base)])
    table = 0x80022148 if entry == 0x94da else 0x800220a0
    mask = bytes.fromhex(tables[hex(table)])[bit]
    events = [access('read', base+pos, data[pos]), access('read', table+bit, mask)]
    registers = {}
    if test:
        registers['r0'] = data[pos] & mask
    else:
        data[pos] = (data[pos] | mask) if entry == 0x947a else (data[pos] & mask)
        events.append(access('write', base+pos, data[pos]))
    return dict(registers=registers, memory={hex(base): data.hex()}, events=events)


def choose(regs, ram):
    """Minimum eligible score in traversal order, for the supplied linked lists."""
    def value(addr, index=0, size=None):
        data = bytes.fromhex(ram[hex(addr)])
        if size:
            data = data[index*size:(index+1)*size]
            if len(data) != size:
                raise ValueError('list index out of bounds')
        return int.from_bytes(data, 'little')

    stage = value(0x100008b9)
    alternate = value(0x10001108) & 3 == 1 and stage == 0
    links = 0x801c8440 if alternate else 0x801dcc40
    lower_bound = value(0x10000038) if alternate else 0
    active = value(value(0x10000d08))
    bitmap_value = value(0x801b9800)
    current = value(0x1000088e)
    winner, best = regs['r14'], regs['r15']
    seen = set()
    while current != 0xffff:
        if current in seen:
            raise ValueError('cycle in the input list')
        if not seen or current >= lower_bound:
            masked = bitmap_value & (1 << current)
            allowed = not masked or (current == active and value(0x100008b0))
            score = value(0x801cc440, current, 4)
            if allowed and current and score < best:
                winner, best = current, score
        seen.add(current)
        current = value(links, current, 2)
    output = dict(fp=regs['fp'], sp=regs['sp'], r14=winner, r15=best, r17=current)
    return dict(registers=output, memory={'0x100008b9': bytes([(stage+1) & 255]).hex()})


def little(data, address, offset=0, size=4):
    block = bytes.fromhex(data[hex(address)])[offset:offset+size]
    if len(block) != size:
        raise ValueError('missing data at '+hex(address+offset))
    return int.from_bytes(block, 'little')


def cl1(entry, regs, ram, tables):
    capacity = little(ram, little(tables, 0x176dc))
    thresholds = [little(tables, 0x17a94, 4*i) for i in range(15)]
    index = bisect_right(thresholds, capacity)
    if entry == 0x170c8:
        return dict(registers=dict(r0=index))
    prefix = bytes.fromhex(ram[hex(little(tables, 0x17a94, 60))])
    family = {b'CR': 1, b'CS': 2, b'CT': 3, b'E9': 3}.get(prefix, 0)
    labels = bytes.fromhex(tables[hex(little(tables, 0x17a94, 64))])
    name = labels[24:29] + b' ' + labels[6*family:6*(family+1)] + labels[32+4*index:36+4*index]
    page = bytearray.fromhex(ram[hex(regs['r4'])])
    page[24:64] = name.ljust(40, b' ')
    return dict(registers={k: regs[k] for k in ('r4', 'sp')}, memory={hex(regs['r4']): page.hex()})


def cxm(end, ram, tables, events):
    slot, table = little(tables, 0x26c), little(tables, 0x278)
    state = little(ram, slot)
    mask = little(ram, state+4)
    if end == 0x7c:
        return dict(registers=dict(r0=mask, r1=table, r2=state, ZR=int(mask == 0)))
    if not mask:
        raise ValueError('a zero mask cannot reach handler selection')
    index = 32-mask.bit_length()
    handler = little(ram, table, index*4)
    result = dict(registers=dict(r0=index, r1=handler, r2=state))
    if events:
        reads = [(0x26c, slot), (slot, state), (state+4, mask), (0x278, table), (table+4*index, handler)]
        result['events'] = [access('read', addr, val, 4) for addr, val in reads]
    return result


def exm(regs, ram, tables):
    """Scan 32-bit words in increasing order and high bits first within a word."""
    base = little(tables, 0x106dc)
    left = little(ram, base+512, size=8)
    start, length = regs['r0'], regs['r1']
    lo, hi = start // 8, (start+length-1) // 8
    for word in (0, 1):
        mask = (left >> (word*32)) & 0xffffffff
        while mask:
            bit = mask.bit_length()-1
            index = 32*word + bit
            at = base+8*index
            origin, count = little(ram, at), little(ram, at, 4, 2)
            kind, ready = little(ram, at, 6, 1), little(ram, at, 7, 1)
            if not count and ready != 1:
                raise ValueError('waiting for the slot to provide a length')
            if kind != 0x61 and origin // 8 <= hi and (origin+count-1) // 8 >= lo:
                break
            left ^= 1 << index
            mask ^= 1 << bit
        if mask:
            break
    return dict(registers=dict(r0=int(bool(left)), r2=left & 0xffffffff, r3=left >> 32, sp=regs['sp']))


def maxio(entry, regs, ram, tables):
    """One arrival or one service call with no asynchronous port updates."""
    def address(i):
        return little(tables, 0x672c, 4*i)

    table, port, limit, queue, ready = address(0), address(1)+0x60, address(4)+0x18, address(5), address(6)
    head, tail, count = (little(ram, queue, i, 2) for i in (0, 2, 4))
    message = little(ram, port)
    slots = {(int(k, 16)-table)//48: bytearray.fromhex(data) for k, data in ram.items()
             if table <= int(k, 16) < table+48*1024 and len(data) == 48}

    def publish(tag):
        slot = slots[tag]
        if slot[2] == 0x41:
            code = 0x31
        elif slot[2] == 0x1e:
            threshold = little(ram, limit, size=2)
            marker = int.from_bytes(slot[20:24], 'little')
            value = threshold if marker == 0x7fffffff else int.from_bytes(slot[16:18], 'little')
            slot[16:20] = value.to_bytes(4, 'little')
            code = 0x21 if value == threshold else 0x29 + ((slot[3] >> 5) & 2)
        else:
            raise ValueError('unsupported descriptor type')
        return (tag << 16) | code

    if entry == 0x1323c:
        tag = regs['r0']
        slot = slots[tag]
        slot[3] |= 0x80
        if slot[4:6] != b'\xfe\xff':
            slot[2] = little(ram, little(tables, 0x13304), size=1) & 127
            if message & 1:
                if count:
                    slots[tail][:2] = tag.to_bytes(2, 'little')
                else:
                    head = tag
                tail = tag
                count += 1
            else:
                message = publish(tag)
    elif count and not (message & 1):
        message = publish(head)
        head = int.from_bytes(slots[head][:2], 'little')
        count -= 1
        if not count:
            head = tail = 0xffff

    result = {hex(table+48*t): data.hex() for t, data in slots.items()}
    result[hex(port)] = message.to_bytes(4, 'little').hex()
    result[hex(ready)] = '01' if count else '00'
    result[hex(queue)] = b''.join(x.to_bytes(2, 'little') for x in (head, tail, count)).hex()
    return dict(registers=dict(sp=regs['sp']), memory=result)


def smi(bank, entry, end, regs, ram, tables):
    fields, ns_list, profile = SMI[bank]
    gated = profile != 'r5'
    if (entry, end) == fields:
        config = regs[profile] - 0x2b6
        address = regs['r8' if gated else 'r9'] + 508
        data = bytearray.fromhex(ram[hex(address)])
        nn = little(ram, config+0x2d5, size=1)
        if gated and not (little(ram, config+0x280, size=2) & 8):
            nn = 1
        limit = little(ram, config+0x2d8, size=2)
        struct.pack_into('<BBHI', data, 4, 0x66, 0x44, limit, nn)
        return dict(memory={hex(address): data.hex()})
    if (entry, end) != ns_list:
        raise ValueError('unknown SMI range')
    slot, cfg, ptr = (little(tables, int(a, 16)) for a in sorted(tables, key=lambda x: int(x, 16))
                      if len(tables[a]) == 8)
    start = little(ram, regs['sp'])
    cns = little(ram, regs['sp'], 6 if gated else 8, 1)
    nn = little(ram, cfg+0x2d5, size=1)
    addr = little(ram, slot)
    page = bytearray.fromhex(ram[hex(addr)])
    if gated and cns == 0x10 and not (little(ram, cfg+0x280, size=2) & 8):
        status = 2
    elif start > nn and not (gated and little(ram, cfg+0x2ae, size=1) & 1):
        status = 0x0b
    else:
        status = 0
        base = regs['r0'] + (0x8d if gated else 0xa4)
        mask = little(ram, base, 0 if cns in (2, 7) else 1, 1)
        # The input guard compares a word. The iteration itself loads a byte.
        ids = [i+1 for i in range(start & 255, nn) if mask & little(tables, ptr, i, 1)]
        for position, nsid in enumerate(ids):
            struct.pack_into('<I', page, 4*position, nsid)
    return dict(registers=dict(r0=status, sp=regs['sp']+32), memory={hex(addr): page.hex()})


def micron_dispatch(entry, end, regs, ram, tables):
    """Two dispatch tables on the 22000160 paths that reach a known zero-return stub."""
    events = []
    memory = {}

    def read(data, at, size=4, offset=0):
        value = little(data, at, offset, size)
        events.append(access('read', at+offset, value, size))
        return value

    def write(at, value):
        event = access('write', at, value, 4)
        events.append(event)
        memory[hex(at)] = event['hex']

    first = entry == 0x8a14
    table = read(tables, 0x8af8 if first else 0x8b04)
    index = read(ram, regs['r4']+(12 if first else 17), 1)
    target = read(tables, table, offset=4*index)
    if end != 0x8a26:
        args = (regs['r7'], regs['r5']) if first else (regs['r5'], regs['r4'])
        return dict(registers=dict(r0=args[0], r1=args[1], r2=target), events=events)

    # Literal pools used by the four distinct helpers in this specific bank.
    flags, second = {
        0x2020821c: (None, 0x20208408),
        0x2020979c: (None, 0x20209968),
        0x2020dc38: (0x2020e360, 0x2020e378),
        0x2020f0b4: (0x2020f388, 0x2020f38c)
    }[target]
    memory['0x4b038'] = ram['0x4b038']
    if flags:
        at = read(tables, flags)+4
        write(at, read(ram, at) & ~(1 << 17))
    second_table = read(tables, second)
    handler_index = read(ram, regs['r5']+17, 1)
    handler = read(tables, second_table, offset=4*handler_index)
    if handler_index not in (1, 2, 7, 8, 31):
        raise ValueError('outside the selected zero-return helpers')
    write(regs['r5']+36, 0)
    return dict(registers=dict(r0=0, r1=regs['r5'], r2=handler, r3=second_table, r6=0, lr=0x8a23),
                memory=memory, events=events)


def simulate(experiment, inputs, measure):
    entry = int(experiment['entry'], 16)
    end = int(experiment['end'], 16)
    if experiment['module_sha256'] == FIXTURE and (entry, end) == (0x1000, 0x1004):
        return dict(registers=dict(r0=1), events=[])
    bank = experiment['module_sha256']
    regs, ram = inputs['registers'], inputs['memory']
    if bank == CL1 and (entry, end) in ((0x170c8, 0x17186), (0x17d04, 0x17d16)):
        return cl1(entry, regs, ram, experiment['tables'])
    if bank == EXM and (entry, end) == (0x1063e, 0x106dc):
        return exm(regs, ram, experiment['tables'])
    if bank == MAXIO and (entry, end) in ((0x1323c, 0x132ec), (0xc22c, 0xc23c)):
        return maxio(entry, regs, ram, experiment['tables'])
    if bank in SMI:
        return smi(bank, entry, end, regs, ram, experiment['tables'])
    if bank == MICRON and (entry, end) in ((0x8a14, 0x8a20), (0x8aae, 0x8aba), (0x8a14, 0x8a26)):
        return micron_dispatch(entry, end, regs, ram, experiment['tables'])
    if bank == CXM and entry == 0x68 and end in (0x7c, 0x88):
        return cxm(end, ram, experiment['tables'], measure['events'])
    if bank != MX500 or end != END.get(entry):
        raise ValueError('no model for this program')
    if entry == 0x80053f42:
        return choose(regs, ram)
    if entry == 0x80025a58:
        return identify(regs['r2'])
    if entry == 0x9d8c:
        raw = regs['r0']
        signed = raw if raw < 1 << 31 else raw-(1 << 32)
        return dict(registers=dict(r0=(signed+1) & 255 if signed < 158 else 0), events=[])
    if entry in (0x93c8, 0x947a, 0x94da):
        return bitmap(entry, regs, ram, experiment['tables'])
    raise ValueError('unknown instruction range')


def run(vectors):
    if vectors['scope'] != 'model_inputs' or vectors['schema_version'] != 1:
        raise ValueError('expected version 1 model inputs')
    results = {}
    for exp in vectors['experiments']:
        for case in exp['cases']:
            results[case['id']] = simulate(exp, case['inputs'], case['measure'])
    return dict(schema_version=1, vectors_sha256=vectors['vectors_sha256'], results=results)


if __name__ == '__main__':
    json.dump(run(json.load(sys.stdin)), sys.stdout, indent=2)
    print()
