"""Cross-check archived ARC experiments using the synthetic data and observed bus accesses.

Takes the JSON output of ./run.py replay DIR. Ignores all 'expect' and scenario labels.
"""
import json
from pathlib import Path
import sys


def check(ok, text):
    if not ok:
        raise ValueError('MX500 experiment: '+text)


def little(data, start=0, size=None):
    raw = bytes.fromhex(data)
    if size is not None:
        check(start + size <= len(raw), 'short memory range')
        raw = raw[start:start+size]
    return int.from_bytes(raw, 'little')


def selection(case):
    ram = case['inputs']['memory']
    out = case['observed']
    scores = ram['0x801cc440']
    bits = little(ram['0x801b9800'])
    alternate = little(ram['0x10001108']) & 3 == 1 and not little(ram['0x100008b9'])
    links = ram['0x801c8440' if alternate else '0x801dcc40']
    minimum = little(ram['0x10000038']) if alternate else 0
    current = little(ram['0x1000088e'])
    active = little(ram[hex(little(ram['0x10000d08']))])
    visited, pairs, seen = [], [], set()
    while current != 65535:
        check(current not in seen, 'loop in synthetic input')
        seen.add(current)
        if not visited or current >= minimum:
            visited.append(current)
            enabled = not (bits & (1 << current)) or active == current and little(ram['0x100008b0'])
            score = little(scores, 4*current, 4)
            if enabled and current and score != 0xffffffff:
                pairs.append((current, score))
        current = little(links, 2*current, 2)
    winner = min(pairs, key=lambda p: p[1], default=(65535, 0xffffffff))
    regs = out['registers']
    check((regs['r14'], regs['r15']) == winner and regs['r17'] == 65535, 'selector differs from ordered minimum')
    check(little(out['memory']['0x100008b9']) == little(ram['0x100008b9'])+1, 'state did not advance')
    check(case['trace'].count('0x93c0') == case['trace'].count('0x93e8') == len(visited), 'helper calls/returns')
    accesses = [(int(e['address'], 16), little(e['hex'])) for e in out['events'] if e['op'] == 'read']
    masks = [(a, v) for a, v in accesses if 0x800220a0 <= a < 0x800220a8]
    check(masks == [(0x800220a0 + i % 8, 1 << (i % 8)) for i in visited], 'mask order')
    bitmap = [(a, v) for a, v in accesses if 0x801b9800 <= a < 0x801b9802]
    check(bitmap == [(0x801b9800 + i//8, (bits >> (8*(i//8))) & 255) for i in visited], 'bitmap order')
    return len(visited), alternate


def verify(report):
    data = report.get('instruction_tests', report)
    check(data['status'] == 'PASSED', 'expected a passing test report')
    counts, instructions, helpers, alternate = {}, 0, 0, 0
    for exp in data['experiments']:
        pc = int(exp['entry'], 16)
        counts[exp['entry']] = len(exp['cases'])
        for row in exp['cases']:
            check(row['status'] == 'PASSED' and row['stop'] == exp['end'], 'unexpected stop')
            instructions += len(row['trace'])
            out, inputs = row['observed'], row['inputs']
            if pc == 0x80053f42:
                count, alt = selection(row)
                helpers += count
                alternate += int(alt)
            elif pc == 0x80025a58:
                n = inputs['registers']['r2']
                writes = [(120, n)]
                if n >= 1 << 28:
                    writes.append((120, (1 << 28)-1))
                writes.append((200, n))
                check(all(e['op'] == 'write' and len(e['hex']) == 8 for e in out['events']), 'access size')
                check([(int(e['address'], 16)-0x40000000, little(e['hex'])) for e in out['events']] == writes,
                      'Identify writes')
            elif pc == 0x9d8c:
                n = inputs['registers']['r0']
                signed = n - (1 << 32) if n >= 1 << 31 else n
                check(out['registers']['r0'] == ((signed+1) & 255 if signed < 158 else 0), 'cursor boundary')
            else:
                check(pc in (0x947a, 0x94da, 0x93c8), 'unknown operation')
                index = inputs['registers']['r1' if pc == 0x93c8 else 'r13']
                base, raw = next(iter(inputs['memory'].items()))
                value, bit = little(raw), 1 << index
                if pc == 0x93c8:
                    check(out['registers']['r0'] == (value & bit) >> (8*(index//8)), 'returned bitmap byte')
                    expected = value
                else:
                    expected = value | bit if pc == 0x947a else value & ~bit
                check(little(out['memory'][base]) == expected, 'resulting bitmap')
    check(counts.get('0x80053f42', 0) >= 44 and helpers >= 86 and alternate >= 4, 'lost selector cases')
    check(sum(counts.values()) == data['total_cases'] >= 72, 'lost cases')
    return dict(cases=data['total_cases'], steps=instructions, entries=counts,
                bitmap_calls=helpers, alternate_link_cases=alternate)


if __name__ == '__main__':
    print(json.dumps(verify(json.loads(Path(sys.argv[1]).read_text())), indent=2))
