"""Exercise the real p-code callbacks, register widths, memory boundaries and event order."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from atlas_re.common import read_json
from atlas_re.simulation.experiment_engine import Engine
from atlas_re.simulation.experiments import Code, experiment
from atlas_re.simulation.model_vectors import compare_model, model_inputs
from atlas_re.simulation.recording import recorded
from atlas_re.simulation.replay_runner import replay_dossier


ROOT = Path(__file__).resolve().parents[1]
FLAGS = dict(NG=0, ZR=0, CY=0, OV=0)


def program(*instructions, language='ARM:LE:32:v8', mode='default'):
    raw = b''
    rows = {}
    for value, name in instructions:
        pc = 0x1000+len(raw)
        raw += bytes.fromhex(value)
        rows[pc] = dict(hex=value, instruction=f'{pc:#x}: {value}  {name}')
    return Engine(Code('m000', language, 0x1000, 0x1000+len(raw), raw, rows, []), {}, mode)


def run(cpu, registers, *, memory=None, expect=None, watch=None, steps=4):
    return cpu.run(dict(name='test', inputs=dict(registers=registers, memory=memory or {}),
                        expect=dict(registers={}, memory={}) | (expect or {}), watch=watch or []), steps)


def probe_interworking():
    # Thumb BLX r2 -> A32 MOV r0,#1 / BX lr -> Thumb MOV r1,r0.
    rows = {0x1000: ('9047', 'blx'), 0x1002: ('0146', 'mov'),
            0x2000: ('0100a0e3', 'mov'), 0x2004: ('1eff2fe1', 'bx')}
    instructions = {pc: dict(hex=value, instruction=f'{pc:#x}: {value}  {mnemonic}')
                    for pc, (value, mnemonic) in rows.items()}
    code = Code('m000', 'ARM:LE:32:v7', 0x1000, 0x1004, bytes.fromhex('90470146'), instructions, [],
                helpers={0x2000: bytes.fromhex('0100a0e31eff2fe1')}, sources={0x2000: 'm008'})
    engine = Engine(code, {}, 'thumb')
    case = run(engine, dict(FLAGS, r2=0x2000), expect=dict(registers=dict(r1=1, lr=0x1003), events=[]))
    assert case['status'] == 'PASSED' and case['trace'] == ['0x1000', '0x2000', '0x2004', '0x1002'], case
    for other in (0x2001, 0x3000):
        wrong = run(engine, dict(FLAGS, r2=other))
        assert wrong['status'] == 'INCOMPLETE', wrong


def probe_barriers():
    cases = [('default', ('001080e5', 'str'), ('5ff07ff5', 'dmb'), ('002090e5', 'ldr'), '0x1004'),
             ('thumb', ('0160', 'str'), ('bff35f8f', 'dmb'), ('0268', 'ldr'), '0x1002')]
    for mode, store, barrier, load, pc in cases:
        cpu = program(store, barrier, load, mode=mode)
        case = run(cpu, dict(FLAGS, r0=0x2000, r1=0x10203040), memory={'0x2000': '00000000'},
                   expect=dict(registers={'r2':0x10203040}, events=[
                       dict(op=op, address='0x2000', hex='40302010') for op in ('write', 'read')]))
        assert case['status'] == 'PASSED', case
        assert case['barriers'] == [dict(instruction=pc, kind='dmb_sy', after_events=1,
                                         scope='single_thread_immediate_memory')], case
    for opcode, name, mode in [('5bf07ff5', 'dmb', 'default'), ('4ff07ff5', 'dsb', 'default'),
                               ('bff35b8f', 'dmb', 'thumb')]:
        case = run(program((opcode, name), mode=mode), FLAGS)
        assert case['status'] == 'INCOMPLETE' and 'unsupported memory barrier' in case['reason'], case
        assert not case['barriers'], case


def probe_byteorder(endian):
    a64 = 'AARCH64:'+endian+':64:v8A'
    mips = 'MIPS:'+endian+':32:default'
    order = 'big' if endian == 'BE' else 'little'
    base = 0x20304050
    data = {hex(base): 'cafebabe00000000'}

    def word(value):
        return value.to_bytes(4, order).hex()

    for pair, ptr, src, dest in (
        (program(('010040b9', 'ldr'), ('020400b9', 'str'), language=a64), 'x0', 'x2', 'x1'),
        (program((word(0x8c820000), 'lw'), (word(0xac850004), 'sw'), language=mips), 'a0', 'a1', 'v0'),
    ):
        events = [dict(op='read', address=hex(base), hex='cafebabe'),
                  dict(op='write', address=hex(base+4), hex=word(0x12345678))]
        expected = 0xcafebabe if endian == 'BE' else 0xbebafeca
        case = run(pair, {ptr: base, src: 0x12345678}, memory=data,
                   expect=dict(registers={dest: expected}, memory={hex(base+4): word(0x12345678)}, events=events))
        assert case['status'] == 'PASSED', case
    add = program(('00040091', 'add'), language=a64)
    case = run(add, {'x0': 0xabcdef0123456789}, expect=dict(registers={'x0': 0xabcdef012345678a}))
    assert case['status'] == 'PASSED', case

    jr, slot = (word(0x03e00008), 'jr'), (word(0x24820003), '_addiu')
    branch = program(jr, slot, language=mips)
    regs = {'a0': 0xdeadca00, 'ra': 0x1008}
    case = run(branch, regs, expect=dict(registers={'v0': 0xdeadca03}), steps=2)
    assert case['status'] == 'PASSED' and case['trace'] == ['0x1000', '0x1004'], case
    for case, reason in [
        (run(branch, regs, steps=1), 'limit reached'),
        (run(program(jr, language=mips), regs), 'delay slot'),
        (run(program(jr, (slot[0], '_nop'), language=mips), regs), 'ASM decode mismatch'),
        (run(program((word(0x50850001), 'beql'), slot, language=mips), regs), 'unsupported delay slot'),
    ]:
        assert case['status'] == 'INCOMPLETE' and reason in case['reason'], case
        assert case['trace'] == [], case


def probe_experiments():
    with tempfile.TemporaryDirectory() as name:
        target = Path(name)/'with-tests'
        result = experiment(ROOT/'examples/device_fixture', ROOT/'examples/experiments/arm.json', target)
        assert result['status'] == 'PASSED', result
        replay = replay_dossier(target)
        assert replay['recording_comparison']['status'] == 'IDENTICAL'
        offline = recorded(target)
        assert offline['execution'] == 'recorded' and model_inputs(offline) == model_inputs(replay)
        assert replay['experiments'] == result['experiments']
        assert read_json(target/'simulator.json')['experiments']['cases'] == 1
        copied = experiment(ROOT/'examples/device_fixture', None, Path(name)/'reused', reuse_tests=target)
        assert copied['status'] == 'PASSED' and copied['experiments'] == replay['experiments']
        assert copied['transfer']['bindings'][0]['ranges'][0]['address'] == '0x1000'
        model = subprocess.run([sys.executable, '-I', ROOT/'examples/model.py'],
                               input=json.dumps(model_inputs(replay)), text=True,
                               stdout=subprocess.PIPE, check=True)
        prediction = json.loads(model.stdout)
        assert compare_model(result, prediction)['status'] == 'PASSED'
        assert compare_model(offline, prediction)['execution'] == 'recorded'
        next(iter(prediction['results'].values()))['registers']['r0'] = 2
        assert compare_model(result, prediction)['status'] == 'MISMATCH'
        assert compare_model(offline, prediction)['status'] == 'MISMATCH'

    arm = program(('0100a0e3', 'mov'))
    observed = run(arm, FLAGS, watch=['r0'])
    assert observed['status'] == 'OBSERVED' and observed['observed']['registers'] == {'r0': 1}, observed
    for case, reason in [
        (run(arm, {}), 'uninitialized register CY'),
        (run(arm, FLAGS, watch=['r1']), 'uninitialized register r1'),
        (run(program(('feffffea', 'b')), FLAGS), 'limit reached'),
        (run(program(('001080e5', 'str')), dict(FLAGS, r0=0x1000, r1=1)), 'write outside'),
        (run(program(('001090e5', 'ldr')), dict(FLAGS, r0=0x2000)), 'read outside'),
        (run(program(('0100a0e3', 'add')), FLAGS), 'ASM decode mismatch'),
        (run(program(('1eff2fe1', 'bx')), dict(FLAGS, lr=0x2000)), 'execution left'),
    ]:
        assert case['status'] == 'INCOMPLETE' and reason in case['reason'], case
    for name, value in [('unk', 0), ('pc', 1), ('r0', 1 << 32)]:
        try:
            run(arm, {name: value})
        except ValueError:
            continue
        raise AssertionError('invalid register accepted: '+name)

    pair = program(('001090e5', 'ldr'), ('042080e5', 'str'))
    ram = {'0x2000': 'abcd123400000000'}
    events = [dict(op='read', address='0x2000', hex='abcd1234'), dict(op='write', address='0x2004', hex='01020304')]
    for order, outcome in ((events, 'PASSED'), (events[::-1], 'MISMATCH')):
        case = run(pair, dict(FLAGS, r0=0x2000, r2=0x04030201), memory=ram,
                   expect=dict(registers={'r1': 0x3412cdab}, memory={'0x2004': '01020304'}, events=order))
        assert case['status'] == outcome, case
    thumb = program(('0320', 'movs'), mode='thumb')
    assert run(thumb, FLAGS, expect=dict(registers={'r0': 3}))['status'] == 'PASSED'
    # PC-relative RAM accesses can be represented as COPY with an address
    # operand. They need the same boundaries and events as indirect accesses.
    for instruction, action in [(('00009fe5', 'ldr'), 'read'), (('00008fe5', 'str'), 'write')]:
        cpu = program(instruction)
        regs = dict(FLAGS, r0=0x456789ab)
        data = '01020304' if action == 'read' else 'ab896745'
        case = run(cpu, regs, memory={'0x1008':'01020304'},
                   expect=dict(memory={'0x1008':data}, events=[dict(op=action, address='0x1008', hex=data)]))
        assert case['status'] == 'PASSED', case
        denied = run(cpu, regs)
        assert denied['status'] == 'INCOMPLETE' and action+' outside' in denied['reason'], denied
    direct = program(('0049', 'ldr'), ('227b', 'ldrb'), mode='thumb')
    case = run(direct, {'r4':0x2000}, memory={'0x1004':'3456789a', '0x200c':'34'},
               expect=dict(registers={'r1':0x9a785634, 'r2':0x34}, events=[
                   dict(op='read', address='0x1004', hex='3456789a'),
                   dict(op='read', address='0x200c', hex='34')]))
    assert case['status'] == 'PASSED', case
    jump = program(('ffffffea', 'b'))
    assert run(jump, FLAGS, expect=dict(events=[]))['status'] == 'PASSED'
    probe_interworking()
    probe_barriers()
    for width in ('32', '64'):
        rv = program(('0505', 'c.addi'), ('13051500', 'addi'), language='RISCV:LE:'+width+':default')
        start = (1 << int(width))-1
        case = run(rv, {'a0': start}, expect=dict(registers={'a0': 1}))
        assert case['status'] == 'PASSED', case
    for endian in ('LE', 'BE'):
        probe_byteorder(endian)
    return dict(name='archived_experiments', checked=['ARM', 'Thumb', 'RV32', 'RV64',
                                                      'A64LE', 'A64BE', 'MIPS32LE', 'MIPS32BE'])


if __name__ == '__main__':
    print(probe_experiments())
