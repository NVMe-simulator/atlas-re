"""Test queue ordering on synthetic schedules. Requires Unicorn 2.1.4.

By default, exercise only the Python model. Supply a local dossier or
--member ATH1CABC.bin to compare each event with the pinned instructions.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
from types import ModuleType

PROGRAM_SHA = 'bb5b36fdaf2c7a4efaaf30fb0fca864099f2d4c1cd2ea7bc586d1829b318169c'
MEMBER_SHA = '9ba1f59a25865693249fb2c1dad5ac3b9b127e075f02691b02dd2f961eaae873'


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load(dossier, member):
    # Use the repository driver, never Python code supplied by a dossier.
    path = Path(__file__).resolve().parents[2]/'atlas_re/replays/queue.py'
    source = path.read_bytes()
    require(sha(source) == PROGRAM_SHA, 'unexpected queue model')
    q = ModuleType('atlas_maxio_window')
    q.__file__ = str(path)
    sys.modules[q.__name__] = q
    exec(compile(source, str(path), 'exec'), q.__dict__)
    if member is None and dossier is None:
        return q, None
    if member is not None:
        data = member.read_bytes()
        require(sha(data) == MEMBER_SHA, 'unexpected firmware member')
        blocks = {k: data[q.BANK_OFFSET+a:q.BANK_OFFSET+b] for k, (a, b) in q.SPANS.items()}
    else:
        row = json.loads((dossier/'replay/evidence.json').read_text())
        require(row['member_sha256'] == MEMBER_SHA, 'unexpected provenance')
        blocks = {}
        for key, (a, b) in q.SPANS.items():
            span = row['evidence'][key]
            coords = span['va'], span['member_offset'], span['size']
            require(coords == (a, q.BANK_OFFSET+a, b-a), 'unexpected coordinates')
            blocks[key] = bytes.fromhex(span['hex'])
            require(len(blocks[key]) == b-a, 'unexpected span size')
    require(sha(b''.join(blocks.values())) == q.DIGEST, 'evidence digest differs')
    return q, blocks


def exercise(q, blocks, length, poll_first):
    tags = [3, *range(10, 10+length)]
    table = bytearray(b'\xa5' * (q.SLOTS*q.STRIDE))
    desc = q.PROFILES[0]
    for tag in tags:
        offset = tag*q.STRIDE
        struct.pack_into('<HBBH', table, offset, q.SENTINEL, 0x1e, desc.flags, desc.link_field)
        struct.pack_into('<II', table, offset+0x10, desc.value, desc.marker)
    model = q.Reference(table, 1)
    cpu = q.Replay(blocks, table, 1) if blocks is not None else None
    transitions = 0

    def advance(event, tag=None):
        nonlocal transitions
        if event == 'arrival':
            model.dispatch(tag, desc.type_after_dispatch)
            if cpu:
                cpu.cpu.mem_write(cpu.kind, bytes([desc.type_after_dispatch]))
                cpu.cpu.reg_write(q.UC_ARM_REG_R0, tag)
                cpu.call(q.SPANS['dispatch'][0], q.STOP)
        elif event == 'ack':
            model.port &= ~1
            if cpu:
                current = q.u32(cpu.cpu.mem_read(cpu.port, 4), 0)
                cpu.cpu.mem_write(cpu.port, struct.pack('<I', current & ~1))
        elif event == 'poll':
            model.service()
            if cpu:
                cpu.call(*q.SPANS['scheduler_call'])
        else:
            raise ValueError(event)
        if cpu:
            cpu.check(model)
        transitions += 1

    advance('arrival', tags[0])
    require(not model.writes and list(model.pending) == [3], 'first arrival was not deferred')
    order = ('ack', 'poll', 'arrival') if poll_first else ('ack', 'arrival', 'poll')
    for tag in tags[1:]:
        for event in order:
            advance(event, tag)
    waiting = list(model.pending)
    advance('ack')
    advance('poll')
    issued = [v >> 16 for v in model.writes]
    expected = tags if poll_first else tags[1:]+tags[:1]
    require(issued == expected and not model.pending and waiting == ([tags[-1]] if poll_first else [3]),
            'ordering differs')
    return dict(burst=length, ordering='/'.join(order), deferred_tag_issue_position=issued.index(3)+1,
                pending_before_final_poll=waiting, issued_first_four=issued[:4], issued_last_four=issued[-4:],
                issued_count=len(issued), writes_sha256=sha(b''.join(struct.pack('<I', v) for v in model.writes)),
                transitions=transitions)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument('dossier', nargs='?', type=Path)
    source.add_argument('--member', type=Path)
    args = parser.parse_args()
    q, blocks = load(args.dossier, args.member)
    rows = [exercise(q, blocks, n, p) for n in (1, 8, 64, 256) for p in (False, True)]
    transitions = sum(r['transitions'] for r in rows)
    result = dict(mode='model_only' if blocks is None else 'compared_to_firmware',
                  reference_driver_sha256=PROGRAM_SHA,
                  scope='Finite event-order experiment on the local issue path, no NAND completion or timing model.',
                  results=rows, transitions=transitions, firmware_comparisons=0 if blocks is None else transitions)
    if blocks is not None:
        result.update(member_sha256=MEMBER_SHA, evidence_sha256=q.DIGEST)
    print(json.dumps(result, indent=2))
