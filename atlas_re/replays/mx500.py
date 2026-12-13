"""Bounded MX500 selector and ATA Identify paths on the Ghidra ARCompact SLEIGH engine."""
import hashlib
import itertools
import json
from pathlib import Path
import struct


# (VA, member offset, size, SHA-256). The module number depends on the archive reader.
SPANS = {
    'index_scan': (0x80053f42, 0x54762, 174,
                   '5485d962f2a7c589341f394f2c0aded0ad87acdc0c6be627a9dad8fa92272279'),
    'identify': (0x80025a58, 0x26278, 30,
                 'd597a3d99558faabb779db972ec70fc2395bed3ddc78eb7162f1dedadd17d2ea'),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


class Arc:
    def __init__(self, blocks):
        from ghidra.pcode.emu import PcodeEmulator
        from ghidra.pcode.exec import PcodeExecutorStatePiece
        from ghidra.program.model.lang import LanguageID
        from ghidra.program.util import DefaultLanguageService
        from jpype import JByte, JArray, JLong
        self.lang = DefaultLanguageService.getLanguageService().getLanguage(LanguageID('ARCompact:LE:32:default'))
        self.address = lambda n: self.lang.getDefaultSpace().getAddress(JLong(n))
        self.machine = PcodeEmulator(self.lang)
        self.thread = self.machine.newThread()
        self.state = self.thread.getState()
        self.inspect = PcodeExecutorStatePiece.Reason.INSPECT
        self.blob = JArray(JByte)
        for key, block in blocks.items():
            start, _, size, sha = SPANS[key]
            require(len(block) == size and hashlib.sha256(block).hexdigest() == sha, f'{key}: ARC span mismatch')
            self.write(start, block)

    def write(self, pc, data):
        self.state.setVar(self.address(pc), len(data), True, self.blob(data))

    def read(self, pc, size):
        return bytes(self.state.getVar(self.address(pc), size, True, self.inspect))

    def reg(self, name, value=None):
        r = self.lang.getRegister(name)
        if value is not None:
            self.state.setVar(r, self.blob(struct.pack('<I', value)))
        else:
            return int.from_bytes(bytes(self.state.getVar(r, self.inspect)), 'little')

    def execute(self, key, helper=None):
        start, _, size, _ = SPANS[key]
        self.thread.overrideCounter(self.address(start))
        for _ in range(512):
            pc = self.thread.getCounter().getOffset()
            if pc == start+size:
                return
            if pc == 0x93c0 and helper is not None:
                require(self.reg('r0') == 0x801b9800 and self.reg('blink') == 0x80053f62, 'helper ABI mismatch')
                self.reg('r0', helper(self.reg('r1')))
                self.thread.overrideCounter(self.address(0x80053f62))
            else:
                require(start <= pc < start+size, f'unexpected control transfer to {pc:#x}')
                self.thread.stepInstruction()
        raise ValueError('ARC path did not terminate')


def compare(cpu):
    # Reach the ordinary linked-list path of selector mode 36. Inject the return of
    # one helper only; real instructions perform the filter, comparison and traversal.
    scans = 0
    examples = []
    scores = (0, 5, 5, 0xffffffff, 0x80000000, 0x7fffffff)
    for chain, masked, active_ok in itertools.product(((), (0,1,2), (2,1,0), (3,), (4,5), (5,4)),
                                                      ((), (1,), (1,2,4)), (0,1)):
        cpu.reg('r16', 0x10001108); cpu.write(0x10001108, b'\x00')
        cpu.reg('r22', 0x100008b9); cpu.write(0x100008b9, b'\x01')
        cpu.write(0x1000088e, struct.pack('<H', chain[0] if chain else 0xffff))
        cpu.write(0x10000d08, struct.pack('<I', 0x300000)); cpu.write(0x300000, b'\x01\x00')
        cpu.write(0x100008b0, struct.pack('<I', active_ok))
        cpu.reg('r14', 0xffff); cpu.reg('r15', 0xffffffff)
        for i, index in enumerate(chain):
            cpu.write(0x801cc440+4*index, struct.pack('<I',scores[index]))
            cpu.write(0x801dcc40+2*index, struct.pack('<H',chain[i+1] if i+1<len(chain) else 0xffff))
        visited = []
        def helper(index):
            visited.append(index)
            return int(index in masked)
        cpu.execute('index_scan', helper)
        eligible = [i for i in chain if i and scores[i] != 0xffffffff and
                    (i not in masked or (i == 1 and active_ok != 0))]
        best = min(eligible, key=scores.__getitem__) if eligible else 0xffff
        require((visited, cpu.reg('r14'), cpu.reg('r15'), cpu.reg('r17'), cpu.read(0x100008b9,1)) ==
                (list(chain), best, scores[best] if eligible else 0xffffffff, 0xffff, b'\x02'), 'index scan mismatch')
        if not masked and not active_ok:
            examples.append(dict(chain=list(chain), scores=[scores[i] for i in chain], selected=best))
        scans += 1
    capacities = [0, 1, 0xffffffe, 0xfffffff, 0x10000000, 0x80000000, 0xffffffff]
    for value in capacities:
        page = bytearray([0xa5]*512)
        cpu.write(0x40000000, page); cpu.reg('r2', value)
        cpu.execute('identify')
        struct.pack_into('<I',page,120,min(value,0xfffffff)); struct.pack_into('<I',page,200,value)
        require(cpu.read(0x40000000,512) == page, 'Identify capacity mismatch')
    return dict(selector_scenarios=scans, identify_inputs=capacities, examples=examples,
                scope='Mode 36, ordinary list only; helper 0x93c0 returns a supplied bit. End before fallback. '
                      'Strict unsigned minimum, first equal score retained; GC victim identity not established. '
                      'Identify writes only, not host transfer.')


def replay(row):
    blocks = {}
    for key, (start, off, size, _) in SPANS.items():
        item = row['evidence'][key]
        if (item['va'], item['member_offset'], item['size']) != (start, off, size):
            raise ValueError('MX500 span coordinates differ: ' + key)
        blocks[key] = bytes.fromhex(item['hex'])
    return compare(Arc(blocks))


if __name__ == '__main__':
    import pyghidra
    pyghidra.start()
    print(json.dumps(replay(json.loads(Path(__file__).with_name('evidence.json').read_bytes())), indent=2))
