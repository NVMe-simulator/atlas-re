"""Run one isolated concrete Ghidra p-code machine per archived ASM example."""
import os

from ..workflow.backend import worker_environment
from .experiments import number
from ..model import require


# Exact A32 and Thumb-2 encodings. Ghidra 12.2 passes a 5-bit option
# including the fixed high bit in the Thumb-2 SLEIGH userop.
_DMB_SY = {'5ff07ff5': 0x0f, 'bff35f8f': 0x1f}


def _callback_proxy(recorder):
    """Observe selected callbacks while preserving Ghidra's interface defaults and overloads."""
    from ghidra.pcode.emu import PcodeEmulationCallbacks
    from java.lang import Class
    from java.lang.reflect import InvocationHandler, Proxy
    from jpype import JArray, JProxy

    class Handler:
        def invoke(self, proxy, method, args):
            callback = getattr(recorder, str(method.getName()), None)
            if callback is not None:
                try:
                    result = callback(*args)
                    if result is not None:
                        return result
                except Exception as exc:
                    # Exceptions raised across the JVM proxy can lose the Python message.
                    recorder.error = str(exc)
                    raise
            if method.isDefault():
                return InvocationHandler.invokeDefault(proxy, method, args)
            raise ValueError('unsupported emulator callback: '+str(method.getName()))

    iface = PcodeEmulationCallbacks.class_
    handler = JProxy(InvocationHandler, inst=Handler())
    return Proxy.newProxyInstance(iface.getClassLoader(), JArray(Class)([iface]), handler)


class _Recorder:
    def __init__(self, engine, ram, steps):
        self.engine = engine
        self.ram = ram
        self.steps = steps
        self.trace = []
        self.events = []
        self.event_steps = []
        self.barriers = []
        self.error = None
        self.remaining = 0

    def _check(self, instruction):
        pc = self.engine.offset(instruction.getAddress())
        row = self.engine.code.instructions.get(pc)
        require(row, 'execution outside selected instructions at '+hex(pc))
        mnemonic = row['instruction'].split()[2]
        require(bytes(instruction.getBytes()).hex() == row['hex'] and
                str(instruction.getMnemonicString()) == mnemonic, 'ASM decode mismatch at '+hex(pc))
        if self.engine.code.language.startswith(('ARM:', 'AARCH64:')) and mnemonic.lower() in ('dmb', 'dsb', 'isb'):
            require(mnemonic.lower() == 'dmb' and self.engine.code.language.startswith('ARM:LE:32:')
                    and row['hex'] in _DMB_SY, 'unsupported memory barrier at '+hex(pc))
        return pc

    def _delay_slot(self, branch, pc):
        """Ghidra executes a MIPS branch and its delay slot in a single p-code program."""
        from ghidra.app.util import PseudoInstruction
        from ghidra.program.model.mem import ByteMemBufferImpl
        from jpype import JByte, JArray

        # A branch-likely can annul its slot. Only count instructions which always execute it.
        require(self.engine.code.language.startswith('MIPS:') and branch.getDelaySlotDepth() == 1
                and branch.getLength() == 4 and str(branch.getMnemonicString()) in {
                    'j', 'jal', 'jr', 'jalr', 'b', 'bal', 'beq', 'bne', 'beqz', 'bnez',
                    'bgtz', 'blez', 'bgez', 'bltz', 'bgezal', 'bltzal',
                }, 'unsupported delay slot at '+hex(pc))
        data = next((v[pc-a+4:pc-a+8] for a, v in self.engine.rom.items()
                     if a <= pc and pc+8 <= a+len(v)), None)
        require(data and pc+4 in self.engine.code.instructions, 'missing delay slot at '+hex(pc+4))
        addr = branch.getAddress().add(4)
        buf = ByteMemBufferImpl(addr, JArray(JByte)(data), self.engine.language.isBigEndian())
        ctx = branch.getProcessorContext()
        prototype = self.engine.language.parse(buf, ctx, True)
        slot = PseudoInstruction(addr, prototype, buf, ctx)
        require(slot.isInDelaySlot() and slot.getLength() == 4 and not slot.getDelaySlotDepth()
                and slot.getFlowType().isFallthrough(), 'invalid delay slot at '+hex(pc+4))
        return self._check(slot)

    def beforeExecuteInstruction(self, thread, instruction, program):
        pc = self._check(instruction)
        addresses = [hex(pc)]
        if instruction.getDelaySlotDepth():
            addresses.append(hex(self._delay_slot(instruction, pc)))
        require(len(self.trace)+len(addresses) <= self.steps, 'instruction limit reached at '+hex(pc))
        self.remaining = 1024
        self.trace.extend(addresses)

    def handleMissingUserop(self, thread, op, frame, name, library):
        """A single thread with immediate RAM writes already preserves DMB SY order."""
        from ghidra.program.model.pcode import PcodeOp
        from java.lang import Boolean

        pc = self.engine.offset(op.getSeqnum().getTarget())
        row = self.engine.code.instructions.get(pc)
        if (str(name) == 'DataMemoryBarrier' and self.engine.code.language.startswith('ARM:LE:32:')
                and self.trace and self.trace[-1] == hex(pc) and row
                and op.getOpcode() == PcodeOp.CALLOTHER and op.getOutput() is None
                and op.getNumInputs() == 2 and op.getInput(1).isConstant()
                and op.getInput(1).getOffset() == _DMB_SY.get(row['hex'])):
            self.barriers.append(dict(instruction=hex(pc), kind='dmb_sy', after_events=len(self.events),
                                      scope='single_thread_immediate_memory'))
            return Boolean.TRUE
        raise ValueError('unsupported p-code operation '+str(name)+' at '+hex(pc))

    def beforeStepOp(self, thread, op, frame):
        from ghidra.program.model.pcode import PcodeOp
        require(self.remaining > 0, 'too many p-code operations in one instruction')
        self.remaining -= 1
        # A literal-pool LDR can compile to COPY from a RAM varnode. Such
        # operands bypass Ghidra's LOAD/STORE callbacks. A direct branch
        # uses a RAM address as its destination, without reading its contents.
        skip_target = op.getOpcode() in (PcodeOp.BRANCH, PcodeOp.CBRANCH, PcodeOp.CALL)
        for i, operand in enumerate(op.getInputs()):
            if (i or not skip_target) and operand.isAddress():
                self._direct(thread, operand, 'read')
        output = op.getOutput()
        if output and output.isAddress():
            addr = output.getAddress()
            self._check_access('write', addr.getAddressSpace(), self.engine.offset(addr), output.getSize())

    def afterStepOp(self, thread, op, frame):
        output = op.getOutput()
        if output and output.isAddress():
            self._direct(thread, output, 'write')

    def _direct(self, thread, operand, action):
        from ghidra.pcode.exec import PcodeExecutorStatePiece
        addr, size = operand.getAddress(), operand.getSize()
        pos = self.engine.offset(addr)
        self._check_access(action, addr.getAddressSpace(), pos, size)
        value = thread.getState().getVar(addr, size, True, PcodeExecutorStatePiece.Reason.INSPECT)
        self._event(action, pos, value)

    def _event(self, action, pos, value):
        require(self.trace, 'memory access outside an instruction')
        # A supported MIPS control transfer cannot touch RAM. Its delay
        # slot, when present, is the last instruction recorded for this step.
        self.event_steps.append(len(self.trace)-1)
        self.events.append(dict(op=action, address=hex(pos), hex=bytes(value).hex()))

    def readUninitialized(self, *args):
        reason = str(args[-1])
        if reason in ('RE_INIT', 'EXECUTE_DECODE'):
            # Ghidra initializes the thread before we set the PC, and may speculatively
            # fetch beyond END. Each actual instruction is matched to its ASM above.
            return
        if len(args) == 4:
            missing = args[2]
            addr, size = missing.getMinAddress(), int(missing.getNumAddresses())
            reg = self.engine.language.getRegister(addr, size) if addr.isRegisterAddress() else None
            where = 'register '+str(reg.getName()) if reg else str(missing)
        else:
            where = str(args[2].getName())+' at '+str(args[3])
        raise ValueError('uninitialized '+where+' ('+reason+')')

    def _check_access(self, op, space, pos, length):
        require(space == self.engine.space, 'unsupported memory space: '+str(space))
        areas = self.ram if op == 'write' else {**self.engine.rom, **self.ram}
        require(any(a <= pos and pos+length <= a+len(v) for a, v in areas.items()),
                op+' outside declared memory at '+hex(pos)+' ('+str(length)+' bytes)')
        require(len(self.events) < 4096, 'too many memory events')

    def beforeLoad(self, thread, op, space, address, length):
        self._check_access('read', space, self.engine.integer(address), length)

    def beforeStore(self, thread, op, space, address, length, value):
        self._check_access('write', space, self.engine.integer(address), length)

    def afterLoad(self, thread, op, space, address, length, value):
        self._event('read', self.engine.integer(address), value)

    def afterStore(self, thread, op, space, address, length, value):
        self._event('write', self.engine.integer(address), value)


class Engine:
    def __init__(self, code, tables, mode):
        try:
            import pyghidra
            if not pyghidra.started():
                os.environ['JAVA_TOOL_OPTIONS'] = worker_environment()['JAVA_TOOL_OPTIONS']
                pyghidra.start()
            from ghidra.program.model.lang import LanguageID
            from ghidra.program.util import DefaultLanguageService
            service = DefaultLanguageService.getLanguageService()
            self.language = service.getLanguage(LanguageID(code.language))
        except Exception as exc:
            raise RuntimeError('Ghidra 12.2 with '+code.language+' is required: '+str(exc)) from exc
        self.space = self.language.getDefaultSpace()
        self.byteorder = 'big' if self.language.isBigEndian() else 'little'
        self.mask = (1 << self.space.getSize()) - 1
        self.code, self.mode = code, mode
        self.rom = {code.entry: code.raw, **code.helpers, **tables}

    def integer(self, raw):
        return int.from_bytes(bytes(raw), self.byteorder)

    def offset(self, address):
        return int(address.getOffset()) & self.mask

    def _address(self, value):
        from jpype import JLong
        return self.space.getAddress(JLong(value if value < 1 << 63 else value-(1 << 64)))

    def _registers(self, values):
        occupied = set()
        for name, value in values.items():
            reg = self.language.getRegister(name)
            require(reg and not reg.isProcessorContext() and reg.getBitLength() % 8 == 0 and
                    0 < reg.getBitLength() <= 64,
                    'unknown or unsupported register: '+name)
            require(reg.getBaseRegister() != self.language.getProgramCounter().getBaseRegister(),
                    'the instruction interval sets the PC')
            size = reg.getMinimumByteSize()
            require(value < 1 << min(64, reg.getBitLength()), 'register value out of range: '+name)
            locations = range(reg.getOffset(), reg.getOffset()+size)
            require(occupied.isdisjoint(locations), 'overlapping register: '+name)
            occupied.update(locations)
            yield name, reg, value.to_bytes(size, self.byteorder)

    def run(self, case, steps):
        from ghidra.pcode.emu import PcodeEmulator
        from ghidra.pcode.exec import PcodeExecutorStatePiece
        from ghidra.program.model.lang import RegisterValue
        from java.math import BigInteger
        from jpype import JByte, JArray

        inputs, expected = case['inputs'], case['expect']
        initial = list(self._registers(inputs['registers']))
        outputs = list(self._registers(dict.fromkeys(case.get('watch', []), 0) | expected['registers']))
        ram = {number(a): bytes.fromhex(v) for a, v in inputs['memory'].items()}
        rec = _Recorder(self, ram, steps)
        observed = dict(registers={}, memory={}, events=rec.events)
        result = dict(case, observed=observed, trace=rec.trace, barriers=rec.barriers, event_steps=rec.event_steps)
        byte_array = JArray(JByte)
        inspect = PcodeExecutorStatePiece.Reason.INSPECT
        try:
            machine = PcodeEmulator(self.language, _callback_proxy(rec))
            thread = machine.newThread()
            state = thread.getState()
            for a, v in {**self.rom, **ram}.items():
                state.setVar(self._address(a), len(v), True, byte_array(v))
            for _, reg, raw in initial:
                state.setVar(reg, byte_array(raw))
            thread.overrideCounter(self._address(self.code.entry))
            if self.mode == 'thumb':
                thread.overrideContext(RegisterValue(self.language.getRegister('TMode'), BigInteger.ONE))
            while True:
                pc = self.offset(thread.getCounter())
                result['stop'] = hex(pc)
                if pc == self.code.end:
                    break
                require(pc in self.code.instructions, 'execution left selected instructions at '+hex(pc))
                thread.stepInstruction()
            for name, reg, _ in outputs:
                observed['registers'][name] = self.integer(state.getVar(reg, inspect))
            for addr, value in expected['memory'].items():
                raw = state.getVar(self._address(number(addr)), len(value)//2, True, inspect)
                observed['memory'][addr] = bytes(raw).hex()
        except Exception as exc:
            return dict(result, status='INCOMPLETE', reason=rec.error or str(exc)[:512])
        mismatches = [k for k, v in expected.items() if k != 'registers' and v != observed[k]]
        if any(observed['registers'][k] != v for k, v in expected['registers'].items()):
            mismatches.append('registers')
        if mismatches:
            return dict(result, status='MISMATCH', mismatches=mismatches)
        asserted = bool(expected['registers'] or expected['memory'] or 'events' in expected)
        return dict(result, status='PASSED' if asserted else 'OBSERVED')
