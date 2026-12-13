"""Bounded local SSA origins for one instruction. Navigation, never evidence."""
from collections import deque

from .operand_patterns import patterns


def describe(roots, max_ops=40, depth=6):
    pending, ids, nodes = deque(), {}, []
    cuts = set()

    def enqueue(op, level):
        seq = op.getSeqnum()
        key = str(seq.getTarget()), int(seq.getTime())
        if key in ids:
            return ids[key]
        if level > depth or len(ids) >= max_ops:
            cuts.add('depth' if level > depth else 'operations')
            return None
        idx = ids[key] = len(ids)
        pending.append((idx, op, level))
        return idx

    root_ids = [enqueue(op, 0) for op in roots]
    while pending:
        idx, op, level = pending.popleft()
        kind = str(op.getMnemonic())
        args = []
        for i in range(min(8, op.getNumInputs())):
            v = op.getInput(i)
            bits = 8 * int(v.getSize())
            arg = dict(bits=bits)
            if i == 0 and kind in ('LOAD', 'STORE'):
                arg['space_id'] = int(v.getOffset())
            elif v.isConstant():
                arg['constant'] = hex(int(v.getOffset()) % (1 << bits))
            elif v.getDef() is not None:
                arg['producer'] = enqueue(v.getDef(), level + 1)
            else:
                arg['live_in'] = str(v.getAddress())
            args.append(arg)
        if op.getNumInputs() > 8:
            cuts.add('operands')
        nodes.append(dict(id=idx, pc=hex(int(op.getSeqnum().getTarget().getOffset())),
                          op=kind, inputs=args))
    return dict(roots=root_ids, operations=nodes, clipped=sorted(cuts))


def local_slice(backend, module, address):
    from ghidra.app.decompiler import DecompInterface
    from ..workflow.audit import opened_in_pass
    api = backend.api(module)
    pc = api.toAddr(hex(int(address, 0)))
    fn = api.getCurrentProgram().getFunctionManager().getFunctionContaining(pc)
    if fn is None:
        raise ValueError('no function at this instruction')
    entry = hex(int(fn.getEntryPoint().getOffset()))
    if (module, entry) not in opened_in_pass(backend.search_calls, backend.active_pass):
        raise ValueError('open function in this pass before slicing an instruction')
    decomp = DecompInterface()
    try:
        decomp.openProgram(api.getCurrentProgram())
        high = decomp.decompileFunction(fn, 15, backend.monitor).getHighFunction()
        if high is None:
            return dict(status='decompilation_unavailable', entry=entry)
        roots = list(high.getPcodeOps(pc))
        if not roots:
            return dict(status='no_high_pcode_at_site', entry=entry)
        result = describe(roots[:8])
        if len(roots) > 8:
            result['clipped'].append('roots')
        return dict(status='candidate_slice', entry=entry, patterns=patterns(result), **result)
    finally:
        decomp.dispose()
