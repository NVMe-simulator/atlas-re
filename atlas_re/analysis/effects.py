"""Read-only navigation from memory effects, not a second source of evidence."""
from itertools import islice


def pc(op):
    return hex(int(op.getSeqnum().getTarget().getOffset()))


def expr(node, depth=0, budget=None):
    """Small value/address expression preserving operand order and widths.
    Opaque leaves include the defining PC, not an invented reaching store.
    """
    if budget is None:
        budget = [14]
    bits = int(node.getSize())*8
    if node.isConstant():
        return hex(int(node.getOffset()) % (1 << bits))
    definition = node.getDef()
    if definition is None:
        return f'input[{node.getAddress()}:{bits}]'
    kind = str(definition.getMnemonic())
    if depth >= 4 or budget[0] <= 0 or kind in ('MULTIEQUAL','INDIRECT','CALL','CALLIND'):
        return f'{kind}@{pc(definition)}'
    budget[0] -= 1
    operands = list(islice(definition.getInputs(), 3))
    if kind == 'LOAD':
        # Space and width matter: do not claim a reaching writer for this LOAD.
        return f'load{bits}[space={operands[0].getOffset()},{expr(operands[1], depth+1, budget)}]@{pc(definition)}'
    return f'{kind}:{bits}('+','.join(expr(v, depth+1, budget) for v in operands)+')'


def incoming(op):
    block = op.getParent(); guards = []
    if block is None:
        return guards
    for i in range(min(8,block.getInSize())):
        pred = block.getIn(i)
        last = pred.getLastOp()
        if last is not None and str(last.getMnemonic()) == 'CBRANCH':
            guards.append(pc(last))
    return sorted(set(guards))


def effects(backend,module,address,offset=0,limit=8):
    from ..workflow.audit import opened_in_pass
    from ghidra.app.decompiler import DecompInterface
    if offset < 0 or not 1 <= limit <= 24:
        raise ValueError('offset >= 0 and limit between 1 and 24 required')
    api = backend.api(module); p = api.getCurrentProgram(); listing = p.getListing()
    fn = p.getFunctionManager().getFunctionContaining(api.toAddr(hex(int(address,0))))
    if fn is None:
        raise ValueError('no function at address')
    entry = hex(int(fn.getEntryPoint().getOffset()))
    if (module,entry) not in opened_in_pass(backend.search_calls, backend.active_pass):
        raise ValueError('open function in this pass before listing effects')
    key = module,entry,int(p.getModificationNumber())
    cached = getattr(backend,'effect_cache',None)
    if not cached or cached[0] != key:
        sites = {}; raw = 0
        for ins in listing.getInstructions(fn.getBody(),True):
            widths = [8*int(op.getInput(2).getSize()) for op in ins.getPcode() if str(op.getMnemonic())=='STORE']
            direct = [hex(int(ref.getToAddress().getOffset())) for ref in ins.getReferencesFrom()
                      if ref.getReferenceType().isWrite() and ref.getToAddress().isMemoryAddress()]
            if widths or direct:
                k = hex(int(ins.getAddress().getOffset())); raw += 1
                sites[k] = dict(site=k,asm=str(ins),raw_store_bits=widths,direct_write_refs=direct[:4],ssa=[])
        dc=DecompInterface(); available=False
        try:
            dc.openProgram(p); high=dc.decompileFunction(fn,15,backend.monitor).getHighFunction()
            if high is not None:
                available=True
                for op in high.getPcodeOps():
                    site=sites.get(pc(op))
                    if site is None or len(site['ssa'])>=3:
                        continue
                    kind=str(op.getMnemonic()); out=op.getOutput()
                    if kind=='STORE':
                        obj=expr(op.getInput(1)); value=op.getInput(2); source=expr(value);bits=int(value.getSize())*8
                    elif out is not None and out.getAddress().isMemoryAddress() and kind not in ('INDIRECT','MULTIEQUAL'):
                        obj=str(out.getAddress());source=expr(out);bits=int(out.getSize())*8
                    else:
                        continue
                    site['ssa'].append(dict(destination=obj, value=source, bits=bits, incoming_conditional_pcs=incoming(op)))
        finally:
            dc.dispose()
        rows=list(sites.values()); backend.effect_cache=key,available,rows
    else:
        _,available,rows=cached
    return dict(module=module,entry=entry,high_pcode=available,sites=len(rows),writes=rows[offset:offset+limit],
                next_offset=offset+limit if offset+limit<len(rows) else None,
                scope='Listing order, not execution order. Local stores only; calls, IRQ, DMA and reaching writers are not expanded.')


def object_paths(backend,module,address,offset=0,limit=12):
    """Find users of direct object addresses and of aligned pointer words in
    source-backed memory. A read of a literal is not a read of its pointee.
    """
    from pathlib import Path
    if offset<0 or not 1<=limit<=32:
        raise ValueError('offset >= 0 and limit between 1 and 32 required')
    api=backend.api(module);p=api.getCurrentProgram(); refs=p.getReferenceManager(); fm=p.getFunctionManager()
    width=int(p.getDefaultPointerSize()); a=int(address,0)
    if width not in (2,4,8) or not 0<a<1<<(width*8):
        raise ValueError('nonzero pointer-sized object address required')
    order='big' if p.getLanguage().isBigEndian() else 'little'
    data=Path(next(m['path'] for m in backend.triage['modules'] if m['id']==module)).read_bytes()
    needle=a.to_bytes(width,order); slots=[]; truncated=False
    for reg in backend.selected[module]['regions']:
        start=reg['file_offset'];end=start+reg['file_size'];off=start
        while (pos:=data.find(needle,off,end))>=0:
            off=pos+1;va=reg['start']+pos-start
            if va%width:continue
            if len(slots)>=128:
                truncated=True;break
            slots.append((va,pos))
        if truncated:break
    rows=[]; capped=False
    for target,off in [(a,None),*slots]:
        for ref in refs.getReferencesTo(api.toAddr(hex(target))):
            site=ref.getFromAddress();fn=fm.getFunctionContaining(site)
            if fn is None or p.getListing().getInstructionAt(site) is None:continue
            if len(rows)>=512:
                capped=True;break
            rows.append(dict(site=hex(int(site.getOffset())),entry=hex(int(fn.getEntryPoint().getOffset())),
                             kind=str(ref.getReferenceType()),via_slot=hex(target) if off is not None else None,
                             slot_file_offset=off))
        if capped:break
    return dict(module=module,object=hex(a),pointer_slots=len(slots),truncated=truncated or capped,paths=rows[offset:offset+limit],
                next_offset=offset+limit if offset+limit<len(rows) else None,
                scope='References to candidate pointer words do not establish pointee access or aliasing.')
