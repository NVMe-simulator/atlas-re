"""Structural leads from the active Ghidra listing. Scores only order questions."""
from collections import defaultdict
from pathlib import Path
import re

from ..mapping.load_map import pointer_tables
from .discovery import anchors, signatures, pointer_frontier, VOCAB

MARKER = re.compile(r'identify|model|serial|wwn|flush|trim|fua|nvme|sata|\bata\b', re.I)
COMMANDS = {0xec, 0xe7, 0xea, 6, 1, 2, 9}
SIZES = {512, 4096}
SENTINELS = {0xffff, 0xffffffff, -1}


def identify_templates(data):
    # ATA words 10..19, 23..26 and 27..46 hold fixed-width printable fields.
    # Require boundaries and nonblank serial/model to avoid generic ASCII runs.
    fields = re.compile(rb'(?<![ -~])([ -~]{20}).{6}[ -~]{8}([ -~]{40})(?![ -~])', re.S)
    for m in fields.finditer(data):
        offset = m.start() - 20
        if offset >= 0 and offset + 512 <= len(data) and m[1].strip() and m[2].strip():
            yield offset


def dispatch_slots(binary, table, endian, entries):
    # A compact byte-index dispatcher can place a 256-entry opcode map just
    # before its array of handlers. Adjacency alone does not prove a protocol.
    start = table['offset']
    if start < 256:
        return {}
    indexes = binary[start - 256:start]
    targets = {}
    for slot in set(indexes):
        if slot >= table['count']:
            continue
        pos = start + 4 * slot
        dest = int.from_bytes(binary[pos:pos + 4], endian)
        if dest in entries:
            targets[slot] = dest
    if len(set(targets.values())) < 8:
        return {}
    return {opcode: targets[indexes[opcode]] for opcode in (0xec, 0xe7, 0xea)
            if indexes[opcode] in targets and indexes.count(indexes[opcode]) <= 4}


def build_index(backend, module):
    from ghidra.program.model.scalar import Scalar
    from ..ghidra_worker import instruction_references, is_comparison

    api = backend.api(module)
    program = api.getCurrentProgram()
    listing = program.getListing()
    funcs = list(program.getFunctionManager().getFunctions(True))
    entries = {int(f.getEntryPoint().getOffset()) for f in funcs}
    strings = backend.raw_strings(module)
    named = {int(s['address'], 16): hits for s in strings if (hits := anchors(s['text']))}
    markers = {int(s['address'], 16): MARKER.search(s['text'])[0]
               for s in strings if MARKER.search(s['text'])}
    record = next(m for m in backend.triage['modules'] if m['id'] == module)
    regions = backend.selected[module]['regions']
    binary = Path(record['path']).read_bytes()
    for off in identify_templates(binary):
        for r in regions:
            delta = off - r['file_offset']
            if 0 <= delta <= r['file_size'] - 512:
                markers[r['start'] + delta] = 'ATA IDENTIFY layout'
    dispatch = set()
    handlers = defaultdict(dict)
    endian = 'big' if program.getLanguage().isBigEndian() else 'little'
    # Literal pools are addresses in the instruction listing, not scalar values.
    # Index a small set of distinctive data words once; a word alone is never
    # a lead until a local READ and matching loop operations are observed.
    crc_words = {}
    for number in (0x82f63b78,0xedb88320,0x04c11db7):
        needle = number.to_bytes(4,endian)
        for r in regions:
            lo=r['file_offset'];end=lo+r['file_size'];pos=lo
            while (pos:=binary.find(needle,pos,end)) >= 0:
                va=r['start']+pos-lo;pos+=1
                if va%4==0:
                    crc_words[va]=number
                if len(crc_words)>=4096:break
    for table in pointer_tables(binary, endian):
        if len(entries.intersection(table['targets'])) >= 8:
            for region in regions:
                off = table['offset'] - region['file_offset']
                if 0 <= off < region['file_size']:
                    base = region['start'] + off
                    dispatch.add(base)
                    for opcode, dest in dispatch_slots(binary, table, endian, entries).items():
                        reason = f'possible opcode slot {hex(opcode)} in table {hex(base)}'
                        handlers[dest][reason] = 10

    rows = {}
    users = defaultdict(set)
    for f in funcs:
        entry = int(f.getEntryPoint().getOffset())
        signals = {key: {} for key in VOCAB}
        tags = {} if str(f.getSymbol().getSource()) == 'USER_DEFINED' else anchors(str(f.getName()))
        for key, word in tags.items():
            signals[key]['symbol token ' + word] = 18
        site_calls, xref_data, crc_constants = {}, set(), set()
        length = 0
        host, gc = signals['host_and_cache'], signals['gc']
        host.update(handlers[entry])
        calls, guarded_calls, data = set(), set(), set()
        ops = set()
        sentinels = set()
        loop = conditional = False
        previous_guard = None
        paired_updates = 0
        for ins in listing.getInstructions(f.getBody(), True):
            length += 1
            flow = ins.getFlowType()
            pc = int(ins.getAddress().getOffset())
            conditional |= bool(flow.isConditional())
            if flow.isJump():
                loop |= any(int(a.getOffset()) <= pc and f.getBody().contains(a) for a in ins.getFlows())
            pcode = list(ins.getPcode())
            names = [str(op.getMnemonic()) for op in pcode]
            ops.update(names)
            # Predicated copies of two different registers can retain a best
            # value and its index. Check the guard as well as the destinations.
            guard = None
            if 'CBRANCH' in names and names[-1] == 'COPY':
                copy = pcode[-1]
                if copy.getOutput().isRegister() and copy.getInput(0).isRegister():
                    branch = names.index('CBRANCH')
                    predicate = tuple(str(op) for op in pcode[:branch]) + (
                        str(pcode[branch].getInput(1)),)
                    guard = (predicate, str(copy.getOutput()))
            if guard and previous_guard and guard[0] == previous_guard[0] and guard[1] != previous_guard[1]:
                paired_updates += 1
            previous_guard = guard
            for ref in instruction_references(listing, ins):
                target = ref['to']
                if ref['type'] in ('UNCONDITIONAL_CALL', 'CONDITIONAL_CALL', 'UNCONDITIONAL_JUMP', 'CONDITIONAL_JUMP') and 'via' not in ref and target in entries and target != entry:
                    site_calls.setdefault(target, (pc, ref['type']))
                if (flow.isCall() or flow.isJump()) and ref['type'] not in (
                        'READ', 'WRITE', 'READ_WRITE', 'DATA', 'PARAM', 'INDIRECTION') and target in entries and target != entry:
                    calls.add(target)
                    if flow.isConditional() or 'CBRANCH' in names:
                        guarded_calls.add(target)
                if ref['type'] in ('READ', 'WRITE', 'READ_WRITE', 'DATA', 'PARAM', 'INDIRECTION'):
                    data.add(target)
                    xref_data.add(target)
                    if target in crc_words and ref['type']=='READ' and 'via' not in ref:
                        crc_constants.add(crc_words[target])
                    for key, word in named.get(target, {}).items():
                        tags.setdefault(key, word)
                        signals[key].setdefault(f'string token {word} at {hex(target)}', 14)
            comparison = is_comparison(ins)
            for i in range(ins.getNumOperands()):
                for operand in ins.getOpObjects(i):
                    if not isinstance(operand, Scalar):
                        continue
                    v = int(operand.getUnsignedValue())
                    if v in markers or v in dispatch or 65536 <= v < 0xffff0000:
                        data.add(v)
                    if comparison and v in COMMANDS:
                        host.setdefault('command ' + hex(v), 4 if v >= 0xe0 else 1)
                    if v in (0xedb88320, 0x04c11db7, 0x82f63b78):
                        crc_constants.add(v)
                    if v in SIZES:
                        host.setdefault('buffer size ' + str(v), 3)
                    if v in SENTINELS or int(operand.getSignedValue()) == -1:
                        sentinels.add(v)
                        gc['sentinel'] = max(gc.get('sentinel', 0), 5 if comparison else 2)
        for addr in data:
            users[addr].add(entry)
            if addr in markers:
                host['data marker ' + markers[addr].upper() + ' ' + hex(addr)] = 12
            if addr in dispatch:
                host['function pointer table ' + hex(addr)] = 7
        if host and 'STORE' in ops:
            host['memory write'] = 1
        if gc and loop and conditional and 'LOAD' in ops:
            if paired_updates:
                gc['paired conditional register updates'] = 5 + min(3, paired_updates)
            if 0xffff in sentinels and len(sentinels) > 1:
                gc['multiple sentinel widths'] = 3
            gc['back edge and conditional read path'] = 5
            if ops.intersection({'INT_LESS', 'INT_SLESS'}):
                gc['ordered comparison'] = 3
            if ops.intersection({'INT_LEFT', 'INT_MULT'}):
                gc['scaled arithmetic'] = 2
        else:
            for reason in list(gc):
                if not reason.startswith(('string token ', 'symbol token ')):
                    del gc[reason]
        if crc_constants and loop and 'INT_XOR' in ops and 'LOAD' in ops:
            signals['other']['read loop / XOR and polynomial ' + ','.join(map(hex,sorted(crc_constants)))] = 16
        rows[entry] = dict(signals=signals, site_calls=site_calls, xref_data=xref_data, tags=tags,
                           length=length, ops=ops, loop=loop, crc_constants=crc_constants, calls=calls, data=data, stores='STORE' in ops,
                           conditional=conditional, guarded_calls=guarded_calls, read_loop=loop and conditional and 'LOAD' in ops)
    objects = set().union(*(row['xref_data'] for row in rows.values()))
    frontier = pointer_frontier(binary, regions, objects, entries, int(program.getDefaultPointerSize()),
                                endian, str(program.getLanguage().getProcessor()) == 'ARM')
    callers = defaultdict(set)
    for addr, row in rows.items():
        for dest in row['calls']:
            callers[dest].add(addr)
    for addr, row in rows.items():
        row['callers'] = callers[addr]
        row['unresolved_tables'] = [frontier[t] for t in sorted(row['xref_data'].intersection(frontier))[:2]]
        if row['unresolved_tables']:
            row['signals']['other']['referenced table with unrecognized entries'] = 5
        shared = any(1 < len(users[t]) <= 16 for t in row['xref_data'])
        row['motifs'] = dict(signatures(row.pop('ops'), row['loop'], row['conditional'], row['calls'],
                                        shared, row.pop('crc_constants')))
        for key, why in row['motifs'].items():
            row['signals'][key]['shape: ' + why] = 2
        gc = row['signals']['gc']
        if gc:
            # Candidate selector and another callee of its caller use the same
            # uncommon data operands. This provides a concrete path to trace.
            siblings = set().union(*(rows[c]['calls'] for c in callers[addr])) - {addr}
            linked = [t for t in row['data'] if 1 < len(users[t]) <= 32 and
                      users[t].intersection(siblings)]
            if linked:
                gc['shared operands on converging call paths'] = min(8, len(linked))
        if gc and any(1 < len(users[t]) <= 32 and any(rows[a]['stores'] for a in users[t] - {addr})
                      for t in row['data']):
            gc['shared data referenced by a writer candidate'] = 3
    return rows, users


def ranked(index, subsystem):
    rows, _ = index
    result = []
    for address, row in rows.items():
        signals = row['signals'][subsystem]
        if subsystem == 'host_and_cache' and not any(
                reason.startswith(('symbol token ', 'string token ', 'data marker ', 'possible opcode slot ', 'function pointer table ', 'command 0xe'))
                for reason in signals):
            continue
        if signals:
            result.append(dict(address=hex(address), score=sum(signals.values()), reasons=sorted(signals)))
    return sorted(result, key=lambda r: (-r['score'], int(r['address'], 16)))


def store_bases(backend, module, address):
    """Constants on the address side of STOREs in the decompiler's SSA graph."""
    from ghidra.app.decompiler import DecompInterface

    api = backend.api(module)
    program = api.getCurrentProgram()
    fn = program.getFunctionManager().getFunctionAt(api.toAddr(address))
    decompiler = DecompInterface()
    bases = defaultdict(set)
    try:
        decompiler.openProgram(program)
        result = decompiler.decompileFunction(fn, 10, backend.monitor)
        high = result.getHighFunction()
        if high is None:
            return bases
        for op in high.getPcodeOps():
            if str(op.getMnemonic()) != 'STORE':
                continue
            value = op.getInput(2)
            arithmetic = value.getDef()
            delta = None
            if arithmetic and str(arithmetic.getMnemonic()) in ('INT_ADD', 'INT_SUB'):
                step = arithmetic.getInput(1)
                if step.isConstant():
                    raw = int(step.getOffset()) % (1 << (8 * int(step.getSize())))
                    if raw in (1, (1 << (8 * int(step.getSize()))) - 1):
                        delta = 1 if raw == 1 else -1
                        if str(arithmetic.getMnemonic()) == 'INT_SUB':
                            delta = -delta
            pending = [(op.getInput(1), 0)]
            while pending:
                node, depth = pending.pop()
                if node.isConstant():
                    bases[int(node.getOffset())].add((int(op.getSeqnum().getTarget().getOffset()), delta))
                    continue
                definition = node.getDef()
                if definition is None or depth >= 8:
                    continue
                kind = str(definition.getMnemonic())
                if kind in ('COPY', 'CAST', 'PTRADD', 'PTRSUB'):
                    pending.append((definition.getInput(0), depth + 1))
                elif kind == 'INT_ADD':
                    pending.extend((v, depth + 1) for v in definition.getInputs())
        return bases
    finally:
        decompiler.dispose()


def folded_value(node, depth=0):
    """Evaluate small constant SSA expressions in the varnode's bit width."""
    if node.isConstant():
        return int(node.getOffset()) % (1 << (8 * int(node.getSize())))
    op = node.getDef()
    if depth >= 8 or op is None:
        return None
    kind = str(op.getMnemonic())
    if kind not in ('COPY', 'CAST', 'INT_ZEXT', 'INT_SEXT', 'INT_ADD', 'INT_SUB',
                    'PTRADD', 'PTRSUB', 'INT_MULT', 'INT_LEFT', 'INT_OR', 'PIECE'):
        return None
    args = [folded_value(v, depth + 1) for v in op.getInputs()]
    if None in args:
        return None
    value = args[0]
    width = 8 * int(node.getSize())
    if kind == 'INT_SEXT':
        bits = 8 * int(op.getInput(0).getSize())
        if value >> (bits - 1):
            value -= 1 << bits
    elif kind in ('INT_ADD', 'PTRSUB'):
        value += args[1]
    elif kind == 'INT_SUB':
        value -= args[1]
    elif kind == 'PTRADD':
        value += args[1] * args[2]
    elif kind == 'INT_MULT':
        value *= args[1]
    elif kind == 'INT_LEFT':
        value = value << args[1] if args[1] < width else 0
    elif kind == 'INT_OR':
        value |= args[1]
    elif kind == 'PIECE':
        value = (value << (8 * int(op.getInput(1).getSize()))) | args[1]
    return value % (1 << width)


def computed_references(backend, module, entry):
    """Recover folded addresses and table bases on demand for a nominated edge."""
    from ghidra.app.decompiler import DecompInterface

    api = backend.api(module)
    fn = api.getCurrentProgram().getFunctionManager().getFunctionAt(api.toAddr(hex(entry)))
    decompiler = DecompInterface()
    data, flows = set(), set()
    try:
        decompiler.openProgram(api.getCurrentProgram())
        high = decompiler.decompileFunction(fn, 10, backend.monitor).getHighFunction()
        if high is None:
            return data, flows
        for op in high.getPcodeOps():
            kind = str(op.getMnemonic())
            for node in [*op.getInputs(), op.getOutput()]:
                if node is not None and node.getAddress().isMemoryAddress() and not node.isConstant():
                    if kind not in ('BRANCH', 'CALL', 'CBRANCH'):
                        data.add(int(node.getOffset()))
            if kind in ('CALL', 'BRANCH', 'CALLIND', 'BRANCHIND'):
                dest = op.getInput(0)
                target = folded_value(dest)
                if target is not None:
                    flows.add(target)
                elif dest.getAddress().isMemoryAddress() and kind in ('BRANCH', 'CALL'):
                    flows.add(int(dest.getOffset()))
            if kind not in ('STORE', 'LOAD'):
                continue
            pending = [(op.getInput(1), 0)]
            while pending:
                node, depth = pending.pop()
                value = folded_value(node)
                if value is not None:
                    data.add(value)
                    continue
                parent = node.getDef()
                if parent is None or depth >= 8:
                    continue
                operator = str(parent.getMnemonic())
                if operator in ('COPY', 'CAST', 'PTRADD', 'PTRSUB'):
                    pending.append((parent.getInput(0), depth + 1))
                elif operator == 'INT_ADD':
                    pending.extend((v, depth + 1) for v in parent.getInputs())
        return data, flows
    finally:
        decompiler.dispose()


def neighbors(index, address, tables, resolve_stores=None, subsystem=None):
    rows, users = index
    src = int(address, 0)
    row = rows[src]
    edges = defaultdict(list)
    for key in ('callers', 'calls'):
        for dest in row[key]:
            edges[dest].append(key)
            if subsystem == 'host_and_cache' and key == 'calls':
                target = rows[dest]
                edges[dest].append(f"callee used by {len(target['callers'])} functions")
                if dest in row['guarded_calls']:
                    edges[dest].append('conditional call site')
                if target['conditional'] and target['calls']:
                    edges[dest].append('conditional callee with further calls')
                if target['read_loop']:
                    edges[dest].append('callee with conditional read loop')
    peers = defaultdict(set)
    for table in tables:
        t = int(table, 0)
        if t not in row['data']:
            raise ValueError('table has no indexed data reference from candidate: ' + table)
        for dest in users[t] - {src}:
            edges[dest].append('shared data ' + hex(t))
            common = row['callers'].intersection(rows.get(dest, {}).get('callers', ()))
            if common:
                peers[dest].add(t)
                edges[dest].extend('also called by ' + hex(c) for c in common)

    # Cache STORE analysis across shared-table paths.
    if resolve_stores:
        ordered = sorted(peers, key=lambda a: (
            min(i for i, t in enumerate(tables) if int(t, 0) in peers[a]), -len(peers[a]), a))
        for dest in ordered:
            if 'store_bases' not in rows[dest]:
                rows[dest]['store_bases'] = resolve_stores(hex(dest))
            for t in peers[dest].intersection(rows[dest]['store_bases']):
                edges[dest].append('store address uses ' + hex(t))
                sites = rows[dest]['store_bases'][t]
                edges[dest].append('store sites for ' + hex(t) + ': ' + ' '.join(hex(pc) for pc in sorted({p for p, _ in sites})))
                if {1, -1} <= {delta for _, delta in sites}:
                    edges[dest].append('increments and decrements stored at ' + hex(t))
    return {hex(dest): sorted(set(reasons)) for dest, reasons in sorted(edges.items()) if dest != src}
