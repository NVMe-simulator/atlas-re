"""Direct calls to functions in a separately loaded ARM program.

Only a reader with an independently identified peer can opt into this
check. Numeric overlap between programs is not a placement proof.
"""
from collections import defaultdict

from ..model import require


def uses_peer(module):
    return any(c.get('linked_bank') for c in module['analysis'].get('candidates', ()))


def peer_module(triage, selected, module, candidate):
    proof = candidate.get('linked_bank')
    if (not proof or candidate.get('isa') != 'ARM' or candidate.get('override')
            or candidate.get('endian') != 'little'):
        return None
    records = {r['id']: r for r in triage['artifacts']}

    def owner(row):
        while row.get('parent') in records:
            row = records[row['parent']]
            if row.get('container') in ('mas_fwtag_v001', 'micron_word_sum', 'vector_banks', 'smi_dual',
                                        'smi_paired_arm', 'zip', 'tar', 'cpio', '7z', 'cab'):
                return row['id']

    parent = owner(module)
    if parent is None:
        return None
    matches = [mid for mid, c in selected.items()
               if mid != module['id'] and c.get('language') == candidate['language']
               and c.get('load_status') == 'inferred' and not c.get('linked_bank')
               and c.get('base') == proof['base'] and records[mid]['sha256'] == proof['sha256']
               and owner(records[mid]) == parent and disjoint(candidate, c)]
    return matches[0] if len(matches) == 1 else None


def disjoint(a, b):
    return all(s['va'] + s['memory_size'] <= t['va'] or t['va'] + t['memory_size'] <= s['va']
               for s in a['regions'] for t in b['regions'])


def _mode(program, address):
    reg = program.getRegister('TMode')
    if reg is not None:
        value = program.getProgramContext().getValue(reg, address, False)
        if value is not None:
            return bool(value.intValue())


def _destination(peer, layout, target):
    program = peer.getCurrentProgram()
    address = peer.toAddr(hex(target))
    ins = program.getListing().getInstructionAt(address)
    func = program.getFunctionManager().getFunctionAt(address)

    def backed(pc, length):
        return any('x' in r['permissions'] and r['va'] <= pc and pc+length <= r['va']+r['file_size']
                   for r in layout['regions'])

    if not ins or not func or func.isExternal() or not backed(target, ins.getLength()):
        return None
    mode = _mode(program, address)
    if mode is None:
        return None
    size = int(func.getBody().getNumAddresses())
    if size >= 4:
        return mode, None
    # A two-byte Thumb branch can be a Ghidra thunk. Prove the second
    # destination independently, including its body, mode and executable bytes.
    if (not mode or size != 2 or ins.getLength() != 2 or not func.isThunk()
            or str(ins.getMnemonicString()).lower() != 'b'):
        return None
    impl = func.getThunkedFunction(False)
    if not impl or impl.isExternal() or impl.isThunk() or impl.getBody().getNumAddresses() < 4:
        return None
    entry = impl.getEntryPoint()
    pc = int(entry.getOffset())
    if (pc != target and [a for a in ins.getFlows() if a.isMemoryAddress()] == [entry]
            and _mode(program, entry) is True and backed(pc, 4)
            and program.getListing().getInstructionAt(entry)):
        return True, pc


def _verified(api, peer, layout, edges):
    """Require Ghidra instruction and function boundaries in both address spaces."""
    source = api.getCurrentProgram()
    starts = {}
    verified = []
    for edge in sorted(edges):
        site, target = edge[-2:]
        call = source.getListing().getInstructionAt(api.toAddr(hex(site)))
        if not call or not call.getFlowType().isCall() or call.getFlowType().isComputed():
            continue
        mnemonic = str(call.getMnemonicString()).lower().split('.')[0]
        if (mnemonic not in ('bl', 'blx') or call.getLength() != 4
                or [int(a.getOffset()) for a in call.getFlows() if a.isMemoryAddress()] != [target]):
            continue
        if target not in starts:
            starts[target] = _destination(peer, layout, target)
        dest = starts[target]
        mode = _mode(source, call.getAddress())
        if dest and mode is not None and dest[0] == (mode ^ (mnemonic == 'blx')):
            verified.append((edge, mode, *dest))
    if len({edge[-1] if impl is None else impl for edge, _, _, impl in verified}) >= 3:
        return verified
    return []


def direct_calls(api, peer, layout, edges):
    """Keep offsets for the probe diagnostics."""
    return [edge for edge, *_ in _verified(api, peer, layout, edges)]


def final_calls(api, peer, layout, edges):
    """Derive the published links from the final programs, independent of the probe."""
    rows = []
    for (site, target), mode, target_mode, impl in _verified(api, peer, layout, edges):
        row = dict(site=site, target=target, mode='thumb' if mode else 'arm',
                   target_mode='thumb' if target_mode else 'arm')
        if impl is not None:
            row['thunk_target'] = impl
        rows.append(row)
    return rows


def verify_peer(manifest, mid):
    """Check the two address spaces before looking up any listing paths."""
    maps, modules = manifest['load_map'], manifest['modules']
    link = maps[mid]['peer']
    dest = link['module']
    require(dest in maps and mid != dest and 'peer' not in maps[dest]
            and modules[mid]['load_status'] == modules[dest]['load_status'] == 'inferred'
            and maps[mid]['language'] == maps[dest]['language']
            and maps[mid]['language'].startswith('ARM:LE:32:')
            and disjoint(maps[mid], maps[dest]), 'invalid peer bank')

    def executable(bank, pc, mode, width):
        return (type(pc) is int and 0 <= pc < 2**32 and mode in ('arm', 'thumb')
                and pc % (4 if mode == 'arm' else 2) == 0
                and any('x' in r['permissions'] and r['va'] <= pc
                        and pc+width <= r['va']+r['file_size'] for r in maps[bank]['regions']))

    previous = -1
    targets = {}
    for call in link['calls']:
        site, target, mode = call['site'], call['target'], call['target_mode']
        require(executable(mid, site, call['mode'], 4) and site >= previous
                and executable(dest, target, mode, 4 if mode == 'arm' else 2)
                and targets.setdefault(target, (mode, call.get('thunk_target'))) == (mode, call.get('thunk_target')),
                'invalid cross-bank call')
        if 'thunk_target' in call:
            impl = call['thunk_target']
            require(mode == 'thumb' and target != impl and executable(dest, impl, mode, 4),
                    'invalid Thumb thunk destination')
        previous = site + 4
    require(len({c.get('thunk_target', c['target']) for c in link['calls']}) >= 3,
            'insufficient distinct peer destinations')


def _locations(root, manifest, requested):
    """Index only linked instructions. Resolve paths from frozen owners."""
    from ..dossier.catalog import read_catalog
    from ..dossier.portable import FILE, INSTRUCTION
    packed = read_catalog(root)
    result = {}
    for name, info in sorted(manifest['evidence'].items()):
        mid = info['module']
        if mid not in requested or not name.endswith('.asm'):
            continue
        directory = info['directory']
        require(FILE.fullmatch(name) and directory in ('catalog', 'evidence'), 'invalid peer listing')
        entry = int(info['address'], 16)
        path = f'{directory}/{name}'
        text = packed[name] if directory == 'catalog' and packed else (root/path).read_text(encoding='utf-8')
        for i, line in enumerate(text.splitlines()[1:], 2):
            ins = INSTRUCTION.fullmatch(line)
            require(ins, 'invalid peer instruction')
            pc = int(ins[1], 16)
            key = mid, pc
            if pc in requested[mid] and (key not in result or entry == pc):
                result[key] = entry, f'{path}#L{i}', bytes.fromhex(ins[2])
    return result


def archived_peers(root, manifest):
    """Publish only calls witnessed by listings on both sides and decoded again."""
    links = {mid: m['peer'] for mid, m in (manifest.get('load_map') or {}).items() if 'peer' in m}
    if not links:
        return
    from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, Cs
    from capstone.arm import ARM_OP_IMM
    decoders = {'arm': Cs(CS_ARCH_ARM, CS_MODE_ARM), 'thumb': Cs(CS_ARCH_ARM, CS_MODE_THUMB)}
    for cs in decoders.values():
        cs.detail = True
    wanted = defaultdict(set)
    for mid, link in links.items():
        wanted[mid].update(c['site'] for c in link['calls'])
        wanted[link['module']].update(c['target'] for c in link['calls'])
        wanted[link['module']].update(c['thunk_target'] for c in link['calls'] if 'thunk_target' in c)
    locations = _locations(root, manifest, wanted)
    checked_targets = set()
    for mid, link in links.items():
        dest = link['module']
        calls = []
        for c in link['calls']:
            source = locations.get((mid, c['site']))
            target = locations.get((dest, c['target']))
            if not source or not target or target[0] != c['target']:
                continue
            key = dest, c['target'], c['target_mode'], c.get('thunk_target')
            extra = {}
            if 'thunk_target' in c:
                impl = locations.get((dest, c['thunk_target']))
                if not impl or impl[0] != c['thunk_target']:
                    continue
                extra['thunk_target_asm'] = impl[1]
            if key not in checked_targets:
                first = next(decoders[c['target_mode']].disasm(target[2], c['target']), None)
                require(first and first.size == len(target[2]), 'peer destination instruction differs from archived bytes')
                if 'thunk_target' in c:
                    entry = next(decoders['thumb'].disasm(impl[2], c['thunk_target']), None)
                    require(first.mnemonic == 'b' and first.size == 2 and first.operands[0].type == ARM_OP_IMM
                            and (first.operands[0].imm & 0xffffffff) == c['thunk_target']
                            and entry and entry.size == len(impl[2]), 'peer thunk differs from archived bytes')
                checked_targets.add(key)
            ins = next(decoders[c['mode']].disasm(source[2], c['site']), None)
            require(ins and ins.size == len(source[2]) == 4
                    and ins.mnemonic == ('bl' if c['mode'] == c['target_mode'] else 'blx')
                    and ins.operands[0].type == ARM_OP_IMM
                    and (ins.operands[0].imm & 0xffffffff) == c['target'], 'peer call differs from archived bytes')
            calls.append(dict(c, caller=source[0], source_asm=source[1], target_asm=target[1], **extra))
        if len({c.get('thunk_target', c['target']) for c in calls}) >= 3:
            yield mid, dict(module=dest, status='inferred', calls=calls)
