"""Questions derived from local Ghidra SSA edges. Patterns never classify a device."""
from operator import le, lt

_ORDER = {'INT_LESS': lt, 'INT_SLESS': lt, 'INT_LESSEQUAL': le, 'INT_SLESSEQUAL': le}


def producer(nodes, arg):
    """Follow width-preserving casts/copies only. A clipped or cyclic edge has no match."""
    seen = set()
    while (op := nodes.get(arg.get('producer'))) is not None and op['id'] not in seen:
        if op['op'] not in ('COPY', 'CAST'):
            return op
        if not op['inputs'] or arg['bits'] != op['inputs'][0]['bits']:
            break
        seen.add(op['id'])
        arg = op['inputs'][0]


def constant(arg):
    if 'constant' in arg:
        return int(arg['constant'], 0)


def _known_input(nodes, arg):
    return 'live_in' in arg or arg.get('producer') in nodes


def signal(op, kind, sections, question, **details):
    return dict(status='candidate', kind=kind, node=op['id'], site=op['pc'],
                sections=sections, question=question, **details)


def indexed_access(op, nodes):
    if op['op'] not in ('LOAD', 'STORE'):
        return
    address = producer(nodes, op['inputs'][1])
    if not address:
        return
    args = address['inputs']
    scale = mask = None
    if address['op'] == 'PTRADD' and len(args) == 3 and _known_input(nodes, args[1]):
        scale = constant(args[2])
    elif address['op'] == 'INT_ADD':
        for arg in args:
            term = producer(nodes, arg)
            if not term or term['op'] not in ('INT_LEFT', 'INT_MULT', 'INT_AND'):
                continue
            left, right = term['inputs']
            if term['op'] != 'INT_LEFT' and constant(left) is not None:
                left, right = right, left
            n = constant(right)
            if not n or not _known_input(nodes, left):
                continue
            if term['op'] == 'INT_LEFT' and n < left['bits']:
                scale = 1 << n
            elif term['op'] == 'INT_MULT':
                scale = n
            elif term['op'] == 'INT_AND' and n & 1 == 0:
                mask = n
            if scale or mask:
                break
    if scale or mask:
        return signal(op, 'indexed_access', ['ftl_mapping', 'scheduling'],
                      'Vary adjacent keys and check the accessed slot and its consumer.',
                      access=op['op'], address_node=address['id'],
                      **({'byte_offset_mask': hex(mask)} if mask else {'scale_bytes': scale}))


def counter_update(op, nodes):
    if op['op'] != 'STORE':
        return
    space, address, value = op['inputs']
    if 'constant' not in address and not _known_input(nodes, address):
        return
    bits = value['bits']
    update = producer(nodes, value)
    if not update or not 2 <= bits <= 64:
        return
    maximum = (1 << bits) - 1
    mask = None
    if update['op'] == 'INT_AND':
        a, b = update['inputs']
        if constant(a) is not None:
            a, b = b, a
        mask = constant(b)
        if not mask or mask & (mask+1) or mask >= maximum or a['bits'] != bits or b['bits'] != bits:
            return
        update = producer(nodes, a)
    if not update or update['op'] not in ('INT_ADD', 'INT_SUB'):
        return
    a, b = update['inputs']
    if update['op'] == 'INT_ADD' and constant(a) is not None:
        a, b = b, a
    read = producer(nodes, a)
    if (constant(b) not in (1, maximum) or a['bits'] != bits or b['bits'] != bits or not read or read['op'] != 'LOAD'
            or read['inputs'] != [space, address]):
        return
    # Ghidra can render a subtract-one as addition of the all-ones bit pattern.
    step = 1 if constant(b) == 1 else -1
    if update['op'] == 'INT_SUB':
        step = -step
    kind, sections = ('increment', ['wear_leveling', 'gc']) if step > 0 else ('decrement', ['gc', 'slc_cache'])
    limit = mask or maximum
    boundary = (limit-1, limit) if step > 0 else (0, 1)
    return signal(op, 'masked_' + kind if mask else kind, ['scheduling'] if mask else sections,
                  'Check the old value at the boundary, any guard, and who consumes the new value.',
                  load_node=read['id'], bits=bits,
                  local_cases=[dict(value=n, stored=(n+step) & limit) for n in boundary],
                  **({'mask': hex(mask)} if mask else {}))


def _carries(nodes, phi, read):
    """Both the prior value and this read must feed the comparison merge."""
    todo, seen = [phi], set()
    previous = current = False
    while todo:
        merge = todo.pop()
        if merge['id'] in seen:
            continue
        seen.add(merge['id'])
        for arg in merge['inputs']:
            src = producer(nodes, arg)
            previous |= src is phi
            current |= src is read
            if src and src['op'] == 'MULTIEQUAL':
                todo.append(src)
    return previous and current


def ordered_read(op, nodes):
    if op['op'] not in _ORDER:
        return
    signed = op['op'].startswith('INT_S')
    for pos, arg in enumerate(op['inputs']):
        read = producer(nodes, arg)
        other = op['inputs'][1-pos]
        bits = arg['bits']
        if not read or read['op'] != 'LOAD' or other['bits'] != bits or not 1 <= bits <= 64:
            continue
        details = dict(load_node=read['id'], bits=bits, signed=signed, comparison=op['op'], load_operand=pos)
        if (bound := constant(other)) is not None:
            low = -(1 << (bits-1)) if signed else 0
            if signed and bound >= -low:
                bound -= 1 << bits
            compare = _ORDER[op['op']]
            cases = [dict(value=v, predicate=compare(bound, v) if pos else compare(v, bound))
                     for v in (bound-1, bound, bound+1) if low <= v < low+(1 << bits)]
            return signal(op, 'threshold', ['slc_cache', 'gc'],
                          'Follow both successors. Repeat at equal occupancy with different prior states.',
                          constant=bound, local_cases=cases, **details)
        merge = producer(nodes, other)
        if merge and merge['op'] == 'MULTIEQUAL' and _carries(nodes, merge, read):
            return signal(op, 'running_comparison', ['gc', 'wear_leveling'],
                          'Test two equal scores in opposite orders and follow the selected index.',
                          merge_node=merge['id'], **details)


# A reader gets one operation and the bounded local graph, without a JVM or firmware file.
RULES = (indexed_access, counter_update, ordered_read)


def patterns(graph):
    nodes = {op['id']: op for op in graph['operations']}
    return [hit for op in nodes.values() for rule in RULES if (hit := rule(op, nodes))]
