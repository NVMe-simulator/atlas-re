"""Corroborate a split Maxio vector image without flattening overlapping transport extents."""
import struct


def _word(data, off):
    return struct.unpack_from('<I', data, off)[0]


def _push(word):
    return word >> 16 == 0xe92d and bool(word & 0x4000)


def _handler_bank(body, base, targets):
    """Both IRQ stubs save/restore registers and BL to different local functions."""
    offsets = [va - base for va in targets]
    if len(set(targets)) != 7 or any(i & 3 or not 0 <= i <= len(body)-16 for i in offsets):
        return None
    calls = []
    for i in offsets:
        bl = _word(body, i+4)
        if bl >> 24 != 0xeb:
            return None
        dest = i + 12 + (((bl & 0x7fffff) - (bl & 0x800000)) << 2)
        if not 0 <= dest <= len(body)-4 or _word(body, dest) >> 16 != 0xe92d or not (_word(body, dest) & 0xffff):
            return None
        calls.append(base + dest)
    for i in offsets[-2:]:
        save, _, restore, ret = struct.unpack_from('<4I', body, i)
        if not _push(save) or restore != (save ^ 0x01900000) or ret != 0xe25ef004:
            return None
    return calls if calls[-1] != calls[-2] else None


def _arm_candidate(base, entry, seeds, literals, reason):
    seeds = sorted(set(seeds))
    return dict(isa='ARM', language='ARM:LE:32:v7', endian='little', base=base, entry=entry,
                seeds=seeds, seed_modes={str(v): False for v in seeds}, thumb=False,
                anchors=len(literals), score=1.1, pointer_targets=sorted(set(literals)), reason=reason)


def _branch(body, at, opcode):
    word = _word(body, at)
    if word >> 24 != opcode:
        return None
    return at + 8 + (((word & 0x7fffff) - (word & 0x800000)) << 2)


def _thumb_callbacks(body, base, candidate):
    """Local odd literals provide additional Thumb seeds in a split A32 handler bank."""
    from .arm_vectors import thumb_push

    pointers = sorted({w-1 for w, in struct.iter_unpack('<I', body[:min(2 << 20, len(body) & ~3)])
                       if w & 1 and base < w < base + len(body) and thumb_push(body, w-1-base)})
    if len(pointers) >= 3:
        for va in pointers[:32]:
            if va not in candidate['seeds']:
                candidate['seeds'].append(va)
                candidate['seed_modes'][str(va)] = True
        candidate['pointer_targets'].extend(pointers[:128])
        candidate['anchors'] += len(pointers)
    return candidate


def exception_stubs(body, base, targets):
    """Five distinct bits converge on a register save, restore and direct branch."""
    first = targets[0] - base
    if first & 3 or not 0 <= first <= len(body)-60 or len(set(targets)) != 7:
        return None
    for i, va in enumerate(targets[:5]):
        off = first + i*8
        if va != base+off or _word(body, off) != 0xe3a00000 | (1 << i):
            return None
        if i < 4 and _branch(body, off+4, 0xea) != first+36:
            return None
    if (_word(body, first+36), _word(body, first+52)) != (0xe92d0060, 0xe8bd0060):
        return None
    dest = _branch(body, first+56, 0xea)
    if dest is not None and 0 <= dest <= len(body)-8:
        return dest


def _fan_in(boot, body, base, targets):
    """Five exception stubs set a bit and join. IRQs may be local to the boot bank."""
    dest = exception_stubs(body, base, targets)
    if dest is None or _word(body, dest) != 0xe51ff004:
        return None
    local = all(64 <= va <= len(boot)-64 for va in targets[-2:])
    bank, origin = (boot, 0) if local else (body, base)
    irqs = irq_pair(bank, origin, targets[-2:])
    if not irqs:
        return None
    return (irqs if local else [], [*targets[:5], base+dest, *([] if local else irqs)])


def irq_pair(bank, origin, handlers):
    """Two interrupt wrappers with distinct callees and matched restores."""
    calls = set()
    for va in handlers:
        off = va - origin
        if off & 3 or not 0 <= off <= len(bank)-64:
            return None
        save = _word(bank, off)
        if (not _push(save) or _word(bank, off+56) != save ^ 0x01900000
                or _word(bank, off+60) != 0xe25ef004):
            return None
        call = _branch(bank, off+32, 0xeb)
        if call is None or not 0 <= call <= len(bank)-8 or not any(_push(_word(bank, call+i)) for i in (0, 4)):
            return None
        calls.add(origin + call)
    if len(calls) != 2:
        return None
    return [*handlers, *sorted(calls)]


def split_vector_banks(data, directory):
    """Use after mas_directory checks the extents. Keep disjoint pairs, never ambiguous owners."""
    image = memoryview(data)
    matches = []
    for row in directory:
        start = row['offset']
        boot = image[start:start+row['size']]
        if len(boot) < 64 or boot[:32] != bytes.fromhex('18f09fe5') * 8:
            continue
        reset, *handlers = struct.unpack_from('<8I', boot, 32)
        # Local VA zero hypothesis: the literal must reach the SCTLR startup, not data.
        if reset & 3 or not 64 <= reset <= len(boot)-12 or struct.unpack_from('<3I', boot, reset) != (
                0xee110f10, 0xe3c00005, 0xe3c00a01):
            continue
        owners = []
        for target in directory:
            off, base = target['offset'], target['transport_address']
            if off != start:
                body = image[off:off+target['size']]
                calls = _handler_bank(body, base, handlers)
                if calls:
                    owners.append((off, base, [], handlers + calls))
                elif split := _fan_in(boot, body, base, handlers):
                    owners.append((off, base, *split))
        if len(owners) == 1:
            off, base, local, external = owners[0]
            extent = next(r for r in directory if r['offset'] == off)
            # Back-pointers in the handler bank are independent of reset's PC.
            # Only seed aligned A32 functions actually saving LR at local VA.
            words = image[off:off+min(extent['size'], 2 << 20)]
            callbacks = sorted({w for w, in struct.iter_unpack('<I', words) if
                                64 <= w <= len(boot)-4 and w % 4 == 0 and _push(_word(boot, w))})
            literals = [va for va in handlers if va in external]
            irq_bank = _arm_candidate(base, handlers[0], external, literals,
                                      'A32 external exception literals and paired IRQ calls with return stubs')
            matches.append({start: _arm_candidate(0, 0, [*range(0, 32, 4), reset, *local, *callbacks[:32]],
                                [reset, *[va for va in handlers if va in local], *callbacks],
                                'A32 split vectors; reset at local zero alias reaches SCTLR startup'),
                            off: _thumb_callbacks(words, base, irq_bank)})
    return {off: candidate for pair in matches
            if all(pair is other or pair.keys().isdisjoint(other) for other in matches)
            for off, candidate in pair.items()}
