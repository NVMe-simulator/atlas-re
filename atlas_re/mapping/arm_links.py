"""Independent ARM call and veneer checks for candidate bank address pairs."""
from dataclasses import dataclass
from functools import lru_cache

from .arm_vectors import branch, thumb_entry, thumb_interworking, word_at
from .callbacks import _arm_save


@dataclass(frozen=True)
class References:
    # Each destination keeps the mode in bit zero. Relative addresses use
    # a proposed origin of zero, including negative offsets for lower banks.
    relative: frozenset[int]
    absolute: frozenset[int]


@lru_cache(maxsize=12)
def references(body: bytes):
    """Bounded index of possible calls. Every target still needs a code check."""
    if len(body) > 256 << 10:
        return References(frozenset(), frozenset())
    relative, absolute = set(), set()
    for _, target, thumb in thumb_interworking(body, 0, 0, len(body)):
        target = target if target < 1 << 31 else target-(1 << 32)
        relative.add(target | thumb)
        if len(relative) > 16384:
            return References(frozenset(), frozenset())
    for site in range(0, len(body)-3, 4):
        code = body[site+3]
        if code in (0xeb, 0xfa, 0xfb):
            # BLX immediate uses bit 24 to encode halfword displacement.
            target = branch(word_at(body, site), site)
            if code != 0xeb:
                target += 1 + 2*(code & 1)
            relative.add(target)
        elif (site+8 <= len(body) and code in (0xe5, 0xf0)
              and word_at(body, site) in (0xe51ff004, 0xf000f8df)):
            absolute.add(word_at(body, site+4))
        if len(relative) + len(absolute) > 16384:
            return References(frozenset(), frozenset())
    return References(frozenset(relative), frozenset(absolute))


def targets(index, origin, body, base, *, relative_only=False):
    """Return unique destinations which save LR in the expected mode."""
    if (origin | base) & 3:
        return {}
    addresses = {origin+p for p in index.relative}
    if not relative_only:
        addresses.update(index.absolute)
    hits = {}
    ambiguous = set()
    for value in addresses:
        va = value & ~1
        off = va-base
        if not 0 <= off <= len(body)-4:
            continue
        thumb = bool(value & 1)
        if (thumb and thumb_entry(body, off)) or (not thumb and _arm_save(body, off)):
            if va in hits:
                ambiguous.add(va)
            hits[va] = thumb
    for va in ambiguous:
        del hits[va]
    return hits
