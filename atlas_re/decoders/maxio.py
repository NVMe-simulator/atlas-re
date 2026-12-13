"""V001 executable sections and banked Maxio / YMTC overlays.

The directory is verified by mas_directory before a section reader runs.
A repeated transport address is a hypothesis for each page, never a request
to flatten the whole stored extent into one processor's address space.
"""
from collections import defaultdict
from functools import lru_cache
import re

from .api import Bank, Layout, SectionFormat
from ..mapping.arm_links import references, targets
from ..mapping.arm_vectors import arm_candidate
from ..mapping.callbacks import _starts, callback_bank
from ..common import digest
from ..mapping.literal_pools import literal_bank, reported_extent
from ..mapping.maxio_vectors import split_vector_banks
from ..containers.package_layout import literal_vector_bank

PAGE = 0x4000
_LIMIT = 1 << 20


@lru_cache(maxsize=2)
def _resident_banks(image, extents):
    """Re-establish each peer's origin from the vectors, independent of this section."""
    rows = [dict(offset=a, size=n, transport_address=va) for a, n, va in extents]
    split = split_vector_banks(image, rows)
    peers = []
    for pos, size, transport in extents:
        if not 4096 <= size <= 256 << 10:
            continue
        data = image[pos:pos+size]
        candidate = split.get(pos) or literal_vector_bank(data, transport)
        if candidate:
            peers.append((pos, candidate['base'], data))
    return peers


def linked(body, base, peer, origin, *, repeated=False):
    """Check incoming calls and calls back to the *same* independently placed bank."""
    if (len(body) > 256 << 10 or (origin | base) & 3 or
            not (origin+len(peer) <= base or base+len(body) <= origin)):
        return None
    local = references(body)
    back = targets(local, base, peer, origin)
    if len(back) < 2:
        return None
    incoming = targets(references(peer), origin, body, base)
    internal = targets(local, base, body, base, relative_only=True)
    paired = len(incoming) >= 3 and len(incoming)+len(back) >= 10
    # In a mirrored collection a sparse page may have only a few known
    # callbacks. Require both directions plus distinct internal callees.
    sparse = repeated and len(incoming) >= 3 and len(internal) >= 3
    # An unbanked block of service routines may have no inbound BL. Require
    # many distinct relative targets landing in the peer and inside the block.
    remote = targets(local, base, peer, origin, relative_only=True)
    if not (paired or sparse or (len(remote) >= 16 and len(internal) >= 32)):
        return None
    addresses = {**internal, **incoming}
    entries = dict(sorted(incoming.items())[:48])
    entries.update(sorted(internal.items())[:48])
    candidate = arm_candidate(base, entries, addresses,
                              f'V001 ARM links with bank at {origin:#x}, {len(incoming)} incoming, '
                              f'{len(back)} back, {len(internal)} local, modes checked at destinations',
                              thumb=next(iter(entries.values())))
    candidate['linked_bank'] = {'sha256': digest(peer), 'base': origin}
    return candidate


def _mirror(section, body, peers):
    """Confirm slot zero against the separately stored initial page."""
    if len(peers) != 1 or len(body) % PAGE or not PAGE*2 <= len(body) <= PAGE*16:
        return False
    initial = section.read_parent(peers[0]['offset'], PAGE)
    if initial[:4] in (b'B00\0', b'B10\0'):
        if body[:PAGE] != initial:
            return False
        return all(body[k*PAGE:k*PAGE+4] == initial[:2] + f'{k:X}'.encode() + b'\0'
                   for k in range(len(body)//PAGE))
    return (initial[-4:] in (b'\xa1\0\xff\xff', b'\xa3\0\xff\xff')
            and body[:PAGE-4] == initial[:-4] and body[PAGE-4:PAGE] == bytes(4))


def parse(body, section):
    if (section.method != 'fwtag_section' or not section.read_parent or not section.descriptor
            or not PAGE <= len(body) <= PAGE*16):
        return None
    base = section.descriptor['transport_address']
    if base < PAGE or base % 4096:
        return None
    matching = [r for r in section.directory if r['transport_address'] == base and r['offset'] != section.offset]
    mirrored = len(body) > PAGE and bool(matching)
    if mirrored and not _mirror(section, body, [r for r in matching if r['size'] == PAGE]):
        return None
    extents = tuple((r['offset'], r['size'], r['transport_address']) for r in section.directory
                    if r['offset'] + r['size'] <= _LIMIT)
    if not extents:
        return None
    end = max(a+n for a, n, _ in extents)
    residents = _resident_banks(section.read_parent(0, end), extents)
    banks = []
    # The first page already has a separately mapped directory entry.
    offsets = range(PAGE, len(body), PAGE) if mirrored else (0,)
    for pos in offsets:
        data = body[pos:pos+PAGE] if mirrored else body
        options = [candidate for off, origin, peer in residents if off != section.offset
                   and (candidate := linked(data, base, peer, origin, repeated=mirrored))]
        if options:
            # Several processors may use this page at the same address.
            # Keep one proof, rejecting any disagreement about entry modes.
            modes = {}
            for candidate in options:
                modes.update(candidate['seed_modes'])
            if all(c['seed_modes'].items() <= modes.items() for c in options):
                best = max(options, key=lambda c: c['anchors'])
                banks.append(Bank(pos, len(data), f'page_{pos:x}.bin', best, transport_address=base))
    if banks:
        return Layout('maxio_pages', tuple(banks))


MAXIO_PAGES = SectionFormat('maxio_pages', ('mas_fwtag_v001',), parse)


def detached_page(body):
    """Prevent weak string correlations on overlays whose literals are mostly external."""
    return len(body) == PAGE and (
        re.match(rb'B[01][0-9A-F]\0', body) is not None
        or body[-4:] in (b'\xa1\0\xff\xff', b'\xa3\0\xff\xff', b'\xa1\x02\xff\xff'))


@lru_cache(maxsize=8)
def _origin(peer):
    """An archive provides no transport address. The peer must stand on its own."""
    candidate = literal_vector_bank(peer, 0) or callback_bank(peer) or literal_bank(peer)
    if candidate:
        return candidate['base']


def archived_vectors(boot, resident, *, reset=False):
    """Rebuild the exception entries of a separately identified resident from a sibling reset."""
    if (not 64 <= len(boot) <= 256 << 10 or boot[:32] != bytes.fromhex('18f09fe5') * 8
            or not 4096 <= len(resident) <= 256 << 10 or len(resident) % 4):
        return None
    base = _origin(resident)
    if not base:
        return None
    # These are temporary file coordinates only. The two programs retain their own maps.
    rows = [dict(offset=0, size=len(boot), transport_address=0),
            dict(offset=len(boot), size=len(resident), transport_address=base)]
    return split_vector_banks(boot + resident, rows).get(0 if reset else len(boot))


def archived_service(peer, body):
    """A service bank reports its own range and calls many resident functions."""
    if not (PAGE < len(body) <= 256 << 10 and len(body) % 4096 == 0
            and 1 << 16 <= len(peer) <= 256 << 10):
        return None
    bounds = reported_extent(body)
    if bounds and (origin := _origin(peer)):
        base = bounds['base']
        remote = targets(references(body), base, peer, origin, relative_only=True)
        if len(remote) >= 16:
            return linked(body, base, peer, origin)


def archived(peer, body):
    if not detached_page(body) or not 1 << 16 <= len(peer) <= 256 << 10:
        return None
    origin = _origin(peer)
    if origin is None or origin % 4:
        return None
    index = references(peer)
    starts = _starts(body)
    destinations = index.absolute | {origin+p for p in index.relative}
    votes = defaultdict(int)
    budget = 1 << 16
    for dest in destinations:
        offsets = starts.get(dest & 4095, ())
        budget -= len(offsets)
        if budget < 0:
            return None
        for at in offsets:
            base = (dest & ~1)-at
            if PAGE <= base <= 2**32-PAGE:
                votes[base] += 1
    options = [base for base, n in votes.items() if n >= 3]
    if len(options) > 32:
        return None
    # A peer may reference several overlays. Accept this page only where
    # its own calls back into that peer make the placement unique.
    matches = [c for base in options if (c := linked(body, base, peer, origin))]
    if len(matches) == 1:
        c = matches[0]
        c['reason'] = 'Unique placement by reciprocal references, ' + c['reason']
        return c
