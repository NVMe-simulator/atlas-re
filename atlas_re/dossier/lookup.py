"""Look up a module-qualified virtual address using only a published dossier."""
from itertools import groupby
from pathlib import Path

from ..common import read_json
from .coordinates import file_locations, locations, peer_calls, resolve
from .file_evidence import file_evidence
from ..model import require
from .portable import INSTRUCTION
from ..validator import validate


def lookup(folder, module, address, size, *, file_offset=False):
    archive = Archive(folder)
    index = read_json(archive.root / 'simulator.json')
    require(1 <= size <= 256, 'expected size in 1..256')

    def view(mid, va):
        result = archive.lookup(mid, va, size)
        calls = list(peer_calls(index, mid, va, size))
        return dict(result, locations=locations(index, mid, va), peer_calls=calls[:32], total_peer_calls=len(calls))

    if not file_offset:
        return view(module, address)
    members, addresses = resolve(index, module, address)
    return dict(verification=archive.verification['verification'], artifact=module, file_offset=address,
                locations=file_locations(index, module, address), members=members,
                file_evidence=file_evidence(index, module, address, size),
                views=[view(mid, va) for mid, va in addresses[:32]], total_views=len(addresses))


class Evidence:
    """Address queries shared by dossier validation and the detached reader."""

    def __init__(self, folder, manifest, verification):
        self.root = Path(folder)
        self.verification = verification
        self.manifest = manifest
        self._catalog = None
        path = self.root/'mechanisms.json'
        self.mechanisms = read_json(path)['mechanisms'] if path.is_file() else []

    def listing(self, relative):
        from .catalog import PACK, read_catalog
        if relative.startswith('catalog/') and (self.root / PACK).exists():
            if self._catalog is None:
                self._catalog = read_catalog(self.root)
            return self._catalog[relative.split('/', 1)[1]].encode('utf-8')
        return (self.root / relative).read_bytes()

    def lookup(self, module, address, size):
        require(address >= 0 and 1 <= size <= 256, 'expected a nonnegative VA and size in 1..256')
        require(self.manifest.get('modules'), 'no archived module in dossier')
        return _lookup(self, module, address, size)


class Archive(Evidence):
    """Validate a publication once for multiple address queries in a single command."""

    def __init__(self, folder):
        verification = validate(folder)
        path = Path(folder)/'provenance.json'
        super().__init__(folder, read_json(path) if path.is_file() else {}, verification)


def _lookup(archive, module, address, size):
    root, manifest = archive.root, archive.manifest
    require(module in manifest['modules'], 'module absent from dossier: ' + module)
    bank = manifest['modules'][module]
    end = address + size
    content = [None] * size
    fragments = []

    def overlap(lo, hi):
        return lo < end and address < hi

    def add(start, raw, origin, **details):
        lo, hi = max(start, address), min(start + len(raw), end)
        if lo >= hi:
            return
        piece = raw[lo-start:hi-start]
        for offset, byte in enumerate(piece, lo-address):
            require(content[offset] in (None, byte), 'archived sources disagree at ' + hex(address + offset))
            content[offset] = byte
        fragments.append(dict(address=hex(lo), bytes=piece.hex(), origin=origin, **details))

    static = bank.get('static_data', {})
    spans = [s for s in static.get('spans', []) if overlap(s['start'], s['end'])]
    if spans:
        with (root / static['path']).open('rb') as data:
            for span in spans:
                lo, hi = max(address, span['start']), min(end, span['end'])
                off = span['archive_offset'] + lo - span['start']
                data.seek(off)
                add(lo, data.read(hi-lo), 'defined_data', path=static['path'], archive_offset=off)
    for window in bank.get('data_windows', []):
        if overlap(window['address'], window['address'] + len(window['bytes']) // 2):
            add(window['address'], bytes.fromhex(window['bytes']), 'inspected_memory')

    owners = []
    for entry, fn in bank['functions'].items():
        if not any(overlap(lo, hi) for lo, hi in fn['ranges']):
            continue
        owner = dict(entry=entry, name=fn['name'], aliases=fn.get('aliases', []))
        owners.append(owner)
        stem = module + '_fn_' + entry[2:]
        for ext in ('asm', 'c'):
            name = stem + '.' + ext
            info = manifest['evidence'].get(name)
            if info:
                owner[ext] = info['directory'] + '/' + name
        if 'asm' in owner:
            listing = archive.listing(owner['asm']).decode('utf-8').splitlines()
            for number, line in enumerate(listing, 1):
                ins = INSTRUCTION.fullmatch(line)
                if not ins:
                    continue
                pc = int(ins[1], 16)
                if overlap(pc, pc + len(ins[2]) // 2):
                    add(pc, bytes.fromhex(ins[2]), 'instruction',
                        ref=owner['asm'] + '#L' + str(number), instruction=line.strip())

    entries = {item['entry'] for item in owners}
    claims = []
    for mechanism in archive.mechanisms:
        if any(p['module'] == module and p['address'] in entries for p in mechanism['proofs']):
            claims.append(dict(id=mechanism['claim_id'], status=mechanism['status']))
    refs = [r for r in bank['references'] if any(address <= r[k] < end for k in ('from', 'to', 'via') if k in r)]
    gaps = []
    for missing, run in groupby(enumerate(content), key=lambda item: item[1] is None):
        if missing:
            indexes = [index for index, _ in run]
            gaps.append(dict(address=hex(address + indexes[0]), size=len(indexes)))
    return dict(verification=archive.verification['verification'], module=module, address=hex(address), size=size,
                bytes=bytes(content).hex() if not gaps else None, unavailable=gaps, fragments=fragments,
                functions=owners, mechanisms_citing_these_functions=claims, references=refs[:32],
                total_references=len(refs))
