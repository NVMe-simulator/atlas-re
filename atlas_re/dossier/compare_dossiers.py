"""Cross-release leads based on verified, module-qualified ASM in portable dossiers."""
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

from ..common import canonical, digest, read_json
from .lookup import Archive
from ..model import require
from .portable import INSTRUCTION


@dataclass(frozen=True)
class Signature:
    sha256: str
    instructions: int
    encodings: int
    size: int


def signature(language, entry, lines):
    """Ignore labels and absolute position. Keep the boundaries, holes and opcodes."""
    records = []
    encodings = set()
    size = 0
    for line in lines:
        match = INSTRUCTION.fullmatch(line)
        require(match, 'invalid ASM record')
        raw = match[2]
        records.append([int(match[1], 16)-entry, raw, line.split()[2]])
        encodings.add(raw)
        size += len(raw)//2
    if not records:
        return None
    return Signature(digest(canonical([language, records])), len(records), len(encodings), size)


class Inventory:
    def __init__(self, path):
        folder = Path(path)
        require(not folder.is_symlink() and (folder/'simulator.json').is_file(), 'expected an Atlas dossier')
        archive = Archive(folder)
        index = read_json(folder/'simulator.json')
        self.source = index['source_sha256']
        self.mode = index['mode']
        self.banks = index['modules']
        self.scope = index['coverage'].get('code_scope', {})
        self.claims = {m['claim_id']: m for m in archive.mechanisms}
        self.entries = {}
        self.groups = defaultdict(list)
        self.signatures = {}
        for mid, bank in archive.manifest.get('modules', {}).items():
            for addr, fn in bank['functions'].items():
                key = (mid, int(addr, 16))
                row = dict(module=mid, address=addr, name=fn['name'], language=bank['language'])
                if mid in self.scope:
                    row['code_scope'] = self.scope[mid]
                self.entries[key] = row
        for filename, file in sorted(archive.manifest.get('evidence', {}).items()):
            if not filename.endswith('.asm'):
                continue
            mid = file['module']
            key = (mid, int(file['address'], 16))
            relative = file['directory']+'/'+filename
            content = (folder/relative).read_bytes()
            require(digest(content) == file['sha256'], 'listing changed during comparison')
            lines = content.decode('utf-8').splitlines()
            sig = signature(self.banks[mid]['language'], key[1], lines[1:])
            if sig:
                self.signatures[key] = sig
                self.groups[sig.sha256].append(key)
                self.entries[key]['listing'] = relative

    def summary(self):
        return dict(mode=self.mode, source_sha256=self.source, modules=len(self.banks),
                    functions=len(self.entries), with_asm=len(self.signatures),
                    peer_calls=sum(len(m.get('peer', {}).get('calls', [])) for m in self.banks.values()),
                    code_sha256=self.code_digest())

    def code_digest(self):
        """A repack may change artifact IDs, symbol names and paths, never the evidence."""
        if not self.signatures:
            return None
        by_bank = defaultdict(list)
        for key in sorted(self.entries):
            sig = self.signatures.get(key)
            by_bank[key[0]].append([key[1], sig.sha256 if sig else None])
        hashes = []
        for mid, bank in self.banks.items():
            peer = bank.get('peer')
            edges = []
            if peer:
                target = self.banks[peer['module']]['sha256']
                for call in peer['calls']:
                    edges.append([target, call['caller'], call['site'], call['mode'],
                                  call['target'], call['target_mode'], call.get('thunk_target', -1)])
            spans = sorted([s['file_offset'], s['size'], s['va']] for s in bank['backed'])
            record = [bank['sha256'], bank['language'], bank['base'], spans, self.scope.get(mid),
                      by_bank[mid], sorted(edges)]
            hashes.append(digest(canonical(record)))
        return digest(canonical(sorted(hashes)))

    def select(self, claim, function):
        if claim is not None:
            require(claim in self.claims, 'unknown claim_id in the left dossier')
            return {(p['module'], int(p['address'], 16)) for p in self.claims[claim]['proofs']}
        if function is not None:
            key = (function[0], int(function[1], 0))
            require(key in self.entries, 'expected a module and function entry VA in the left dossier')
            return {key}
        return set(self.entries)


def compare_dossiers(source, other, *, claim=None, function=None, limit=None):
    """Compare only complete indexed listings. Never propagate evidence or status."""
    require(claim is None or function is None, 'choose one of --claim or --function')
    if limit is None:
        limit = 200 if claim else 20
    require(0 <= limit <= 200, 'expected --limit between 0 and 200')
    left = Inventory(source)
    selected = left.select(claim, function)
    right = left if Path(source) == Path(other) else Inventory(other)
    states = Counter(dict.fromkeys(('unique', 'repeated', 'short', 'unmatched', 'no_listing'), 0))
    rows = []
    same_va = 0
    references = defaultdict(list)
    if claim is not None:
        for proof in left.claims[claim]['proofs']:
            references[proof['module'], int(proof['address'], 16)].extend(proof['evidence'])
    for key in sorted(selected):
        signature_left = left.signatures.get(key)
        if not signature_left:
            state = 'no_listing'
        else:
            ids = right.groups.get(signature_left.sha256, ())
            if not ids:
                state = 'unmatched'
            elif signature_left.instructions < 4 or signature_left.encodings < 3:
                state = 'short'
            elif len(ids) != 1 or len(left.groups[signature_left.sha256]) != 1:
                state = 'repeated'
            else:
                state = 'unique'
                same_va += key[1] == ids[0][1]
        states[state] += 1
        rows.append((key, state))

    def detail(key, state):
        row = dict(left=left.entries[key], state=state)
        if key in references:
            row['left_evidence'] = sorted(set(references[key]))
        if sig := left.signatures.get(key):
            ids = sorted(right.groups.get(sig.sha256, ()))
            row.update(signature_sha256=sig.sha256, instructions=sig.instructions, bytes=sig.size,
                       occurrences_left=len(left.groups[sig.sha256]), occurrences_right=len(ids),
                       right=[right.entries[k] for k in ids[:4]])
        return row

    # An unfiltered report starts with the longest one-to-one matches. A
    # specific claim shows the gaps first so that a partial match is clear.
    def order(item):
        key, state = item
        size = left.signatures[key].size if key in left.signatures else 0
        priority = ((state == 'unique') if claim else (state != 'unique'))
        return priority, -size, key

    examples = sorted(rows, key=order)[:limit]
    report = dict(status='COMPARED', schema_version=1, coordinates='module_va',
                  scope='archived_instruction_bytes', behavioral_equivalence='not_tested',
                  left=left.summary(), right=right.summary(),
                  selected=len(selected), counts=dict(states), unique_same_va=same_va,
                  omitted=len(rows)-len(examples), functions=[detail(*row) for row in examples])
    if claim is not None:
        report['left_claim'] = dict(claim_id=claim, status=left.claims[claim]['status'],
                                    proof_functions=len(selected))
    report['same_archived_code'] = bool(report['left']['code_sha256'] and
                                        report['left']['code_sha256'] == report['right']['code_sha256'])
    return report
