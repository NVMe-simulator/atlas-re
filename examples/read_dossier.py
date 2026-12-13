"""Read the Atlas simulator contract using only the Python standard library.

Run atlas-re validate DIR first for evidence checks. This example only checks the
index version, mechanism digest and selected coordinates. It never executes a
replay or treats example C as executable code.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path


def load(folder):
    """Return one index and an ordered claim_id -> operation mapping."""
    root = Path(folder)
    index = json.loads((root / 'simulator.json').read_bytes())
    if index['schema_version'] != 3:
        raise ValueError('expected simulator.json v3')
    mode = index['mode']
    if mode not in {'reviewed', 'static', 'blocked', 'replay_only'}:
        raise ValueError('unknown dossier mode')
    if 'mechanisms' not in index:
        if index.get('mechanism_ids'):
            raise ValueError('operation index without a file')
        return index, {}
    if mode != 'reviewed' or index['mechanisms'] != 'mechanisms.json':
        raise ValueError('unexpected operation list')
    raw = (root / 'mechanisms.json').read_bytes()
    if sha256(raw).hexdigest() != index['sha256']['mechanisms.json']:
        raise ValueError('mechanisms.json does not match simulator.json')
    doc = json.loads(raw)
    if doc['schema_version'] != 1:
        raise ValueError('expected mechanisms.json v1')
    by_id = {op['claim_id']: op for op in doc['mechanisms']}
    if list(by_id) != index['mechanism_ids'] or len(by_id) != len(doc['mechanisms']):
        raise ValueError('operation identities differ')
    return index, by_id


def locate(index, module, va):
    """Translate a single byte. Stop at compressed or externally supplied data."""
    bank = index['modules'][module]
    spans = [s for s in bank['backed'] if s['va'] <= va < s['va'] + s['size']]
    if len(spans) != 1:
        raise ValueError('address has no unique file-backed byte in this module')
    span, = spans
    offset = span['file_offset'] + va - span['va']
    path = [dict(artifact=module, file_offset=offset, sha256=bank['sha256'])]
    artifacts = {a['id']: a for a in index['coverage'].get('artifacts', [])}
    current = module
    while current in artifacts and artifacts[current]['parent'] is not None:
        location = artifacts[current]['location']
        if location['kind'] == 'parent_file_segments':
            segment, = [s for s in location['segments'] if 0 <= offset-s['file_offset'] < s['size']]
            offset += segment['parent_file_offset'] - segment['file_offset']
        else:
            if location['kind'] == 'transformed_extent' and location['transform'] == 'swap32':
                offset ^= 3
            elif location['kind'] != 'parent_file_extent':
                break
            offset += location['parent_file_offset']
        current = artifacts[current]['parent']
        if len(path) >= len(artifacts) or not 0 <= offset < artifacts[current]['size']:
            raise ValueError('invalid artifact ancestry')
        path.append(dict(artifact=current, file_offset=offset, sha256=artifacts[current]['sha256']))
    return dict(module=module, va=va, locations=path)


def trace(folder, index, module, entry, name):
    """Read one previously validated execution, retaining each event's instruction reference."""
    meta = index.get('experiments', {}).get('recording')
    if not meta or meta['path'] != 'traces.json':
        raise ValueError('recording absent, use replay DIR --out NEW_DIR')
    path = folder/'traces.json'
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 64 << 20:
        raise ValueError('invalid traces.json')
    raw = path.read_bytes()
    if sha256(raw).hexdigest() != index['sha256']['traces.json']:
        raise ValueError('traces.json does not match simulator.json')
    doc = json.loads(raw)
    if (doc['schema_version'] != 1 or doc['scope'] != 'recorded_instruction_ranges'
            or doc['source_sha256'] != index['source_sha256']
            or doc['experiments_sha256'] != index['sha256']['experiments.json']):
        raise ValueError('recording has different inputs')
    found = [(e,c) for e in doc['experiments'] if e['module'] == module and int(e['entry'],0) == entry
             for c in e['cases'] if c['name'] == name]
    if len(found) != 1:
        raise ValueError('no unique recorded scenario with this module, entry and name')
    exp, case = found[0]
    if index['modules'][module]['sha256'] != exp['module_sha256']:
        raise ValueError('recording has a different module')
    steps = [dict(pc=pc, asm=exp['instructions'][pc]['ref'], instruction=exp['instructions'][pc]['instruction'],
                  events=[]) for pc in case['trace']]
    observed = case['observed']
    for step, event in zip(case['event_steps'], observed['events'], strict=True):
        if type(step) is not int or not 0 <= step < len(steps):
            raise ValueError('event outside recorded instructions')
        steps[step]['events'].append(event)
    return dict(scope=doc['scope'], name=name, experiment_sha256=exp['experiment_sha256'], inputs=case['inputs'],
                steps=steps, barriers=case['barriers'], registers=observed['registers'], memory=observed['memory'],
                stop=case['stop'], status=case['status'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument('--claim', metavar='CLAIM_ID', help='show the full operation, status, example and proofs')
    choice.add_argument('--address', nargs=2, metavar=('MODULE', 'VA'), help='show byte coordinates')
    choice.add_argument('--calls', metavar='MODULE', help='show direct calls into a linked bank with ASM lines')
    choice.add_argument('--trace', nargs=3, metavar=('MODULE', 'ENTRY', 'CASE'), help='show one recorded execution')
    choice.add_argument('--observations', action='store_true', help='show observations with their scope and status')
    choice.add_argument('--targets', action='store_true', help='show unresolved artifacts, offsets and SHA-256')
    args = parser.parse_args()
    try:
        index, operations = load(args.folder)
        result = {k:index[k] for k in ('mode', 'source_sha256', 'dossier_status')}
        if risk := index['coverage'].get('encryption'):
            result['encryption'] = risk
            if args.targets:
                affected = set(risk['artifacts'])
                result['measurements'] = {r['id']: dict(entropy=r['entropy'], **r['profile'])
                                          for r in index['coverage']['artifacts'] if r['id'] in affected}
        if args.address:
            module, address = args.address
            result.update(locate(index, module, int(address, 0)))
        elif args.claim:
            result['operation'] = operations[args.claim]
        elif args.calls:
            result.update(module=args.calls, peer=index['modules'][args.calls].get('peer'))
        elif args.trace:
            module, entry, name = args.trace
            result['recording'] = trace(args.folder, index, module, int(entry, 0), name)
        elif args.observations:
            result['observations'] = index['observations']
        elif args.targets:
            result['targets'] = index['coverage'].get('targets', [])
        else:
            result['modules'] = {}
            for mid, bank in index['modules'].items():
                row = {k:v for k,v in bank.items() if k != 'peer'}
                if 'peer' in bank:
                    row.update(linked_module=bank['peer']['module'], peer_calls=len(bank['peer']['calls']))
                result['modules'][mid] = row
            result['releases'] = index['coverage'].get('releases', [])
            result['code_scope'] = index['coverage'].get('code_scope', {})
            result['external_payloads'] = index['coverage'].get('external_payloads', [])
            result['operations'] = [{k:row[k] for k in ('claim_id', 'status', 'title', 'behavioral_test')}
                                    for row in operations.values()]
            result['observations'] = len(index['observations'])
            result['unresolved'] = len(index['coverage'].get('targets', []))
            result['local_replay'] = index.get('local_replay')
            result['experiments'] = index.get('experiments')
    except (OSError, KeyError, TypeError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == '__main__':
    main()
