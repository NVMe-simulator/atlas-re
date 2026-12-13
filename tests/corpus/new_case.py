"""Prepare one regression entry from a validated controller import.

Review the observed addresses and pins independently before adding them to the suite.
The generated manifest contains no file contents or local paths.
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys

from compatibility import validate_rows
from corpus12 import HERE, bank_offset, check

ARCHIVES = {'cab', 'zip', '7z', 'cpio', 'tar', 'gzip', 'deflate', 'xz', 'bzip2', 'lzma', 'lz4', 'zstd', 'zlib'}


def _anchor(records, modules):
    """Find a common file whose bytes can be checked without interpreting a second stream."""
    paths = {}
    for mid in modules:
        chain = []
        key = mid
        while key is not None:
            check(key not in chain, 'cyclic artifact ancestry')
            chain.append(key)
            key = records[key]['parent']
        check(modules.keys().isdisjoint(chain[1:]), 'overlapping module ancestry')
        paths[mid] = chain
    for key in next(iter(paths.values()))[1:]:
        parent = records[key]
        if (not parent.get('container') or parent['container'] in ARCHIVES or
                not all(key in chain for chain in paths.values())):
            continue
        offsets = {mid: bank_offset([records[x] for x in reversed(chain[:chain.index(key)])])
                   for mid, chain in paths.items()}
        return parent, offsets
    check(len(modules) == 1, 'no common controller member')
    mid = next(iter(modules))
    return records[mid], {mid: 0}


def entry(index, key, model, url=None):
    check(index['schema_version'] == 3 and index['mode'] in ('static', 'reviewed') and index['modules'],
          'expected a version 3 dossier with code')
    coverage = index['coverage']
    check(not coverage['external_payloads'], 'a supplied payload cannot be reproduced from the package alone')
    records = {r['id']: r for r in coverage['artifacts']}
    modules = index['modules']
    parent, offsets = _anchor(records, modules)
    name = '@input' if parent['parent'] is None else parent['name']
    check(name == '@input' or sum(r['name'] == name for r in records.values()) == 1,
          'ambiguous parent name')
    first = min(offsets, key=offsets.get)
    language = modules[first]['language']
    method = records[first]['method']
    languages = {}
    loaders = []
    banks = []
    pins = {}
    sizes = {}
    regions = {}
    for mid in sorted(modules, key=offsets.get):
        module = modules[mid]
        rec = records[mid]
        check(module['asm_files'] and module['backed'] and rec['sha256'] == module['sha256'],
              mid+' has no file-backed listing')
        pos = hex(offsets[mid])
        bank = [pos, hex(min(r['va'] for r in module['backed']))]
        if method != rec['method']:
            bank.append(rec['method'])
        if language != module['language']:
            languages[pos] = module['language']
        if coverage['code_scope'].get(mid) == 'boot_loader':
            loaders.append(pos)
        banks.append(bank)
        pins[pos] = rec['sha256']
        if 'size' in rec:
            sizes[pos] = rec['size']
        regions[pos] = sorted([r['file_offset'], r['size'], r['va']] for r in module['backed'])
    row = dict(id=key, model=model, sha256=index['source_sha256'], member=name, member_sha256=parent['sha256'],
               format=parent.get('container') or '@module', language=language, method=method,
               banks=banks, bank_sha256=pins, bank_regions=regions)
    if len(sizes) == len(banks):
        row['bank_sizes'] = sizes
    if len(loaders) == len(banks):
        row['code_scope'] = 'boot_loader'
    elif loaders:
        row['loader_offsets'] = loaders
    if languages:
        row['bank_languages'] = languages
    if url:
        row['url'] = url
    validate_rows([row])
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dossier', type=Path)
    parser.add_argument('--id', required=True, help='lowercase case id, e.g. vendor-model-revision')
    parser.add_argument('--model', required=True)
    parser.add_argument('--url', help='public HTTPS download, omit for offline-only cases')
    args = parser.parse_args()
    try:
        verify = subprocess.run([sys.executable, str(HERE.parents[1]/'run.py'), 'validate', str(args.dossier)],
                                stdout=subprocess.PIPE, text=True)
        check(verify.returncode == 0 and json.loads(verify.stdout)['ok'], 'dossier validation failed')
        index = json.loads((args.dossier/'simulator.json').read_bytes())
        row = entry(index, args.id, args.model, args.url)
    except (ValueError, KeyError, TypeError, OSError) as exc:
        parser.error(str(exc))
    print(json.dumps([row], ensure_ascii=False, indent=2))
    print('Review the bank offsets, VA and digests before using this as an expectation.', file=sys.stderr)


if __name__ == '__main__':
    main()
