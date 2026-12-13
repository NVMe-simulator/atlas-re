"""Strip already checked CABs to individual anonymous files and run each through Atlas.

    python3 tests/corpus/bare_banks.py --corpus /path/to/cabs --output /tmp/banks.json
    python3 tests/corpus/bare_banks.py --corpus /path/to/cabs --inspect-only
    python3 tests/corpus/bare_banks.py --corpus /path/to/cabs --bundle --output /tmp/bundles.json

Run compatibility.py first to verify the parent-based reference maps. A stand-alone
file can lose the only absolute call that placed it. An unresolved map is a miss.
Only the standard Ghidra run checks instructions. The optional inspection measures
just the first proposed map. Neither test sends an address, ISA or model to prepare.
"""
import argparse
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

import compatibility
import corpus12
from corpus12 import check


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def read_member(case, package):
    check(package.is_file() and not package.is_symlink() and corpus12.sha(package) == case['sha256'],
          'missing package or SHA-256 mismatch: '+str(package))
    if case['member'] == '@input':
        data = package.read_bytes()
    else:
        data = subprocess.check_output(['7z', 'x', '-so', '-spd', '--', str(package), case['member']])
    check(_sha(data) == case['member_sha256'], case['id']+' wrong archive member')
    return data


def stripped(case, data):
    """The oracle uses only byte ranges and pins. No decoder or loader imports here."""
    check(_sha(data) == case['member_sha256'], case['id']+' wrong member bytes')
    check(all(k in case for k in ('bank_regions', 'bank_sizes', 'bank_sha256')),
          case['id']+' needs pinned sizes, regions and bank hashes')
    for key, va, *override in case['banks']:
        off, size = int(key, 16), case['bank_sizes'][key]
        check(off+size <= len(data), 'missing bank '+key)
        content = data[off:off+size]
        method = override[0] if override else case['method']
        if method == 'swap32':
            check(size % 4 == 0, 'partial swap32 word')
            content = b''.join(content[j:j+4][::-1] for j in range(0, size, 4))
        digest = _sha(content)
        check(case['bank_sha256'][key] == digest, case['id']+' unsupported transform or wrong bank '+key)
        scope = 'boot_loader' if key in case.get('loader_offsets', []) else case.get('code_scope')
        language = case.get('bank_languages', {}).get(key, case['language'])
        row = dict(id=digest, model='standalone', sha256=digest, file=digest+'.bin',
                   member='@input', member_sha256=digest, format='@module', language=language, method='input',
                   banks=[['0x0', va]], bank_sha256={'0x0': digest}, bank_sizes={'0x0': size},
                   bank_regions={'0x0': sorted(case['bank_regions'][key])}, code_scope=scope)
        yield key, row, content


def bundle_case(parts, folder):
    """Keep only sibling relationships. Reverse order and replace the file names."""
    tmp = folder/'staging.zip'
    row = dict(model='anonymous', member='@input', format='zip', method='zip_stored',
               standalone_bundle=True, bank_sha256={}, bank_regions={}, bank_sizes={},
               banks=[], bank_languages={}, occurrences=[])
    loaders = []
    with zipfile.ZipFile(tmp, 'w') as archive:
        for i, (origin, case, data) in enumerate(reversed(parts)):
            name = f'{i}.bin'
            member = zipfile.ZipInfo(name)
            archive.writestr(member, data)
            off = hex(member.header_offset+30+len(name))
            row['occurrences'].append(origin)
            row['bank_sha256'][off] = case['sha256']
            row['bank_regions'][off] = case['bank_regions']['0x0']
            row['bank_sizes'][off] = len(data)
            row['banks'].append([off, case['banks'][0][1]])
            row['language'] = row['bank_languages'][off] = case['language']
            if case['code_scope']:
                loaders.append(off)
    if len(loaders) == len(parts):
        row['code_scope'] = 'boot_loader'
    elif loaders:
        row['loader_offsets'] = loaders
    digest = corpus12.sha(tmp)
    name = digest+'.zip'
    tmp.replace(folder/name)
    row.update(id=digest, sha256=digest, file=name, member_sha256=digest)
    return row


def materialize(packages, corpus, folder, *, bundle=False):
    unique = {}
    for case in packages:
        data = read_member(case, corpus/case['file'])
        if bundle:
            parts = [([case['id'], key], row, body) for key, row, body in stripped(case, data)]
            row = bundle_case(parts, folder)
            digest = row['sha256']
            if digest not in unique:
                unique[digest] = dict(row, occurrences=[])
            check(all(k == 'occurrences' or unique[digest][k] == v for k, v in row.items()),
                  'same archive with conflicting expectations: '+digest)
            unique[digest]['occurrences'].extend(row['occurrences'])
            continue
        for key, row, content in stripped(case, data):
            digest = row['sha256']
            if digest not in unique:
                (folder/row['file']).write_bytes(content)
                unique[digest] = dict(row, occurrences=[])
            entry = unique[digest]
            check(all(entry[k] == v for k, v in row.items()), 'same bank with conflicting expectations: '+digest)
            entry['occurrences'].append([case['id'], key])
    return list(unique.values())


def inspection(case, file):
    from atlas_re.triage import Extractor
    from atlas_re.mapping.load_map import normalize

    with tempfile.TemporaryDirectory() as name:
        result = Extractor(Path(name), {}).run(file)
        modules = {r['sha256']: r for r in result['modules']}
        rows = []
        for key, digest in case['bank_sha256'].items():
            row = dict(sha256=digest, passed=False, candidates=0)
            rows.append(row)
            module = modules.get(digest)
            if not module or (not case.get('standalone_bundle') and module['parent'] is not None):
                continue
            options = module['analysis']['candidates']
            row.update(candidates=len(options), code_scope=module.get('transport_metadata', {}).get('code_scope'))
            if options:
                top = normalize(options[0], module['size'])
                spans = sorted([r['file_offset'], r['file_size'], r['va']] for r in top['regions'] if r['file_size'])
                row.update(language=top['language'], regions=spans, reason=options[0]['reason'])
                scope = 'boot_loader' if key in case.get('loader_offsets', []) else case.get('code_scope')
                language = case.get('bank_languages', {}).get(key, case['language'])
                row['passed'] = (spans == case['bank_regions'][key] and top['language'] == language
                                 and row['code_scope'] == scope)
        passed = len(rows) == len(result['modules']) and all(r['passed'] for r in rows)
        return dict(id=case['id'], passed=passed, modules=rows)


def summarize(rows, cases):
    by_id = {row['id']: row for row in rows}
    return dict(unique=len(cases), passed=sum(row['passed'] for row in rows),
                occurrences=sum(len(case['occurrences']) for case in cases),
                matched=sum(len(case['occurrences']) for case in cases if by_id[case['id']]['passed']))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--manifest', type=Path, default=compatibility.HERE/'compatibility.json')
    parser.add_argument('--corpus', type=Path, required=True)
    parser.add_argument('--case', action='append', default=[])
    parser.add_argument('--output', type=Path)
    parser.add_argument('--image', default='atlas-re-atlas:latest')
    parser.add_argument('--inspect-only', action='store_true', help='check the first hypothesis without Ghidra')
    parser.add_argument('--bundle', action='store_true', help='keep banks of one version together in an anonymous ZIP')
    parser.add_argument('--resume', action='store_true', help='reuse verified Ghidra cases from --output')
    parser.add_argument('--jobs', type=int, default=1)
    args = parser.parse_args()
    if args.jobs < 1 or (args.resume and (not args.output or args.inspect_only)):
        parser.error('use positive --jobs and --resume only with Ghidra and --output')
    try:
        packages = compatibility.cases(args.manifest, args.case)
        with tempfile.TemporaryDirectory(prefix='atlas-bare-') as name:
            folder = Path(name)
            if args.output:
                check(args.output.resolve() not in {args.manifest.resolve(),
                      *((args.corpus/c['file']).resolve() for c in packages)}, 'output would overwrite an input')
            cases = materialize(packages, args.corpus.resolve(), folder, bundle=args.bundle)
            suite = 'anonymous_bundles' if args.bundle else 'standalone_banks'
            if args.inspect_only:
                sys.path.insert(0, str(compatibility.HERE.parents[1]))
                rows = [inspection(c, folder/c['file']) for c in cases]
                corpus12.save(args.output, dict(suite=suite+'_inspection', cases=rows, **summarize(rows, cases)))
            else:
                rows = compatibility.run_cases(cases, folder, args, suite=suite)['cases']
            s = summarize(rows, cases)
            print(f"{s['passed']}/{s['unique']} distinct files, {s['matched']}/{s['occurrences']} occurrences",
                  file=sys.stderr)
            return 0 if s['passed'] == s['unique'] else 1
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as exc:
        parser.error(str(exc))


if __name__ == '__main__':
    sys.exit(main())
