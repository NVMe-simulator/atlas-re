"""Run one or more additional controller bank regression cases, separate from corpus12.

    python3 tests/corpus/compatibility.py --list
    python3 tests/corpus/compatibility.py --fetch --case micron-2210-22100011
    python3 tests/corpus/compatibility.py --corpus /path/to/cabs --jobs 2 --output /tmp/compat.json

Each banks row specifies [pinned member file offset, initial VA, optional method override].
The manifest is used for checking only. Atlas never reads it when extracting or probing.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

import corpus12

HERE = Path(__file__).resolve().parent


def validate_rows(rows, selected=()):
    corpus12.check(isinstance(rows, list) and all(isinstance(row, dict) for row in rows), 'expected a list of cases')
    ids = set()
    hashes = set()
    for row in rows:
        key = row['id']
        corpus12.check(re.fullmatch('[a-z0-9][a-z0-9-]{0,80}', key) and key not in ids, 'invalid or duplicate case id')
        corpus12.check(all(re.fullmatch('[a-f0-9]{64}', row[field]) for field in ('sha256', 'member_sha256'))
                       and row['sha256'] not in hashes, key+' invalid source')
        if 'url' in row:
            url = urlsplit(row['url'])
            corpus12.check(url.scheme == 'https' and url.hostname and not url.username and not url.password,
                           key+' invalid public URL')
        corpus12.check(row['banks'] and row['member'] and row['model'] and row['format'] and
                       row['method'] and row['language'], key+' incomplete expectations')
        corpus12.check(row.get('code_scope') in (None, 'boot_loader'), key+' invalid code scope')
        offsets = set()
        for bank in row['banks']:
            corpus12.check(isinstance(bank, list) and len(bank) in (2, 3) and
                           all(re.fullmatch('0x[0-9a-f]+', addr) for addr in bank[:2]) and
                           (len(bank) == 2 or isinstance(bank[2], str)) and
                           int(bank[0], 16) not in offsets, key+' invalid or duplicate bank extent')
            offsets.add(int(bank[0], 16))
        keys = {hex(o) for o in offsets}
        if 'bank_sha256' in row:
            pins = row['bank_sha256']
            corpus12.check(isinstance(pins, dict) and set(pins) == keys and
                           all(re.fullmatch('[a-f0-9]{64}', v) for v in pins.values()), key+' invalid bank pins')
        if 'bank_sizes' in row:
            sizes = row['bank_sizes']
            corpus12.check(isinstance(sizes, dict) and set(sizes) == keys and
                           all(type(n) is int and n > 0 for n in sizes.values()), key+' invalid bank sizes')
        if 'loader_offsets' in row:
            loaders = row['loader_offsets']
            corpus12.check('code_scope' not in row and isinstance(loaders, list) and loaders and
                           len(set(loaders)) == len(loaders) and set(loaders) < keys,
                           key+' invalid loader offsets')
        languages = row.get('bank_languages', {})
        corpus12.check(isinstance(languages, dict) and languages.keys() <= keys and
                       all(isinstance(v, str) and v for v in languages.values()), key+' invalid languages')
        if 'bank_regions' in row:
            regions = row['bank_regions']
            corpus12.check(isinstance(regions, dict) and regions.keys() == keys and
                           all(isinstance(spans, list) and spans and all(
                               isinstance(span, list) and len(span) == 3 and
                               all(type(n) is int and n >= 0 for n in span) and span[1] > 0
                               for span in spans) for spans in regions.values()), key+' invalid bank regions')
        if row['format'] == '@module':
            corpus12.check(keys == {'0x0'} and 'bank_sha256' in row and
                           row['bank_sha256']['0x0'] == row['member_sha256'], key+' expected standalone module')
        for bank in row['banks']:
            method = bank[2] if len(bank) == 3 else row['method']
            corpus12.check(method != 'format_decode' or 'bank_sha256' in row, key+' missing decoded output pins')
        ids.add(key)
        hashes.add(row['sha256'])
    corpus12.check(rows and not set(selected)-ids, 'empty selection or unknown case, see --list')
    return [dict(row, file=row['id']+'.cab') for row in rows if not selected or row['id'] in selected]


def cases(path, selected=()):
    return validate_rows(json.loads(path.read_text(encoding='utf-8')), selected)


def check_banks(case, result):
    corpus12.check(result['opened'] and result['status'] == 'READY', result['status'])
    corpus12.check(case['format'] == result['member_format'], 'expected format '+case['format'])
    actual = set()
    for bank in result['modules']:
        corpus12.check(bank.get('sample') and bank['function_count'] > 0, 'missing file-backed ASM in '+bank['name'])
        offset = bank['member_offset']
        key = hex(offset)
        scope = 'boot_loader' if key in case.get('loader_offsets', []) else case.get('code_scope')
        corpus12.check(bank['code_scope'] == scope, 'unexpected code scope in '+bank['name'])
        language = case.get('bank_languages', {}).get(key, case['language'])
        corpus12.check(bank['language'] == language, 'unexpected language in '+bank['name'])
        if 'bank_sha256' in case:
            corpus12.check(case['bank_sha256'].get(key) == bank['sha256'], 'bank hash changed in '+bank['name'])
        if 'bank_sizes' in case:
            corpus12.check(case['bank_sizes'].get(key) == bank['origin'][-1]['size'],
                           'bank size changed in '+bank['name'])
        regions = [r for r in bank['regions'] if r.get('file_size', 1)]
        corpus12.check(regions, 'missing file-backed regions in '+bank['name'])
        if 'bank_regions' in case:
            spans = [[r['file_offset'], r['file_size'], r['va']] for r in regions]
            corpus12.check(sorted(spans) == sorted(case['bank_regions'][key]), 'map changed in '+bank['name'])
        actual.add((offset, min(r['va'] for r in regions), bank['method']))
    required = {(int(b[0], 16), int(b[1], 16), b[2] if len(b) == 3 else case['method']) for b in case['banks']}
    corpus12.check(len(actual) == len(result['modules']) and required == actual,
                   f'missing banks {sorted(required-actual)}, unexpected banks {sorted(actual-required)}')


def verify(case, *, inputs, image, snapshot, source_digest):
    try:
        row = corpus12.container_case(inputs, case, image, snapshot)
        corpus12.check(row['tools']['atlas_source_sha256'] == source_digest, 'worker source digest mismatch')
        check_banks(case, row)
        return dict(row, id=case['id'], passed=True)
    except (OSError, RuntimeError, ValueError, KeyError) as exc:
        return dict(id=case['id'], passed=False, error=str(exc))


def _digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def cached_rows(report, selected, path):
    """Reuse successful inputs only. Never mix revisions, runners, images or expectations."""
    saved = json.loads(path.read_text(encoding='utf-8'))
    checksum = saved.pop('report_sha256', None) if isinstance(saved, dict) else None
    corpus12.check(checksum == _digest(saved), 'checkpoint checksum mismatch')
    corpus12.check(all(saved.get(k) == v for k, v in report.items()),
                   'checkpoint settings changed, use a new output file')
    by_id = {c['id']: c for c in selected}
    results = {}
    seen = set()
    for row in saved['cases']:
        key = row['id']
        corpus12.check(key in by_id and key not in seen, 'invalid checkpoint case')
        seen.add(key)
        if row.get('passed') is not True:
            continue
        case = by_id[key]
        corpus12.check(all(row[k] == case[k] for k in ('sha256', 'member_sha256', 'file', 'member')) and
                       row['tools']['atlas_source_sha256'] == report['atlas_source_sha256'],
                       'cached input or worker changed')
        check_banks(case, row)
        results[key] = row
    return results


def run_cases(selected, inputs, args, *, suite='additional_bank_regressions'):
    image = subprocess.check_output(['docker','image','inspect','-f','{{.Id}}',args.image], text=True).strip()
    with tempfile.TemporaryDirectory(prefix='atlas-source-') as name:
        snapshot = Path(name)
        shutil.copytree(HERE.parents[1]/'atlas_re', snapshot/'atlas_re',
                        ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        shutil.copyfile(corpus12.__file__, snapshot/'corpus12.py')
        fingerprint = corpus12.source_digest(snapshot/'atlas_re')
        for case in selected:
            file = inputs/case['file']
            corpus12.check(file.is_file() and not file.is_symlink() and corpus12.sha(file) == case['sha256'],
                           'missing input or SHA-256 mismatch: '+str(file))
            if args.output:
                corpus12.check(args.output.resolve() != file.resolve(), 'output would overwrite an input')
        report = dict(suite=suite, image=image, atlas_source_sha256=fingerprint,
                      runner_sha256=_digest([corpus12.sha(snapshot/'corpus12.py'), corpus12.sha(__file__)]),
                      expectations_sha256=_digest(selected), expected=len(selected))
        results = cached_rows(report, selected, args.output) if args.resume else {}
        if results:
            print(f"Restored {len(results)} verified cases", file=sys.stderr)

        def save():
            ordered = [results[c['id']] for c in selected if c['id'] in results]
            report.update(cases=ordered, passed=sum(r['passed'] for r in ordered),
                          verified_modules=sum(len(r['modules']) for r in ordered if r['passed']),
                          complete=len(ordered) == len(selected))
            if args.output or report['complete']:
                corpus12.save(args.output, dict(report, report_sha256=_digest(report)))

        if len(results) == len(selected):
            save()
        with ThreadPoolExecutor(args.jobs) as pool:
            jobs = [pool.submit(verify, case, inputs=inputs, image=image, snapshot=snapshot,
                                source_digest=fingerprint) for case in selected if case['id'] not in results]
            for job in as_completed(jobs):
                row = job.result()
                results[row['id']] = row
                print(f"[{len(results)}/{len(selected)}] {row['id']} " +
                      ('OK' if row['passed'] else row['error']), file=sys.stderr, flush=True)
                save()
        print(f"{report['passed']}/{len(selected)} passed, {report['verified_modules']} checked banks", file=sys.stderr)
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--manifest', type=Path, default=HERE/'compatibility.json')
    parser.add_argument('--case', action='append', default=[])
    parser.add_argument('--list', action='store_true')
    parser.add_argument('--corpus', type=Path, help='local directory of CASE_ID.cab files, also used as cache with --fetch')
    parser.add_argument('--input', type=Path, help='use this local package for a single case, regardless of filename')
    parser.add_argument('--fetch', action='store_true', help='download missing inputs, check hashes before analysis')
    parser.add_argument('--image', default='atlas-re-atlas:latest')
    parser.add_argument('--jobs', type=int, default=1, help='maximum concurrent isolated containers')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--resume', action='store_true', help='reuse verified cases from the same --output')
    args = parser.parse_args()
    try:
        selected = cases(args.manifest, args.case)
    except (KeyError, OSError, TypeError, ValueError) as exc:
        parser.error(str(exc))
    if args.list:
        for case in selected:
            print(case['id'], case['format'], len(case['banks']), case['model'], sep='\t')
        return 0
    if args.input and (args.corpus or args.fetch or len(selected) != 1):
        parser.error('--input requires one case without --corpus or --fetch')
    if args.fetch and any('url' not in row for row in selected):
        parser.error('offline-only case, use --input or --corpus')
    if args.jobs < 1 or not (args.corpus or args.fetch or args.input):
        parser.error('specify --input, --corpus or --fetch and a positive --jobs')
    if args.resume and not args.output:
        parser.error('--resume requires --output')
    with tempfile.TemporaryDirectory(prefix='atlas-compat-') as name:
        tmp = Path(name)
        inputs = args.corpus.resolve() if args.corpus else tmp/'inputs'
        if args.input:
            if not args.input.is_file() or args.input.is_symlink() or corpus12.sha(args.input) != selected[0]['sha256']:
                parser.error('missing input or SHA-256 mismatch: '+str(args.input))
            inputs.mkdir()
            shutil.copyfile(args.input, inputs/selected[0]['file'])
        if args.fetch:
            for case in selected:
                corpus12.fetch(inputs, case)
        try:
            report = run_cases(selected, inputs, args)
        except (KeyError, OSError, TypeError, ValueError) as exc:
            parser.error(str(exc))
    return 0 if report['passed'] == len(selected) else 1


if __name__ == '__main__':
    sys.exit(main())
