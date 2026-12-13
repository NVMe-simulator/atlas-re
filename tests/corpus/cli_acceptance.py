"""Exercise the documented user command and detached reader on pinned inputs, offline.

This validates the *publication path*. A diagnostic folder can be valid while
the code import has failed. corpus12.py supplies the independent code gate.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from check_example_model import verify as check_example
from corpus12 import HERE, check, pinned_cases, save, sha, source_digest


ROOT = HERE.parents[1]


def verify(checkout, image, source, case, out, reference=None):
    expected = case['sha256']
    check(sha(source) == expected, 'source hash mismatch')
    env = dict(os.environ, ATLAS_IMAGE=image)
    env.pop('ATLAS_NATIVE', None)
    cli = [sys.executable, '-S', str(checkout/'run.py')]
    run = subprocess.run([*cli, str(source), '--sha256', expected, '--require-code', '--out', str(out)],
                         env=env, stdout=subprocess.PIPE, text=True)
    check(run.returncode in (0, 2), f'scan exited {run.returncode} {run.stdout[-800:]}')
    result = json.loads(run.stdout)
    index = json.loads((out/'simulator.json').read_bytes())
    check(result['source_sha256'] == index['source_sha256'] == expected, 'wrong package identity')
    check(index['schema_version'] == 3 and not index['sections'] and 'mechanisms' not in index,
          'static publication contains reviewed results or wrong version')
    check(result['validation']['ok'] and result['validation']['input_hash_checked'] and result['detached']['ok'],
          'publication checks failed')
    result_check = subprocess.run([*cli, 'validate', str(out)], env=env, text=True, stdout=subprocess.PIPE)
    check(result_check.returncode == 0, 'detached validation failed '+result_check.stdout[-800:])
    checked = json.loads(result_check.stdout)
    check(checked['ok'] and checked['asm_instructions'] == result['validation']['asm_instructions'],
          'detached validation differs')
    subprocess.run([sys.executable, '-I', str(checkout/'read_dossier.py'), str(out)],
                   check=True, stdout=subprocess.DEVNULL)
    coverage = index['coverage']
    pinned = [r for r in coverage['artifacts'] if r['name'] == case['member']]
    check(len(pinned) == 1 and pinned[0]['sha256'] == case['member_sha256'], 'controller member mismatch')
    opened = bool(checked['asm_instructions'])
    check(opened == bool(index['modules']) == (run.returncode == 0) and
          result['mode'] == index['mode'] == ('static' if opened else 'blocked'), 'inconsistent ASM status')
    check(set(coverage['mapped']) == set(index['modules']) and not coverage['external_payloads'], 'map mismatch')
    if not opened and case['expected'].startswith('BLOCKED_'):
        risk = coverage.get('encryption')
        check(risk and result.get('encryption') == risk and risk['action'] == 'stop'
              and risk['assessment'] == 'possible_encryption', 'missing early-stop diagnosis')
    if reference is not None:
        check(reference['sha256'] == expected, 'reference source mismatch')
        previous = {(r['sha256'], r['language']) for r in reference['modules'] if r.get('sample')}
        actual = {(r['sha256'], r['language']) for r in index['modules'].values()}
        check(previous <= actual, f'lost banks from the independent import {sorted(previous-actual)}')
    count = sum(m['asm_files'] for m in index['modules'].values())
    decompiled = sum(m['decompiled_functions'] for m in index['modules'].values())
    spans = mapped = archived = 0
    trials = dict(experiment_cases=0, model_matched=0, experiment_ranges=0, experiment_steps=0,
                  memory_events=0, memory_barriers=0)
    if 'local_replay' in index or 'experiments' in index:
        replay = subprocess.run([*cli, 'replay', str(out)], env=env, text=True, stdout=subprocess.PIPE)
        check(replay.returncode == 0, 'local replay failed '+replay.stdout[-800:])
        compared = json.loads(replay.stdout)
        check(compared['source_sha256'] == expected, 'replay input mismatch')
        if 'local_replay' in index:
            check(compared['status'] == 'REPLAYED' and compared['mode'] == index['mode']
                  and compared['local_behavior_test'], 'replay result missing')
            for item in compared['evidence'].values():
                spans += 1
                mapped += bool(item['matches'])
                archived += any(m['archived_bytes'] == item['size'] for m in item['matches'])
            check(spans > 0 and spans == mapped == archived, 'missing replay bytes in the detached address archive')
        if 'experiments' in index:
            trials = check_example(cli, env, checkout/'model.py', out, compared)
            check(trials['experiment_cases'] == index['experiments']['cases'] == result['experiment_cases'],
                  'archived experiment count differs')
            recording = index['experiments']['recording']
            tests = compared.get('instruction_tests', compared)
            check(recording['status'] == result['validation']['instruction_tests']['status'] == 'PASSED'
                  and tests['recording_comparison']['status'] == 'IDENTICAL'
                  and recording['steps'] == trials['experiment_steps'] and recording['events'] == trials['memory_events']
                  and recording['barriers'] == trials['memory_barriers'], 'recording differs from independent replay')
            trials['recording_sha256'] = index['sha256'][recording['path']]
        if case['file'] == 'MX500_M3CR023_update.iso':
            from check_mx500_experiments import verify as check_experiments
            check(check_experiments(compared)['cases'] == trials['experiment_cases'], 'MX500 case count mismatch')
    return dict(file=case['file'], source_sha256=expected, mode=index['mode'], status=index['dossier_status'],
                exit=run.returncode, modules=len(index['modules']), functions=count, decompiled=decompiled,
                instructions=checked['asm_instructions'], observations=len(index['observations']),
                local_replay='local_replay' in index, replay_spans=spans, replay_mapped=mapped,
                replay_archived=archived, validated=True, **trials)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('corpus', type=Path)
    parser.add_argument('--keep', type=Path, help='retain publications in a new directory')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--reference', type=Path, help='require all demonstrated modules in a corpus12 report')
    parser.add_argument('--image', default='atlas-re-atlas:latest')
    parser.add_argument('--case', action='append', default=[], metavar='FILE')
    args = parser.parse_args()
    cases = pinned_cases()
    if set(args.case) - {case['file'] for case in cases}:
        parser.error('unknown case')
    if args.keep:
        args.keep.mkdir(parents=True, exist_ok=False)
    refs = {}
    if args.reference:
        reference = json.loads(args.reference.read_bytes())
        check(reference['complete'], 'incomplete corpus12 report')
        refs = {r['file']: r for r in reference['cases']}
    image = subprocess.check_output(['docker','image','inspect','-f','{{.Id}}',args.image], text=True).strip()
    with tempfile.TemporaryDirectory(prefix='atlas-cli-check-') as name:
        # A concurrent reader contribution must not change the code used
        # between publishing a folder and validating it in a second container.
        checkout = Path(name)
        shutil.copytree(ROOT/'atlas_re', checkout/'atlas_re', ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        shutil.copyfile(ROOT/'run.py', checkout/'run.py')
        shutil.copyfile(ROOT/'examples'/'read_dossier.py', checkout/'read_dossier.py')
        shutil.copyfile(ROOT/'examples'/'model.py', checkout/'model.py')
        return assess(checkout, image, args, cases, refs)


def assess(checkout, image, args, cases, refs):
    report = dict(suite='publication', image=image, atlas_source_sha256=source_digest(checkout/'atlas_re'),
                  example_model_sha256=sha(checkout/'model.py'), cases=[], complete=False)
    for case in cases:
        if args.case and case['file'] not in args.case:
            continue
        print(case['file'], file=sys.stderr, flush=True)
        with tempfile.TemporaryDirectory(prefix='atlas cli ') as tmp:
            out = (args.keep or Path(tmp))/Path(case['file']).stem
            try:
                row = verify(checkout, image, args.corpus/case['file'], case, out,
                             refs[case['file']] if args.reference else None)
            except (ValueError, KeyError, OSError, subprocess.SubprocessError) as exc:
                row = dict(file=case['file'], validated=False, error=str(exc))
            print(row.get('status') or row['error'], file=sys.stderr, flush=True)
            report['cases'].append(row)
        if args.output:
            save(args.output, report)
    report.update(complete=True, validated=sum(r['validated'] for r in report['cases']),
                  with_asm=sum(r.get('mode') == 'static' for r in report['cases']))
    save(args.output, report)
    print(f"{report['validated']}/{len(report['cases'])} validated, {report['with_asm']} with ASM", file=sys.stderr)
    return 0 if all(r['validated'] for r in report['cases']) else 1


if __name__ == '__main__':
    sys.exit(main())
