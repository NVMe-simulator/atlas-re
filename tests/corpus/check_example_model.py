"""Check model exchange on a detached Atlas dossier using the documented JSON protocol."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def check(ok, message):
    if not ok:
        raise ValueError(message)


def verify(cli, env, model, folder, replay):
    def invoke(*args):
        process = subprocess.run([*cli, 'replay', str(folder), *args], env=env, text=True, stdout=subprocess.PIPE)
        check(process.returncode == 0, 'model exchange failed '+process.stdout[-800:])
        return json.loads(process.stdout)

    reference = replay.get('instruction_tests', replay)
    count = reference['total_cases']
    check(reference['status'] == 'PASSED' and count, 'instruction tests incomplete')
    inputs = invoke('--model-inputs')
    check(inputs['source_sha256'] == reference['source_sha256'] and inputs['total_cases'] == count,
          'wrong identity or input count')
    ids = set()
    for exp in inputs['experiments']:
        for sample in exp['cases']:
            check(set(sample) == {'id', 'inputs', 'measure'}, 'unexpected model input fields')
            ids.add(sample['id'])
    check(len(ids) == count, 'missing or duplicated input ids')
    with tempfile.TemporaryDirectory(prefix='model exchange ') as tmp:
        path = Path(tmp)/'expected result.json'
        with path.open('w') as stream:
            subprocess.run([sys.executable, '-I', model], cwd=tmp, text=True, input=json.dumps(inputs),
                           stdout=stream, check=True)
        comparison = invoke('--check-model', str(path))
    check(comparison['status'] == 'PASSED' and comparison['reference'] == 'PASSED' and
          comparison['passed'] == comparison['total_cases'] == count and
          comparison['vectors_sha256'] == inputs['vectors_sha256'], 'simulation differs from replay')
    cases = [case for exp in reference['experiments'] for case in exp['cases']]
    check(len(cases) == count and all(c['status'] == 'PASSED' for c in cases), 'incomplete instruction coverage')
    return dict(experiment_cases=count, model_matched=comparison['passed'],
                vectors_sha256=inputs['vectors_sha256'], experiment_ranges=len(reference['experiments']),
                experiment_steps=sum(len(c['trace']) for c in cases),
                memory_events=sum(len(c['observed']['events']) for c in cases),
                memory_barriers=sum(len(c['barriers']) for c in cases))


if __name__ == '__main__':
    import argparse
    import os
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    folder = parser.parse_args().folder.resolve()
    root = Path(__file__).resolve().parents[2]
    command = [sys.executable, str(root/'run.py')]
    replay = json.loads(subprocess.check_output([*command, 'replay', str(folder)]))
    print(json.dumps(verify(command, os.environ, root/'examples/model.py', folder, replay), indent=2))
