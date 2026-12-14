"""Run a one-shot command from a checkout using only the host Python standard library."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import unquote, urlsplit

from ..containers.bank_directory import local_banks, separate_output


def image_name(checkout):
    override = os.getenv('ATLAS_IMAGE')
    if override:
        if override.startswith('-') or any(c.isspace() for c in override):
            raise ValueError('ATLAS_IMAGE must be a single Docker image reference')
        return override
    if not (checkout/'docker-compose.yml').is_file():
        raise ValueError('run from an Atlas checkout or set ATLAS_IMAGE to a built Atlas image')
    config = json.loads(subprocess.check_output(['docker', 'compose', 'config', '--format', 'json'],
                                                cwd=checkout, timeout=30))
    return config['services']['atlas'].get('image') or config['name']+'-atlas'


def _image(checkout):
    image = image_name(checkout)
    if os.getenv('ATLAS_IMAGE'):
        return image
    if subprocess.run(['docker', 'image', 'inspect', image], stdout=subprocess.DEVNULL,
                      stderr=subprocess.DEVNULL).returncode:
        subprocess.run(['docker', 'compose', 'build', 'atlas'], cwd=checkout, stdout=sys.stderr, check=True)
    return image


def _destination(source, out):
    if out:
        return Path(out).absolute()
    banks = local_banks(source)
    name = banks.name if banks else Path(unquote(urlsplit(source).path)).stem
    return (Path('devices')/name).absolute() if name not in ('', '.', '..') else None


def _move_result(path, target):
    if target.exists() or target.is_symlink():
        raise ValueError('output already exists: ' + str(target))
    path.rename(target)


def comparing_dossiers(args):
    """Determine the input type before mounting either side or enabling network access."""
    def directory(value):
        return urlsplit(value).scheme not in ('http', 'https') and Path(value).is_dir()

    left, right = directory(args.source), directory(args.other)
    if left != right:
        raise ValueError('compare expects two update files or two dossier directories')
    if left and (args.left_member or args.right_member or args.find_shared):
        raise ValueError('member selection and --find-shared require update files')
    if not left and (args.claim is not None or args.function is not None or args.limit is not None or args.require_same_code):
        raise ValueError('--claim, --function, --limit and --require-same-code require dossier directories')
    return left


def run_isolated(args):
    """Only explicit inputs, Python sources and a new staging folder enter the container."""
    checkout = Path(__file__).resolve().parents[2]
    with tempfile.TemporaryDirectory(prefix='atlas-source-') as name:
        # A scan can run while contributors continue editing readers. Imports
        # in the worker and at publication must see the same version.
        package = Path(name)/'atlas_re'
        shutil.copytree(checkout/'atlas_re', package, symlinks=True,
                        ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        return _launch(args, checkout, package)


def docker_command(*, remote=False):
    docker = ['docker', 'run', '--rm', '--init', '-w', '/repo', '-e', 'PYTHONPATH=/repo',
              '-e', 'PYTHONDONTWRITEBYTECODE=1', '-e', 'ATLAS_NATIVE=1']
    if not remote:
        docker += ['--network', 'none']
    if os.getenv('ATLAS_JAVA_OPTIONS'):
        docker += ['-e', 'ATLAS_JAVA_OPTIONS']
    if hasattr(os, 'getuid') and os.getuid() != 0:
        docker += ['--user', f'{os.getuid()}:{os.getgid()}', '-e', 'HOME=/tmp', '-e', '_JAVA_OPTIONS=-Duser.home=/tmp']
    return docker


def _launch(args, checkout, package):
    command = args.command
    opts = vars(args).copy()
    opts.pop('command')
    # Always receive JSON for the staging checks. Render only after the
    # destination is known, so a report never points into the container.
    summary = command == 'scan' and opts.pop('summary', False)
    source = opts.pop('source', None)
    out = opts.pop('out', None)
    destination = _destination(source, out) if out or command == 'scan' else None
    banks = command in ('scan', 'inspect', 'extract') and local_banks(source)
    if banks:
        separate_output(source, destination)
    if command in ('replay', 'refresh') and destination and destination.resolve().is_relative_to(args.folder.resolve()):
        raise ValueError('choose an output directory outside the dossier')
    if destination and opts.get('reuse_tests') and destination.resolve().is_relative_to(opts['reuse_tests'].resolve()):
        raise ValueError('choose an output directory outside the reference dossier')
    if destination and (destination.is_symlink() or destination.exists() and command != 'batch'):
        raise ValueError('output already exists: ' + str(destination))
    volumes = ['-v', f'{package}:/repo/atlas_re:ro']
    remote = source and urlsplit(source).scheme in ('http', 'https')
    dossiers = command == 'compare' and comparing_dossiers(args)

    def mount(value, name):
        path = Path(value).resolve(strict=True)
        if (name in ('folder', 'base_dossier', 'directory', 'decoded_dir', 'reuse_tests')
                or dossiers and name in ('source', 'other') or banks and name == 'source'):
            if not path.is_dir() or Path(value).is_symlink():
                raise ValueError('expected a directory: ' + str(value))
        elif name in ('cases', 'include_tests'):
            if Path(value).is_symlink() or not (path.is_dir() or path.is_file()):
                raise ValueError('expected a JSON file or directory: ' + str(value))
        elif name in ('check_model', 'candidate', 'names') and Path(value).is_symlink():
            raise ValueError('expected a regular input file')
        elif not path.is_file():
            raise ValueError('expected an input file: ' + str(value))
        target = '/input/' + name + '/' + path.name
        volumes.extend(['-v', f'{path}:{target}:ro'])
        return target

    argv = [command]
    if source:
        argv.append(source if remote else mount(source, 'source'))
    if command == 'compare':
        other = opts.pop('other')
        is_url = urlsplit(other).scheme in ('http', 'https')
        argv.append(other if is_url else mount(other, 'other'))
        remote = remote or is_url
    for key in ('folder', 'module', 'address', 'directory', 'candidate'):
        if key in opts:
            value = opts.pop(key)
            argv.append(mount(value, key) if key in ('folder', 'directory', 'candidate') else str(value))
    for key, value in opts.items():
        if value is None or value is False:
            continue
        if key in ('key_file', 'decoded', 'decoded_dir', 'decoder', 'base_dossier', 'baseline', 'cases', 'include_tests',
                   'check_model', 'reuse_tests', 'names'):
            value = mount(value, key)
        if key in ('template', 'function'):
            argv += ['--'+key, *value]
            continue
        if key in ('helper', 'table'):
            for entry, end in value:
                argv += ['--'+key, entry, end]
            continue
        if key == 'module_override':
            for mid, isa, base in value:
                argv += ['--module-override', f'{mid}:{isa}:{base}']
            continue
        flag = '--' + key.replace('_', '-')
        argv.append(flag if value is True else flag + '=' + str(value))
    image = _image(checkout)
    docker = docker_command(remote=remote)
    if command == 'batch':
        if destination.resolve() == args.directory.resolve():
            raise ValueError('expected a separate output directory')
        destination.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not args.resume and any(destination.iterdir()):
            raise ValueError('expected an empty output directory')
        command_line = [*docker, *volumes, '-v', f'{destination}:/publication', image,
                        'python', '-m', 'atlas_re.run', *argv, '--out', '/publication']
        proc = subprocess.run(command_line, stdout=subprocess.PIPE, text=True)
        if not proc.stdout:
            return proc.returncode or 1
        report = json.loads(proc.stdout)
        if 'index' in report:
            report['index'] = str(destination/'batch.json')
        print(json.dumps(report, ensure_ascii=False))
        return proc.returncode
    if command not in ('scan', 'extract', 'export-replay', 'refresh') and not (command == 'replay' and destination):
        return subprocess.call([*docker, *volumes, image, 'python', '-m', 'atlas_re.run', *argv])

    parent = destination.parent if destination else Path('devices').absolute()
    parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.atlas-output-', dir=parent) as tmp:
        cmd = [*docker, *volumes, '-v', f'{tmp}:/publication', image, 'python', '-m', 'atlas_re.run',
               *argv, '--out', '/publication/dossier']
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, text=True)
        if proc.returncode not in (0, 2):
            sys.stdout.write(proc.stdout)
            return proc.returncode
        result = json.loads(proc.stdout)
        if command == 'extract':
            from ..common import sha
            artifact = Path(tmp)/'dossier'
            if result.get('status') != 'EXTRACTED' or artifact.is_symlink():
                raise ValueError('container did not verify extracted artifact')
            if args.targets:
                index = artifact/'targets.json'
                if index.is_symlink() or not index.is_file() or sha(index) != result['index_sha256']:
                    raise ValueError('container did not verify targets.json')
                _move_result(artifact, destination)
                result['index'] = str(destination/'targets.json')
            else:
                if not artifact.is_file() or sha(artifact) != result['sha256']:
                    raise ValueError('container did not verify extracted artifact')
                os.link(artifact, destination)
            print(json.dumps(dict(result, out=str(destination)), ensure_ascii=False))
            return proc.returncode
        if not result.get('validation', {}).get('ok'):
            raise ValueError('container did not validate the publication')
        target = destination or parent/result['source_sha256']
        _move_result(Path(tmp)/'dossier', target)
        result.update(out=str(target), index=str(target/'simulator.json'))
        if summary:
            from ..common import read_json
            from .inspection_summary import scan_summary
            print(scan_summary(result, read_json(result['index'])))
        else:
            print(json.dumps(result, ensure_ascii=False))
        return proc.returncode
