"""Read-only launch diagnostics. Works from a checkout with the standard library."""
from importlib import metadata
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys

from .launcher import docker_command, image_name


def _runtime(ghidra):
    missing = []
    packages = {}
    requirements = ['capstone', 'cryptography', 'pyelftools', 'pefile', 'pycparser', 'PyYAML', 'lz4',
                    'pyghidra', 'JPype1', 'unicorn', 'pycryptodome']
    if sys.version_info < (3, 14):
        requirements.append('backports.zstd')
    for key in requirements:
        try:
            packages[key] = metadata.version(key)
        except metadata.PackageNotFoundError:
            missing.append(key)
    for key, program in [('JDK', 'java'), ('JDK compiler', 'javac'), ('7-Zip', '7z')]:
        if not shutil.which(program):
            missing.append(key)
    if ghidra:
        extensions = Path(ghidra)/'Ghidra/Extensions'
        missing.extend(name for name in ('ARC32', 'ARCompact', 'ARCv2') if not (extensions/name).is_dir())
    else:
        missing.append('Ghidra 12.2')
    if sys.version_info < (3, 11):
        missing.append('Python 3.11+')
    if 'cryptography' in packages and int(packages['cryptography'].split('.')[0]) < 47:
        missing.append('cryptography>=47')
    if 'pyghidra' in packages and packages['pyghidra'] != '3.2.0':
        missing.append('pyghidra==3.2.0')
    return dict(python=platform.python_version(), ghidra='12.2' if ghidra else None,
                packages=packages, missing=missing)


def _command(argv, root):
    return subprocess.run(argv, cwd=root, capture_output=True, text=True, timeout=30)


def _docker(root, report):
    if not shutil.which('docker'):
        return 'Install Docker with Compose v2 and start the Docker engine.'
    if not os.getenv('ATLAS_IMAGE'):
        version = _command(['docker', 'compose', 'version', '--short'], root)
        if version.returncode:
            return 'Install the Docker Compose v2 plugin, then check docker compose version.'
        report['compose'] = version.stdout.strip()
    server = _command(['docker', 'version', '--format', '{{.Server.Version}}'], root)
    if server.returncode or not server.stdout.strip():
        return 'Check that Docker is running and accessible to this user with docker version.'
    report['docker'] = server.stdout.strip()
    image = report['image'] = image_name(root)
    if _command(['docker', 'image', 'inspect', '--format', '{{.Id}}', image], root).returncode:
        if os.getenv('ATLAS_IMAGE'):
            return 'Choose an existing local image in ATLAS_IMAGE or unset it for automatic builds.'
        report.update(status='NEEDS_BUILD', next='The first scan will build the image. To build now, run docker compose build atlas.')
        return
    # The source tree used by normal scans takes precedence over any older
    # installed package. Avoid binding inputs, credentials, or agent state.
    result = _command([*docker_command(), '--pull=never', '-v', f'{root}/atlas_re:/repo/atlas_re:ro', image,
                       'python', '-m', 'atlas_re.run', 'doctor'], root)
    try:
        inner = json.loads(result.stdout)
        if result.returncode not in (0, 1) or not isinstance(inner.get('runtime'), dict):
            raise ValueError('missing runtime report')
        report['runtime'] = inner['runtime']
    except (ValueError, AttributeError):
        return 'The isolated probe failed. Check bind mounts and the image with docker compose build atlas.'
    if result.returncode or report['runtime']['missing']:
        return 'Rebuild the Atlas image with docker compose build atlas or select a complete ATLAS_IMAGE.'


def diagnose(ghidra, *, isolated):
    """Check prerequisites without fetching images, running Ghidra or modifying a project."""
    report = dict(backend='docker' if isolated else 'native', host_python=platform.python_version())
    if sys.version_info < (3, 11):
        return dict(report, status='ERROR', next='Use Python 3.11 or newer for run.py.')
    if isolated:
        try:
            problem = _docker(Path(__file__).resolve().parents[2], report)
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
            problem = f'Check the Docker configuration and ATLAS_IMAGE. {exc}'
        if problem:
            return dict(report, status='ERROR', next=problem)
        if report.get('status') == 'NEEDS_BUILD':
            return report
    else:
        report['runtime'] = _runtime(ghidra)
        if report['runtime']['missing']:
            return dict(report, status='ERROR',
                        next='Install the missing runtime dependencies or run with ATLAS_NATIVE=0 from the checkout.')
    return dict(report, status='OK', next='Run ./run.py check --example for a full Ghidra trial.')
