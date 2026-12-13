import http.client
import re
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from ..common import read_json, write_json, stop
from ..cli.progress import worker_channel


def rpc(session, method, **params):
    s = read_json(session) if isinstance(session, (str, Path)) else session
    body = json.dumps({'method': method, 'params': params}).encode()
    headers = {'Authorization': 'Bearer ' + s['token'], 'Content-Type': 'application/json'}
    if not re.fullmatch(r'http://127[.]0[.]0[.]1:[0-9]+', s['url']):
        raise ValueError('backend must be loopback')
    port = int(s['url'].rsplit(':', 1)[1])
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=1800)
    try:
        conn.request('POST', '/', body, headers)
        value = json.load(conn.getresponse())
    finally:
        conn.close()
    if 'error' in value:
        raise ValueError(value['error'])
    return value['result']


def worker_environment():
    env = dict(os.environ)
    env['PYTHONPATH'] = str(Path(__file__).resolve().parents[2]) + os.pathsep + env.get('PYTHONPATH', '')
    # PyGhidra otherwise sizes its heap and GC threads for the entire Docker
    # host. Keep room for the decompiler, the Python archive and a live agent.
    if env.get('ATLAS_JAVA_OPTIONS'):
        env['JAVA_TOOL_OPTIONS'] = env['ATLAS_JAVA_OPTIONS']
    else:
        env.setdefault('JAVA_TOOL_OPTIONS', '-XX:ActiveProcessorCount=2 -Xmx1g -XX:+UseSerialGC')
    return env


class GhidraSession:
    def __init__(self, work, config):
        self.work = Path(work); self.config = config; self.proc = None; self.log = None

    def start(self, *, restore_dir=None, legacy=None):
        ready_dir = Path(restore_dir or self.work)
        # Never mistake a stale session file from a previous worker for readiness.
        for stale in ('session.json', 'skeptic-session.json'):
            (ready_dir / stale).unlink(missing_ok=True)
        if not restore_dir:
            write_json(self.work / 'ghidra-config.json', self.config)
        self.log = (self.work / ('restore-worker.log' if restore_dir else 'ghidra.log')).open('wb')
        env = worker_environment()
        argv = [sys.executable, '-m', 'atlas_re.ghidra_worker', '--work', str(self.work)]
        if restore_dir:
            argv += ['--restore-dir', str(ready_dir)]
            if legacy: argv += ['--legacy-project', str(Path(legacy).resolve())]
        with worker_channel(not restore_dir and self.config.get('progress')) as fd:
            if fd is not None:
                argv.extend(['--progress-fd', str(fd)])
            self.proc = subprocess.Popen(argv, cwd=self.work, stdin=subprocess.DEVNULL, stdout=self.log,
                                         stderr=subprocess.STDOUT, env=env, start_new_session=os.name == 'posix',
                                         pass_fds=(fd,) if fd is not None else ())
        deadline = time.monotonic() + self.config.get('startup_timeout', 1800)
        try:
            while not (ready_dir / 'session.json').exists():
                if self.proc.poll() is not None:
                    raise RuntimeError('Ghidra startup failed: ' + Path(self.log.name).read_text(errors='replace')[-2500:])
                if time.monotonic() > deadline:
                    raise TimeoutError('Ghidra startup deadline')
                time.sleep(.2)
            self.log.close()
            self.session = read_json(ready_dir / 'session.json')
            return self
        except BaseException:
            self.__exit__(None, None, None); raise

    __enter__ = start

    def call(self, method, **params):
        return rpc(self.session, method, **params)

    def __exit__(self, *_):
        if self.proc:
            stop(self.proc)
        if self.log:
            self.log.close()
