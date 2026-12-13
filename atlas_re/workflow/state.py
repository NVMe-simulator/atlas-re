"""A small atomic pointer keeps project MCP configurations stable across runs."""
import contextlib
import os
from pathlib import Path
from ..common import read_json


def current(pointer):
    pointer = Path(pointer).absolute()
    work = (pointer.parent / read_json(pointer)['work']).resolve()
    if not work.is_relative_to((pointer.parent / 'runs').resolve()):
        raise ValueError('invalid current run')
    return work, read_json(work / 'meta.json')


@contextlib.contextmanager
def lifecycle_lock(pointer):
    folder = Path(pointer).absolute().parent
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (folder / 'lifecycle.lock').open('a+b') as handle:
        if os.name == 'nt':
            import msvcrt
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle, fcntl.LOCK_EX)
        yield
