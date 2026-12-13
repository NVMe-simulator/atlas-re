"""Short progress messages for a single scan. Keep JVM output in ghidra.log."""
from contextlib import contextmanager
import os
import sys


def emit(stream, message):
    if stream is not None:
        try:
            print('[Atlas] ' + message, file=stream, flush=True)
        except (ValueError, OSError):
            # A closed progress pipe must not abort publication.
            pass


@contextmanager
def worker_channel(enabled):
    """Pass only a fresh copy of the user's stderr to the one-shot worker."""
    fd = None
    if enabled and os.name == 'posix':
        try:
            fd = os.dup(sys.stderr.fileno())
        except (AttributeError, OSError, ValueError):
            pass  # redirected to a Python buffer
    try:
        yield fd
    finally:
        if fd is not None:
            os.close(fd)
