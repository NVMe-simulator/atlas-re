import hashlib
import json
import os
import signal
import subprocess
import time
from pathlib import Path

SUBSYSTEMS = {
    "ftl_mapping": "L2P/P2L; 4KB mapping/packing; static vs dynamic allocation; HMB/CMT",
    "gc": "triggers; victim selection; token units/refill/debt; preemption/emergency",
    "wear_leveling": "counters; static/dynamic WL; thresholds and hysteresis",
    "slc_cache": "pSLC pool; folding data/address/correction paths; bypass; one-shot/foggy-fine",
    "scheduling": "queues; read/write arbitration; Independent Multi-Plane Read; SCA; overlap",
    "host_and_cache": "NVMe/SATA; Write Buffer; Flush/FUA/PLP; TRIM; Write Zeroes",
    "rain": "parity/stripe; partial stripe; recovery; absent versus not_observed",
    "reliability": "read disturb; patrol/reclaim/retry/ECC; Thermal/APST/ASPM",
}
CATEGORIES = {
    "hardware_offload",
    "optimization",
    "undocumented_command",
    "memory_trick",
    "data_layout",
    "security_or_anomaly",
}
STATUSES = {"verified", "inferred", "hypothesis", "not_found", "hardware_asic"}
MAX_FILE_BYTES = 512 * 1024 * 1024
MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
ROOT = Path(__file__).parent
RESOURCES = ROOT / "resources"


class IntegrityError(ValueError):
    """A recognized checksum or signature failed on stored bytes."""


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sha(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temp.replace(path)


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def stop(proc):
    if proc.poll() is not None:
        return
    if os.name == "posix":
        os.killpg(proc.pid, signal.SIGTERM)
    else:
        proc.terminate()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
        proc.wait()


def command(argv, cwd, timeout=120, stdin=None, max_bytes=16 * 1024 * 1024, env=None):
    """No shell; bounded stdout/stderr on disk, deadline, process-group cleanup."""
    import tempfile
    with tempfile.TemporaryFile() as inp, tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        inp.write(stdin or b""); inp.seek(0)
        p = subprocess.Popen(argv, cwd=cwd, env=env, stdin=inp, stdout=out, stderr=err,
                             start_new_session=os.name == "posix")
        deadline = time.monotonic() + timeout
        try:
            while p.poll() is None:
                if time.monotonic() > deadline:
                    raise TimeoutError("command deadline: " + str(argv[0]))
                if os.fstat(out.fileno()).st_size + os.fstat(err.fileno()).st_size > max_bytes:
                    raise ValueError("command output limit: " + str(argv[0]))
                time.sleep(.05)
            if os.fstat(out.fileno()).st_size + os.fstat(err.fileno()).st_size > max_bytes:
                raise ValueError("command output limit")
            out.seek(0); err.seek(0)
            stdout, stderr = out.read(max_bytes + 1), err.read(max_bytes + 1)
            if p.returncode:
                raise RuntimeError(f"{argv[0]} exited {p.returncode}: " + stderr.decode(errors="replace")[-2000:])
            return stdout
        finally:
            stop(p)


def contained(root, relative):
    root = Path(root).resolve()
    p = root / relative
    if p.is_symlink() or not p.resolve().is_relative_to(root):
        raise ValueError("unsafe path: " + str(relative))
    return p.resolve()
