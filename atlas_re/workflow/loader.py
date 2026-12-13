"""Coordinator-only inspection and bounded, verified raw-map retries."""

from pathlib import Path
from ..dossier.artifacts import has_artifact_gaps
from ..common import canonical, digest, read_json, sha, write_json
from ..mapping.load_map import normalize, pointer_tables
from .state import current, lifecycle_lock

TOOLS = {
    "artifact_tree": ("List extracted artifact ancestry and roles.", (), ()),
    "image_bytes": (
        "Hex dump a file range at its original offset.",
        ("module",),
        ("offset", "size"),
    ),
    "image_entropy": ("Read byte entropy, sampled windows and any stopping decision.", ("module",), ()),
    "image_search": (
        "Find a literal UTF-8 string or hex: byte pattern.",
        ("module", "pattern"),
        ("offset",),
    ),
    "pointer_tables": (
        "Find sampled address tables in a file.",
        ("module", "endian"),
        (),
    ),
    "languages": ("List installed Ghidra Language IDs.", (), ()),
    "expand_artifact": (
        "Try the bounded 7z extractor on an unresolved nested container.",
        ("module",),
        (),
    ),
    "probe_map": (
        "Try a JSON load-map hypothesis for a raw module.",
        ("module", "hypothesis"),
        (),
    ),
}


def inspect(pointer, name, args):
    with lifecycle_lock(pointer):
        work, meta = current(pointer)
        partial_map = meta['phase'] == 'READY' and has_artifact_gaps(meta.get('coverage', {}))
        if meta['phase'] != 'BLOCKED' and not (partial_map and name not in ('probe_map', 'expand_artifact')):
            raise ValueError("loader requires unresolved preparation")
        risk = meta.get('coverage', {}).get('encryption', {})
        if name in ('probe_map', 'expand_artifact', 'languages'):
            if risk.get('action') == 'stop' or args.get('module') in risk.get('artifacts', ()):
                raise ValueError('possible_encryption: stop retries until a decoded payload or new format is available')
            if meta.get('next_action') == 'report_blocker' or meta.get('remaining_attempts') == 0:
                raise ValueError(f"{meta['status']}: no further attempts, report the blocker")
        records = read_json(work / "extracted.json")
        if name == "languages":
            from ..run import ghidra_dir
            import pyghidra
            from ..ghidra_worker import Backend

            pyghidra.start(install_dir=ghidra_dir())
            return Backend.languages()
        if name == "artifact_tree":
            return [
                {
                    k: r.get(k)
                    for k in (
                        "id",
                        "parent",
                        "name",
                        "size",
                        "role",
                        "method",
                        "sha256", "offset", "transport_address", "container", "header_offsets", "directory",
                        "transport_metadata", "transport_regions", "unplaced", "payload_boundary", "entropy", "profile",
                    )
                }
                for r in records
            ]
        record = next((r for r in records if r["id"] == args["module"]), None)
        if record is None:
            raise ValueError("unknown module")
        path = Path(record["path"])
        if sha(path) != record["sha256"]:
            raise ValueError("artifact changed")
        if name in ("probe_map", "expand_artifact"):
            from ..flow import prepare

            if name == "probe_map":
                import json

                h = json.loads(args["hypothesis"])
                if isinstance(h, dict) and record["id"] in h:
                    h = h[record["id"]]
                if not isinstance(h, dict) or set(h) - {
                    "language",
                    "regions",
                    "entry_points",
                    "isa_mode",
                    "entry_modes",
                }:
                    raise ValueError("invalid hypothesis fields")
                language = h["language"]
                if not isinstance(language, str) or len(language.split(":")) != 4:
                    raise ValueError("full Language ID required")
                c = normalize(
                    dict(
                        h,
                        isa=language.split(":")[0],
                        anchors=0,
                        endian="big" if ":BE:" in language else "little",
                    ),
                    record["size"],
                )
                options = {"hypothesis": [record["id"], c]}
            else:
                options = {"expand_module": record["id"]}
            key = digest(canonical(options))
            log = work.parent / "loader-attempts.json"
            attempts = read_json(log) if log.exists() else []
            if key in attempts or len(attempts) >= 4:
                raise ValueError(
                    "duplicate hypothesis or four-attempt budget exhausted"
                )
            write_json(log, attempts + [key])
            return prepare(meta["origin"], meta["out"], pointer, options)
        if name == "image_entropy":
            size = min(4096, record["size"])
            starts = sorted({(record["size"]-size)*j//7 for j in range(8)})
            result = {"entropy": record["entropy"], "window_size": size, "windows": [
                {"offset": off, "entropy": value}
                for off, value in zip(starts, record.get("entropy_windows", []))
            ]}
            if 'profile' in record:
                result['profile'] = record['profile']
            if record["id"] in risk.get("artifacts", ()):
                result["encryption"] = risk
            return result
        data = path.read_bytes()
        offset = args.get("offset", 0)
        if not 0 <= offset <= len(data):
            raise ValueError("offset outside image")
        if name == "image_bytes":
            size = args.get("size", 64)
            if not 1 <= size <= 4096:
                raise ValueError("invalid read size")
            return {"offset": offset, "hex": data[offset : offset + size].hex(" ")}
        if name == "image_search":
            pattern = args["pattern"]
            needle = (
                bytes.fromhex(pattern[4:])
                if pattern.startswith("hex:")
                else pattern.encode()
            )
            if not 1 <= len(needle) <= 256:
                raise ValueError("invalid pattern size")
            hits = []
            while len(hits) < 128:
                pos = data.find(needle, offset)
                if pos < 0:
                    break
                hits.append(pos)
                offset = pos + 1
            return {"hits": hits, "next": offset if len(hits) == 128 else None}
        if name == "pointer_tables" and args["endian"] in ("little", "big"):
            return pointer_tables(data, args["endian"])
        raise ValueError("invalid loader request")
