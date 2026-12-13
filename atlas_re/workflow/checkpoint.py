"""Worker checkpoints for active analysis and independently verified frozen snapshots."""

import shutil
import tempfile
from pathlib import Path

from ..common import canonical, digest, read_json, sha, write_json
from ..model import require


def pack(backend, export):
    from java.io import File

    root = backend.work / "checkpoints"
    root.mkdir(exist_ok=True)
    files = {}
    with tempfile.TemporaryDirectory(dir=root) as temp:
        for mid, api in backend.programs.items():
            gz = Path(temp) / (mid + ".gzf")
            api.getCurrentProgram().getDomainFile().packFile(
                File(str(gz)), backend.monitor
            )
            checksum = sha(gz)
            gz.replace(root / (checksum + ".gzf"))
            files[mid] = checksum
    manifest = dict(export_sha256=digest(canonical(export)), programs=files,
                    audit_sha256=sha(backend.work / "search-audit.json"))
    write_json(root / (manifest["export_sha256"] + ".json"), manifest)
    return digest(canonical(manifest))


def restore_programs(b, legacy=None):
    """Use a private working copy. Re-export and compare before admitting any RPC."""
    from ghidra.program.flatapi import FlatProgramAPI
    from java.io import File
    from ..validator import verify_export

    work = b.work
    meta = read_json(work / "meta.json")
    if meta['phase'] == 'READY':
        from .live_checkpoint import restore_ready
        require(not legacy, '--legacy-project only applies to frozen sessions')
        return restore_ready(b, meta)
    require(meta["phase"] in ("FROZEN", "REVISING"), "restore requires frozen snapshot")
    draft, ex = (
        read_json(work / name) for name in ("draft-frozen.json", "ghidra-export.json")
    )
    require(
        digest(canonical(draft)) == meta["draft_sha256"]
        and digest(canonical(ex)) == meta["export_sha256"],
        "frozen snapshot changed",
    )
    require(
        sha(meta["source"]) == ex["source_sha256"] == meta["source_sha256"],
        "source changed",
    )
    verify_export(ex)
    b.map_path = work / "load-map.json"
    b.map_sha = sha(b.map_path)
    require(
        str(b.map_path) == ex["load_map_path"]
        and b.map_sha == meta["load_map_sha256"] == ex["load_map_sha256"],
        "map mismatch",
    )
    maps = read_json(b.map_path)
    root = work / "checkpoints"
    files = {}
    if meta.get("checkpoint_sha256"):
        manifest = read_json(root / (meta["export_sha256"] + ".json"))
        require(
            digest(canonical(manifest)) == meta["checkpoint_sha256"]
            and manifest["export_sha256"] == meta["export_sha256"],
            "checkpoint mismatch",
        )
        require(sha(work / "search-audit.json") == manifest["audit_sha256"], "frozen search audit changed")
        files = manifest["programs"]
        require(set(files) == set(ex["modules"]), "checkpoint modules differ")
        require(not legacy, "use the bound checkpoint, not a legacy copy")
    else:
        require(
            legacy and Path(legacy).is_dir(),
            "this older snapshot needs --legacy-project DIR containing the saved *_final projects",
        )
    for name, info in ex["evidence"].items():
        require(
            Path(name).name == name and sha(work / "evidence" / name) == info["sha256"],
            "frozen evidence changed: " + name,
        )
    audit = read_json(work / "search-audit.json")
    for mid, old in ex["modules"].items():
        name = mid + "_final"
        location = b.project_root
        if files:
            gz = root / (files[mid] + ".gzf")
            require(sha(gz) == files[mid], "packed program changed: " + mid)
        else:
            # Never open a stale locked database in place or remove its lock.
            src = Path(legacy)
            shutil.copyfile(src / (name + ".gpr"), location / (name + ".gpr"))
            shutil.copytree(src / (name + ".rep"), location / (name + ".rep"))
        project = b.stack.enter_context(
            b.pg.open_project(location, name, create=bool(files))
        )
        if files:
            project.getProjectData().getRootFolder().createFile(
                "firmware", File(str(gz)), b.monitor
            )
        prog = b.stack.enter_context(b.pg.program_context(project, "/firmware"))
        b.programs[mid] = FlatProgramAPI(prog)
        rec = next(r for r in b.triage["modules"] if r["id"] == mid)
        require(
            rec["path"] == old["binary"] and sha(rec["path"]) == old["sha256"],
            "triage source mismatch",
        )
        b.selected[mid] = dict(
            maps[mid],
            format=rec["analysis"]["format"],
            load_status=old["load_status"],
            base=old["base"],
            regions=[
                dict(r, start=r["va"], size=r["memory_size"])
                for r in maps[mid]["regions"]
            ],
        )
        for a, f in old["functions"].items():
            b.observed_names[mid, a] = set(f["aliases"])
    # Compare independently regenerated functions, types, backing bytes, references,
    # C and ASM hashes, not just the input/map or number of recognized functions.
    b.requested = {(v["module"], v["address"]) for v in ex["evidence"].values()
                   if v.get("inspection") != "inventory"}
    b.restore_inventory = ex.get("inventory_asm_version") == 1
    b.restore_static_data = ex.get("static_data_version") == 1
    if b.restore_inventory:
        b.search_calls = audit["calls"]
    b.verify_restore = True
    with tempfile.TemporaryDirectory(dir=b.project_root) as tmp:
        try:
            b.work = Path(tmp)
            b.evidence = b.work / "evidence"
            b.evidence.mkdir()
            write_json(b.work / "draft.json", {"evidence": list(ex["evidence"])})
            new = b.freeze()
            require(
                new == ex,
                "reconstructed Ghidra export differs; frozen snapshot unchanged",
            )
        finally:
            b.work = work
            b.evidence = work / "evidence"
            b.verify_restore = False
            b.page_cache = None
    b.search_calls = audit["calls"]
    b.active_pass = audit["active_pass"]
    b.requested.update(
        (e["module"], e["opened_address"])
        for e in b.search_calls
        if e.get("opened_address")
    )


def restore_worker(pointer, legacy=None):
    from .backend import GhidraSession, rpc
    from .state import current

    work, meta = current(pointer)
    require(
        meta["phase"] in ("READY", "FROZEN", "REVISING"),
        "restore-worker needs READY, FROZEN or REVISING",
    )
    try:
        status = rpc(work / "session.json", "status")
    except (FileNotFoundError, ConnectionRefusedError, ConnectionResetError):
        pass
    else:
        require(
            status.get("frozen") is (meta['phase'] != 'READY') or meta["phase"] == "REVISING",
            "live worker phase mismatch",
        )
        return dict(status="WORKER_ALREADY_LIVE", phase=meta["phase"])
    if meta['phase'] != 'READY' and not legacy and not meta.get("checkpoint_sha256"):
        rescue = Path(pointer).absolute().parent / "recovery" / meta["export_sha256"]
        if rescue.is_dir():
            legacy = rescue
    with tempfile.TemporaryDirectory(dir=work, prefix="restore-") as tmp:
        stage = Path(tmp)
        worker = GhidraSession(work, read_json(work / "ghidra-config.json"))
        worker.start(restore_dir=stage, legacy=legacy)
        try:
            require(worker.call("status").get("frozen") is (meta['phase'] != 'READY'), "restored phase mismatch")
            # Keep frozen snapshot, archive, budget and verdict untouched.
            (stage / "skeptic-session.json").replace(work / "skeptic-session.json")
            (stage / "session.json").replace(work / "session.json")
        except BaseException:
            worker.__exit__(None, None, None)
            raise
    return dict(
        status="WORKER_RESTORED",
        phase=meta["phase"],
        modules=meta["modules"],
        export_sha256=meta.get("export_sha256"),
    )


def resume_plan(pointer):
    """Decide what the lead should do from recorded evidence, not from chat history."""
    from .state import current
    from ..model import validate_verdict
    from .navigation import navigation
    from .recheck import complete_review, actionable_remarks

    work, meta = current(pointer)
    phase = meta["phase"]
    if phase in ('BLOCKED', 'PUBLISHING', 'DONE'):
        action = {'PUBLISHING': 'finalize', 'DONE': 'validate'}.get(phase, meta.get('next_action'))
        return dict(phase=phase, work=str(work), out=meta['out'], next_action=action,
                    remaining_attempts=meta['remaining_attempts'] if phase == 'BLOCKED' else 0,
                    **{k: meta[k] for k in ('status', 'source_sha256', 'diagnosis', 'explanation', 'coverage')
                       if k in meta})
    # A resumed agent needs the same boundaries as the initial import, even
    # when only some of the members were readable. Leave large inventories on disk.
    scope = {k: meta[k] for k in ('source_sha256', 'explanation', 'modules') if k in meta}
    if 'coverage' in meta:
        scope['coverage'] = {k: meta['coverage'][k] for k in ('encryption', 'code_scope', 'external_payloads')
                             if k in meta['coverage']}
    if phase == 'READY':
        audit = read_json(work/'search-audit.json')
        return dict(phase=phase, next_action='continue_analysis', restore_worker_first=True,
                    active_pass=audit['active_pass'], work=str(work), out=meta['out'], **scope, **navigation(work, meta))
    require(phase in ("FROZEN", "REVISING"), "no active or published session to resume")
    draft, export = [
        read_json(work / name) for name in ("draft-frozen.json", "ghidra-export.json")
    ]
    require(
        digest(canonical(draft)) == meta["draft_sha256"]
        and digest(canonical(export)) == meta["export_sha256"],
        "frozen snapshot changed",
    )
    base = dict(
        phase=phase,
        revision=meta.get("revision_count", 0),
        work=str(work),
        out=meta["out"],
        **scope,
        **navigation(work, meta),
    )
    if phase == "REVISING":
        return dict(base, next_action="continue_revise", restore_worker_first=True)
    path = work / "verdict.json"
    pages = meta.get('review_pages')
    if pages and (not pages.get('verdict_sha256') or not path.is_file()
                  or digest(canonical(read_json(path))) != pages['verdict_sha256']):
        return dict(base, next_action='review_page', reviewed=pages['reviewed'], required=pages['required'],
                    completed_pages=len(pages['receipts']), pages=pages['total'])
    if not path.is_file():
        return dict(base, next_action="new_skeptic", reason="no saved verdict")
    raw = read_json(path)
    if isinstance(raw, dict) and any(
        raw.get(k) != meta[k] for k in ("draft_sha256", "export_sha256")
    ):
        return dict(
            base,
            next_action="new_skeptic",
            reason="saved verdict is not for this snapshot",
        )
    verdict = complete_review(work, meta, draft, export, raw)
    validate_verdict(draft, verdict, export)
    remarks = actionable_remarks(verdict, draft)
    revise = bool(remarks) and base["revision"] < 2
    return dict(
        base,
        next_action="revise" if revise else "finalize",
        restore_worker_first=revise,
        review=str(path),
        reviews=len(verdict["reviews"]),
        actionable=len(remarks),
    )
