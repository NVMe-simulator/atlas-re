import json
import os
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from atlas_re.workflow.backend import GhidraSession
from atlas_re.common import SUBSYSTEMS, canonical, digest, read_json, sha, write_json
from atlas_re.dossier.evidence import normalize_after_freeze
from atlas_re.flow import _actionable_remarks, _archive_revision, check_pass, finalize, freeze, prepare, remap, revise
from atlas_re.ghidra_worker import Backend, select_candidate
from atlas_re.mapping.load_map import arc_vectors, pointer_tables, region
from atlas_re.model import report, validate_verdict
from atlas_re.workflow.recovery import apply_reviews, quarantine, sanitize_other_draft
from atlas_re.dossier.render import render
from atlas_re.workflow.state import current
from atlas_re.triage import Extractor, is_system_member
from atlas_re.validator import validate
from support import elf, export_for, make_verdict, sample, unknown


class V07RegressionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_region_default_unchanged_and_arc_preserves_original_and_low_bank(self):
        self.assertEqual(region(0, 64, 0)["permissions"], "rx")
        data = bytearray(0x40000)
        start = 0x820
        for i in range(8):
            off = start + i * 8
            data[off : off + 4] = bytes.fromhex("2020800f")
            target = 0x80020000 + i * 32
            struct.pack_into("<HH", data, off + 4, (target >> 16) & 0xFFFF, target & 0xFFFF)
        struct.pack_into("<8I", data, 0x25000, *(0x80020000 + i * 64 for i in range(8)))
        for i, low_va in enumerate((0x1000, 0x2400, 0x3800, 0x7D40)):
            at = 0x20820 + i * 16
            data[at : at + 4] = bytes.fromhex("2220800f")
            struct.pack_into("<HH", data, at + 4, (low_va >> 16) & 0xFFFF, low_va & 0xFFFF)
        # Two aligned headers produce a split at 0x20820 matching real firmware banks.
        data[0x10810:0x10820] = b"CODEBANK HEADER "
        data[0x20810:0x20820] = b"CODEBANK HEADER "
        tables = pointer_tables(bytes(data), "little")
        candidates = arc_vectors(bytes(data), "little", tables)
        arcompact = [c for c in candidates if c["language"] == "ARCompact:LE:32:default"]
        self.assertEqual(len(arcompact), 2)
        bases = {c["base"]: c for c in arcompact}
        self.assertIn(0x80000000, bases)
        self.assertIn(0, bases)
        self.assertTrue(all(r["permissions"] == "rx" for r in bases[0x80000000]["regions"]))
        self.assertTrue(all(r["permissions"] == "rx" for r in bases[0]["regions"]))

        # Relocating 0x80000000 -> 0x0 drops the old mapping and must NOT resolve a close tie.
        site = (0x20820, 0x80020000)
        edge = (*site, 0x7D40)
        original = {
            "score": 3.15, "candidate": bases[0x80000000],
            "decoded_sites": [site], "unmapped_flow_edges": [edge],
        }
        relocated = {
            "score": 3.25, "candidate": bases[0],
            "decoded_sites": [site], "decoded_flow_edges": [edge],
        }
        self.assertIsNone(select_candidate([original, relocated]))

        # Strict superset (preserving all regions of original + adding low region and decoding 0x7D40) resolves tie.
        superset_cand = dict(bases[0], regions=[region(0x820, 0x10000, 0), *bases[0x80000000]["regions"]])
        superset = dict(relocated, candidate=superset_cand)
        self.assertIs(select_candidate([original, superset]), superset_cand)

    def test_candidate_tie_requires_same_virtual_call_site_and_target(self):
        high, low = region(0, 0x1000, 0x80000000), region(0, 0x1000, 0)
        baseline = {"isa": "ARC", "language": "ARCompact:LE:32:default", "endian": "little",
                    "base": high["va"], "regions": [high]}
        extended = dict(baseline, base=0, regions=[low, high])
        source = (16, 0x80000010)
        alias = (16, 16)
        target = 32
        original = {"score": 3.15, "candidate": baseline, "decoded_sites": [source],
                    "unmapped_flow_edges": [(*source, target)]}
        winner = {"score": 3.25, "candidate": extended, "decoded_sites": [alias, (target, target)],
                  "decoded_flow_edges": [(*alias, target)]}

        self.assertIsNone(select_candidate([original, winner]))
        different_target = dict(winner, decoded_sites=[source], decoded_flow_edges=[(*source, target + 4)])
        self.assertIsNone(select_candidate([original, different_target]))
        resolved = dict(winner, decoded_sites=[source], decoded_flow_edges=[(*source, target)])
        self.assertIs(select_candidate([original, resolved]), extended)

    def test_zip_skips_system_entries_before_reading_and_extracts_513th(self):
        src = self.root / "update.zip"
        with zipfile.ZipFile(src, "w") as z:
            for i in range(512):
                z.writestr(f"bin/tool_{i:03d}", f"#!/bin/sh\necho {i}\n")
            z.writestr("z_last/ctrl.elf", elf())
        opened = []
        orig_open = zipfile.ZipFile.open

        def spy_open(zf, name, *a, **kw):
            opened.append(name.filename if hasattr(name, "filename") else name)
            return orig_open(zf, name, *a, **kw)

        with patch.object(zipfile.ZipFile, "open", new=spy_open):
            triage = Extractor(self.root / "unpacked", {"max_system_files": 2}).run(src)
        self.assertEqual([m["name"] for m in triage["modules"]], ["z_last/ctrl.elf"])
        self.assertEqual(triage["skipped_system_files"], 510)
        self.assertEqual(len(opened), 3)

    def test_expand_artifact_restores_system_budget_by_predicate(self):
        ext = Extractor(self.root / "unpacked", {"max_system_files": 2})
        ext.add(b"#!/bin/sh\necho hi\n", "scripts/update.sh", depth=1)
        ext.add(elf(), "firmware.elf", depth=1)
        # scripts/update.sh has role=linux_rootfs via shebang, but counted in non_system_count.
        self.assertEqual(ext.records[0]["role"], "linux_rootfs")
        self.assertFalse(ext.records[0]["system_budget"])
        self.assertEqual((ext.system_count, ext.non_system_count), (0, 2))
        restored_sys = sum(1 for r in ext.records if r.get("system_budget", is_system_member(r["name"], r.get("depth", 0))))
        self.assertEqual((restored_sys, len(ext.records) - restored_sys), (0, 2))

    def test_legacy_and_per_section_other_md_validation(self):
        binary = self.root / "fixture.elf"
        binary.write_bytes(elf())
        ex = export_for(self.root, binary)
        triage = Extractor(self.root / "unpacked", {}).run(binary)
        reports = {s: unknown() for s in SUBSYSTEMS}
        reports["gc"] = sample()
        out = self.root / "device"
        render(out, binary, triage, reports, ex, self.root / "evidence")
        (out / "other.md").unlink()
        self.assertTrue(validate(out, ex)["ok"])

        # Finding 2 marked verified without proofs must fail standalone validate() even if finding 1 has proofs.
        (out / "other.md").write_text(
            "**Статус:** verified — test.\n\n"
            "## F1 (`f1`)\n\n"
            "**Категория:** optimization | **Статус:** verified\n\n"
            "**Почему нестандартно:** test\n\n"
            "### Суть\n\n- A.\n- B.\n\n"
            "### Логика\n\n```c\nreturn 1;\n```\n\n"
            "### Пруфы\n\n| Что | Адрес + функция | Пруф |\n|---|---|---|\n"
            "| ok | `m000:0x1000` `get_one` | [m000_fn_1000.c](evidence/m000_fn_1000.c), [m000_fn_1000.asm#L2-L3](evidence/m000_fn_1000.asm#L2-L3) |\n\n"
            "## F2 (`f2`)\n\n"
            "**Категория:** optimization | **Статус:** verified\n\n"
            "**Почему нестандартно:** test\n\n"
            "### Суть\n\n- A.\n- B.\n\n"
            "### Логика\n\n```c\nreturn 2;\n```\n\n"
            "### Пруфы\n\n| Что | Адрес + функция | Пруф |\n|---|---|---|\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "unsupported finding"):
            validate(out, ex)

        # Second verified section with inline link to first ASM but NO proof row must also fail.
        (out / "other.md").write_text((out / "other.md").read_text(encoding="utf-8") + "| x | [m000_fn_1000.asm#L2](evidence/m000_fn_1000.asm#L2) |\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "needs module:address|unsupported finding"):
            validate(out, ex)

    def test_instruction_proof_cannot_cite_only_asm_metadata(self):
        binary = self.root / "fixture.elf"
        binary.write_bytes(elf())
        ex = export_for(self.root, binary)
        reports = {s: unknown() for s in SUBSYSTEMS}
        proof = dict(sample()["proofs"][0], evidence=["m000_fn_1000.asm#L1-L1"])
        reports["other"] = {
            "status": "verified", "scope": "Синтетическая функция.", "constants": [],
            "structs": [], "unknowns": [], "findings": [{
                "id": "fixture", "title": "Возврат единицы", "category": "optimization",
                "status": "verified", "why_nonobvious": "Путь возврата.",
                "summary": ["Возвращает единицу.", "Не меняет память."],
                "logic": "return 1;", "proofs": [proof],
            }],
        }
        out = self.root / "device"
        render(out, binary, {"artifacts": []}, reports, ex, self.root / "evidence")
        with self.assertRaisesRegex(ValueError, "ASM anchor must include an instruction"):
            validate(out, ex)

    def test_other_full_per_id_isolation_and_downgrade(self):
        binary = self.root / "fixture.elf"
        binary.write_bytes(elf())
        ex = export_for(self.root, binary)
        triage = Extractor(self.root / "unpacked", {}).run(binary)
        good_f = {
            "id": "fast_return",
            "title": "Быстрый возврат",
            "category": "optimization",
            "status": "verified",
            "why_nonobvious": "Упрощённый обход.",
            "summary": ["Возвращает 1.", "Не меняет память."],
            "logic": "unsigned fast_one(void) { return 1; }",
            "proofs": [{
                "claim": "Возврат 1",
                "module": "m000",
                "address": "0x1000",
                "function": "get_one",
                "evidence": ["m000_fn_1000.c", "m000_fn_1000.asm#L2-L3"],
            }],
        }
        # 1. Draft-stage bad category in one finding must preserve valid sibling finding.
        raw_other = {
            "status": "verified",
            "scope": "Проверка изоляции.",
            "findings": [good_f, dict(good_f, id="bad_cat", category="invalid_cat")],
            "constants": [],
            "structs": [],
            "unknowns": [],
        }
        cleaned = sanitize_other_draft(raw_other, self.root)
        self.assertEqual([f["id"] for f in cleaned["findings"]], ["fast_return"])

        # 2. Skeptic review-stage bad evidence ref on one finding must preserve valid sibling finding.
        f2 = dict(good_f, id="second_good")
        reports = {s: unknown() for s in SUBSYSTEMS}
        reports["other"] = report("other", {
            "status": "verified",
            "scope": "Проверка изоляции вердикта.",
            "findings": [good_f, f2],
            "constants": [],
            "structs": [],
            "unknowns": [],
        })
        verdict = make_verdict(reports, ex)
        for rev in verdict["reviews"]:
            if rev["id"] == "other.finding.second_good":
                rev["evidence"] = ["m000_fn_dead.asm#L1"]
        accepted = apply_reviews(reports, verdict, ex, self.root)
        self.assertEqual([f["id"] for f in accepted["other"]["findings"]], ["fast_return"])
        self.assertEqual(accepted["other"]["status"], "verified")

        # 3. Map load_status != header_defined downgrades verified finding AND aggregate other.status.
        reports2 = {s: unknown() for s in SUBSYSTEMS}
        reports2["other"] = report("other", {
            "status": "verified",
            "scope": "Проверка понижения.",
            "findings": [good_f],
            "constants": [],
            "structs": [],
            "unknowns": [],
        })
        ex_inferred = dict(ex)
        ex_inferred["modules"] = {"m000": dict(ex["modules"]["m000"], load_status="inferred")}
        verdict2 = make_verdict(reports2, ex_inferred)
        state = self.root / ".atlas-re/current"
        out = self.root / "out"
        work = self.root / ".atlas-re/runs/run-1/attempt-1"
        write_json(state, {"work": "runs/run-1/attempt-1"})
        write_json(work / "triage.json", triage)
        write_json(work / "draft-frozen.json", reports2)
        write_json(work / "ghidra-export.json", ex_inferred)
        (work / "evidence").mkdir(parents=True, exist_ok=True)
        for name in ("m000_fn_1000.c", "m000_fn_1000.asm"):
            (work / "evidence" / name).write_text((self.root / "evidence" / name).read_text())
        write_json(work / "meta.json", {
            "phase": "FROZEN", "status": "FROZEN", "origin": str(binary), "out": str(out),
            "source": str(binary), "source_sha256": digest(binary.read_bytes()),
            "draft_sha256": digest(canonical(reports2)), "export_sha256": digest(canonical(ex_inferred)),
            "model": None, "controller": None,
        })
        verdict2_path = work / "verdict2.json"
        write_json(verdict2_path, verdict2)
        finalize(state, out, verdict2_path)
        acc2 = read_json(work / "accepted.json")
        self.assertEqual(acc2["other"]["findings"][0]["status"], "inferred")
        self.assertEqual(acc2["other"]["status"], "inferred")

        # Bad quarantine id must never traverse directories.
        quarantine("../evil/name", {}, "err", self.root, "draft")
        self.assertTrue((self.root / "quarantine/draft_evil_name.json").is_file())

    def test_remap_rejects_partial_modules_and_preserves_other_overrides(self):
        state = self.root / ".atlas-re/current"
        out = self.root / "device"
        raw0 = self.root / "raw0.bin"
        raw0.write_bytes(b"\x00" * 128)
        raw1 = self.root / "raw1.bin"
        raw1.write_bytes(elf())
        old_work = self.root / ".atlas-re/runs/run-1/attempt-1"
        write_json(state, {"work": "runs/run-1/attempt-1"})
        write_json(old_work / "extracted.json", [
            {"id": "m000", "name": "raw0.bin", "path": str(raw0), "sha256": digest(raw0.read_bytes()),
             "size": 128, "analysis": {"format": "raw"}},
            {"id": "m001", "name": "raw1.elf", "path": str(raw1), "sha256": digest(raw1.read_bytes()),
             "size": raw1.stat().st_size, "analysis": {"format": "elf"}},
        ])
        write_json(old_work / "meta.json", {
            "phase": "READY", "status": "READY", "origin": str(raw0), "out": str(out),
            "source": str(raw0), "source_sha256": digest(raw0.read_bytes()),
            "model": None, "controller": None,
            "options": {"module_overrides": {"m001": {"isa": "arm", "base": 4096, "endian": "little"}}},
            "modules": ["m000", "m001"],
        })
        hyp = json.dumps({
            "language": "ARM:LE:32:v7",
            "regions": [{"file_offset": 0, "file_size": 128, "va": 0, "memory_size": 128, "permissions": "rx", "kind": "code"}],
            "entry_points": [0],
            "isa_mode": "default",
        })
        partial_work = self.root / ".atlas-re/runs/run-1/attempt-2"
        partial_res = {"status": "READY", "work": str(partial_work), "out": str(out), "modules": ["m001"]}
        with patch("atlas_re.flow.prepare", return_value=partial_res), patch("atlas_re.flow.rpc") as mock_rpc:
            res = remap(state, "m000", hyp)
            self.assertEqual(res["status"], "REMAP_REJECTED")
            self.assertIn("m000", res["reason"])
            mock_rpc.assert_called_once_with(partial_work / "session.json", "shutdown")
            kept_work, _ = current(state)
            self.assertEqual(kept_work, old_work.resolve())

    def test_real_remap_preserves_other_module_override_and_cleans_on_pointer_fail(self):
        src = self.root / "bundle.zip"
        with zipfile.ZipFile(src, "w") as z:
            z.writestr("a.bin", b"\x00" * 128)
            z.writestr("b.bin", elf()[:64] + b"\x00" * 64)
        state = self.root / ".atlas-re/current"
        out = self.root / "device"

        def fake_start(worker):
            triage = read_json(worker.work / "triage.json")
            worker.session = {"modules": [m["id"] for m in triage["modules"]], "bounded_passes": True}
            write_json(worker.work / "session.json", worker.session)
            return worker

        with patch.dict(os.environ, ATLAS_NATIVE="1"), \
             patch.object(GhidraSession, "start", autospec=True, side_effect=fake_start), \
             patch("atlas_re.flow.rpc") as mock_rpc:
            ready = prepare(str(src), str(out), state, {
                "module_overrides": {
                    "m001": {"isa": "arm", "base": 0x1000, "endian": "little"},
                    "m002": {"isa": "arm", "base": 0x2000, "endian": "little"},
                }
            })
            self.assertEqual(ready["modules"], ["m001", "m002"])
            old_work = Path(ready["work"])
            # A legacy workspace persisted the numeric ceiling separately from prepare options.
            old_meta = read_json(old_work / "meta.json")
            old_meta["function_budget"] = 24
            write_json(old_work / "meta.json", old_meta)
            hyp = json.dumps({
                "language": "ARM:LE:32:v7",
                "regions": [{"file_offset": 0, "file_size": 128, "va": 0x4000, "memory_size": 128, "permissions": "rx", "kind": "code"}],
                "entry_points": [0x4000],
                "isa_mode": "default",
            })
            remapped = remap(state, "m001", hyp)
            self.assertEqual(remapped["status"], "READY")
            self.assertTrue(remapped["reinventorize"])
            self.assertEqual(remapped["modules"], ["m001", "m002"])
            self.assertEqual(remapped["function_budget"], 24)
            self.assertEqual(remapped["session_clock"]["started_at_utc"], ready["session_clock"]["started_at_utc"])
            self.assertEqual(remapped["session_clock"]["deadline_utc"], ready["session_clock"]["deadline_utc"])
            new_meta = read_json(Path(remapped["work"]) / "meta.json")
            self.assertIn("m002", new_meta["options"]["module_overrides"])
            self.assertNotIn("m001", new_meta["options"]["module_overrides"])
            mock_rpc.assert_called_once_with(old_work / "session.json", "shutdown")

            # Pointer write failure during second remap keeps old pointer AND shuts down new worker.
            mock_rpc.reset_mock()
            orig_write = write_json
            with patch("atlas_re.flow.write_json", side_effect=lambda p, v: (_ for _ in ()).throw(OSError("ptr fail")) if Path(p) == state.absolute() else orig_write(p, v)):
                with self.assertRaises(OSError):
                    remap(state, "m001", hyp)
            self.assertEqual(current(state)[0], Path(remapped["work"]).resolve())
            self.assertEqual(mock_rpc.call_count, 1)
            self.assertEqual(mock_rpc.call_args[0][1], "shutdown")

    def test_revise_validation_recovery_and_versioned_snapshots(self):
        binary = self.root / "fixture.elf"
        binary.write_bytes(elf())
        state = self.root / ".atlas-re/current"
        out = self.root / "device"

        def fake_start(worker):
            worker.session = {"modules": ["m000"]}
            for name in ("session.json", "skeptic-session.json"):
                write_json(worker.work / name, worker.session)
            return worker

        def fake_rpc(session, method):
            work = session.parent
            if method == "unfreeze":
                return {"frozen": False}
            if method == "shutdown":
                return {}
            triage = read_json(work / "triage.json")
            ex = export_for(work, triage["modules"][0]["path"], "m000")
            ex["source_sha256"] = triage["artifacts"][0]["sha256"]
            write_json(work / "ghidra-export.json", ex)
            return ex

        with patch.dict(os.environ, ATLAS_NATIVE="1"), \
             patch.object(GhidraSession, "start", autospec=True, side_effect=fake_start), \
             patch("atlas_re.flow.rpc", side_effect=fake_rpc):
            ready = prepare(str(binary), str(out), state, {})
            work = Path(ready["work"])
            draft = {k: unknown() for k in SUBSYSTEMS}
            draft["gc"] = sample()
            write_json(work / "draft.json", draft)
            freeze(state)
            meta1 = read_json(work / "meta.json")

            # Empty reviews must be rejected BEFORE calling unfreeze.
            bad_verdict = {"draft_sha256": meta1["draft_sha256"], "export_sha256": meta1["export_sha256"], "reviews": []}
            bad_path = work / "bad_verdict.json"
            write_json(bad_path, bad_verdict)
            with self.assertRaisesRegex(ValueError, "reviews"):
                revise(state, bad_path)
            self.assertEqual(current(state)[1]["phase"], "FROZEN")

            # Non-list evidence '{}' in not_found verdict must fail validate_verdict.
            v_bad_ev = make_verdict(read_json(work / "draft-frozen.json"), read_json(work / "ghidra-export.json"))
            v_bad_ev["reviews"][0]["evidence"] = {}
            with self.assertRaisesRegex(ValueError, "evidence must be a list"):
                validate_verdict(read_json(work / "draft-frozen.json"), v_bad_ev, read_json(work / "ghidra-export.json"))

            verdict1 = make_verdict(read_json(work / "draft-frozen.json"), read_json(work / "ghidra-export.json"))
            for r in verdict1["reviews"]:
                if r["id"] == "gc":
                    r["status"] = "hypothesis"
                    r["dataflow_checked"] = False
                    r["reason"] = "loop reloads variable"
            v1_path = work / "verdict1.json"
            write_json(v1_path, verdict1)

            # Simulate write_json failure on meta.json -> phase stays FROZEN, unfreeze NOT called.
            orig_write = write_json
            with patch("atlas_re.flow.write_json", side_effect=lambda p, v: (_ for _ in ()).throw(OSError("disk full")) if Path(p).name == "meta.json" else orig_write(p, v)):
                with self.assertRaises(OSError):
                    revise(state, v1_path)
            self.assertEqual(current(state)[1]["phase"], "FROZEN")

            rev = revise(state, v1_path)
            self.assertEqual(rev["status"], "READY")
            notes = read_json(rev["revision_notes"])
            # Only actionable gc remark is present (not_found subsystems are filtered out).
            self.assertEqual([r["id"] for r in notes["remarks"]], ["gc"])
            self.assertTrue((work / "revisions/r0/draft-frozen.json").is_file())
            self.assertTrue((work / "revisions/r0/verdict.json").is_file())
            r0_bundle = read_json(work / "revisions/r0/skeptic_bundle.json")
            self.assertEqual(r0_bundle["draft"], str(work / "revisions/r0/draft-frozen.json"))

            # Simulate RPC timeout during unfreeze on second revise, keeping REVISING until resumed.
            draft["gc"]["logic"] = "unsigned get_one(void) { return 1; /* v2 */ }"
            write_json(work / "draft.json", draft)
            freeze(state)
            v1b = make_verdict(read_json(work / "draft-frozen.json"), read_json(work / "ghidra-export.json"))
            v1b_path = work / "v1b.json"
            write_json(v1b_path, v1b)
            # Incomplete r1 dir must be rebuilt cleanly on retry.
            (work / "revisions/r1/ghidra-export.json").unlink()
            with patch("atlas_re.flow.rpc", side_effect=TimeoutError("lost reply")):
                with self.assertRaises(TimeoutError):
                    revise(state, v1b_path)
            self.assertEqual(current(state)[1]["phase"], "REVISING")
            resumed = revise(state, v1b_path)
            self.assertEqual(resumed["status"], "READY")
            self.assertTrue((work / "revisions/r1/ghidra-export.json").is_file())

            draft["gc"]["logic"] = "unsigned get_one(void) { return 1; /* fixed */ }"
            write_json(work / "draft.json", draft)
            freeze(state)
            meta2 = read_json(work / "meta.json")
            self.assertNotEqual(meta1["draft_sha256"], meta2["draft_sha256"])
            self.assertTrue((work / "revisions/r1/draft-frozen.json").is_file())
            self.assertEqual(digest(canonical(read_json(work / "revisions/r0/draft-frozen.json"))), meta1["draft_sha256"])

            verdict2 = make_verdict(read_json(work / "draft-frozen.json"), read_json(work / "ghidra-export.json"))
            v2_path = work / "verdict2.json"
            write_json(v2_path, verdict2)
            done = finalize(state, out, v2_path)
            self.assertTrue(done["validation"]["ok"])
            self.assertTrue((work / "revisions/r2/verdict.json").is_file())

    def test_revision_archive_recovers_corruption_and_checks_identity(self):
        binary = self.root / "fixture.elf"
        binary.write_bytes(elf())
        work = self.root / "work"
        work.mkdir()
        ex = export_for(work, binary)
        reports = {s: unknown() for s in SUBSYSTEMS}
        write_json(work / "draft-frozen.json", reports)
        revision = _archive_revision(work, 0, reports, ex)
        archived_asm = revision / "evidence/m000_fn_1000.asm"

        archived_asm.write_text("damaged\n")
        _archive_revision(work, 0, reports, ex)
        self.assertEqual(sha(archived_asm), ex["evidence"][archived_asm.name]["sha256"])

        (revision / "ghidra-export.json").write_text("{")
        _archive_revision(work, 0, reports, ex)
        self.assertEqual(read_json(revision / "ghidra-export.json"), ex)

        stale_verdict = make_verdict(reports, ex)
        reports["gc"]["scope"] = "Уточнённая область проверки."
        write_json(work / "draft-frozen.json", reports)
        with self.assertRaisesRegex(ValueError, "verdict does not match archived snapshot"):
            _archive_revision(work, 0, reports, ex, stale_verdict)
        verdict = make_verdict(reports, ex)
        _archive_revision(work, 0, reports, ex, verdict)
        self.assertEqual(read_json(revision / "draft-frozen.json"), reports)
        self.assertEqual(read_json(revision / "verdict.json"), verdict)

    def test_finalize_quarantines_malformed_review_evidence(self):
        binary = self.root / "fixture.elf"
        binary.write_bytes(elf())
        state = self.root / "current"
        work = self.root / "runs/attempt"
        out = self.root / "device"
        write_json(state, {"work": "runs/attempt"})
        work.mkdir(parents=True)
        ex = export_for(work, binary)
        reports = {s: unknown() for s in SUBSYSTEMS}
        reports["gc"] = sample()
        verdict = make_verdict(reports, ex)
        review_entry = next(item for item in verdict["reviews"] if item["id"] == "ftl_mapping")
        review_entry["evidence"] = {}
        verdict_path = work / "verdict.json"
        write_json(verdict_path, verdict)
        write_json(work / "draft-frozen.json", reports)
        write_json(work / "triage.json", {"artifacts": [], "opaque": [], "modules": ["m000"]})
        write_json(work / "meta.json", {
            "phase": "FROZEN", "status": "FROZEN", "source": str(binary), "out": str(out),
            "source_sha256": sha(binary), "draft_sha256": verdict["draft_sha256"],
            "export_sha256": verdict["export_sha256"],
        })

        self.assertTrue(finalize(state, out, verdict_path)["validation"]["ok"])
        accepted = read_json(work / "accepted.json")
        self.assertEqual(accepted["gc"]["status"], "verified")
        self.assertEqual(accepted["ftl_mapping"]["status"], "hypothesis")
        error = read_json(work / "quarantine/skeptic_ftl_mapping.json")["error"]
        self.assertEqual(error, "evidence must be a list")

    def test_create_function_rejects_non_executable_block(self):
        b = object.__new__(Backend)
        b.frozen = False
        block = MagicMock()
        block.isInitialized.return_value = True
        block.isExecute.return_value = False
        program = MagicMock()
        program.getLanguage().getProcessor.return_value = "ARM"
        program.getMemory().getBlock.return_value = block
        api = MagicMock()
        api.getCurrentProgram.return_value = program
        b.programs = {"m000": api}
        with self.assertRaisesRegex(ValueError, "mapped executable"):
            b.create_function("m000", "0x2000")
        block.setExecute.assert_not_called()

    def test_search_bytes_pages_past_old_cap(self):
        b = object.__new__(Backend)
        b.frozen = False
        block = MagicMock()
        block.isInitialized.return_value = True
        block.getStart().getOffset.return_value = 0x1000
        block.getSize.return_value = 5000
        block.getName.return_value = "ram"
        program = MagicMock()
        program.getMemory().getBlocks.return_value = [block]
        api = MagicMock()
        api.getCurrentProgram.return_value = program
        api.getBytes.return_value = b"A" * 5000
        b.programs = {"m000": api}
        res = b.search_bytes("m000", "A", offset=0, limit=10)
        self.assertFalse(res["truncated"])
        self.assertEqual(res["total"], 5000)
        page = b.search_bytes("m000", "A", offset=4999, limit=10)
        self.assertEqual(page["matches"], [dict(block="ram", address=hex(0x1000 + 4999))])
        self.assertFalse(page["more"])

    def test_search_scalars_filters_and_paginates_after_256_entries(self):
        class Scalar:
            def getUnsignedValue(self):
                return 6

            getSignedValue = getUnsignedValue

        instructions = {}
        functions = {}
        for i in range(302):
            address = 0x1000 + 4 * i
            fn = 0x1000 if i < 300 else address
            ins = MagicMock()
            ins.getAddress.return_value = SimpleNamespace(getOffset=lambda a=address: a)
            ins.getNumOperands.return_value = 1
            ins.getOpObjects.return_value = [Scalar()]
            ins.getFlowType().isConditional.return_value = i >= 300
            ins.getFlowType().isJump.return_value = i >= 300
            ins.getMnemonicString.return_value = 'breq' if i >= 300 else 'mov'
            instructions[address] = ins
            functions[fn] = SimpleNamespace(getName=lambda a=fn: f'fn_{a:x}',
                                            getEntryPoint=lambda a=fn: SimpleNamespace(getOffset=lambda: a))
        program = MagicMock()
        program.getListing().getInstructions.return_value = list(instructions.values())
        program.getListing().getInstructionAt.side_effect = instructions.__getitem__
        program.getFunctionManager().getFunctionAt.side_effect = functions.__getitem__
        program.getFunctionManager().getFunctionContaining.side_effect = (
            lambda addr: functions.get(addr.getOffset(), functions[0x1000])
        )
        b = object.__new__(Backend)
        b.programs = {'m000': SimpleNamespace(getCurrentProgram=lambda: program, toAddr=lambda s: int(s, 0))}
        modules = {'ghidra.program.model.scalar': SimpleNamespace(Scalar=Scalar),
                   'ghidra.program.model.address': SimpleNamespace(Address=type('Address', (), {}))}
        with patch.dict('sys.modules', modules):
            first = b.search_scalars('m000', '0x6', compare_only=True, limit=1)
            next_page = b.search_scalars('m000', '6', compare_only=True, offset=1, limit=1)
            flat = b.search_scalars('m000', '6', group_by_function=False, offset=300, limit=2)
        self.assertEqual((first['all_total'], first['page_total'], first['returned']), (302, 2, 1))
        self.assertEqual(first['groups'][0]['function_address'], first['matches'][0]['address'])
        self.assertEqual(next_page['matches'][0]['address'], '0x14b4')
        self.assertTrue(first['more'])
        self.assertFalse(next_page['more'])
        self.assertEqual(len(flat['groups']), 0)
        self.assertTrue(all(match['is_compare'] for match in flat['matches']))

    def test_search_strings_cross_chunk_and_bank_paging(self):
        b = object.__new__(Backend)
        b.raw_string_cache = {}
        b.index = lambda module: {'strings': []}
        start = 0x80000000
        pos = 1024 * 1024 - 2
        data = bytes(pos) + b'SM2258AA\0'
        b.selected = {'m000': {'regions': [dict(start=start, file_offset=32, file_size=len(data))]}}
        program = MagicMock()
        block = MagicMock()
        block.getStart().getOffset.return_value = start
        block.getStart().add.side_effect = lambda pos: start + pos
        block.getSize.return_value = len(data)
        block.isInitialized.return_value = True
        program.getMemory().getBlocks.return_value = [block]
        program.getMemory().getBlock.return_value = None
        program.getReferenceManager().getReferenceCountTo.return_value = 2
        ins = MagicMock()
        ins.getAddress().getOffset.return_value = start
        refs = [MagicMock() for _ in range(33)]
        for i, ref in enumerate(refs):
            ref.getReferenceType().isFlow.return_value = False
            ref.getToAddress().getOffset.return_value = 0x50000200 + i * 0x10000
        ins.getReferencesFrom.return_value = refs
        program.getListing().getInstructions.return_value = [ins]
        function = program.getFunctionManager().getFunctionContaining.return_value
        function.getEntryPoint().getOffset.return_value = start
        function.getName.return_value = 'fixture'
        b.programs = {'m000': SimpleNamespace(
            getCurrentProgram=lambda: program, toAddr=lambda s: int(s, 0),
            getBytes=lambda addr, size: data[addr - start:addr - start + size]
        )}
        matches = b.search_strings('m000', 'sm2258')['matches']
        self.assertEqual(matches, [dict(address=hex(start + pos), file_offset=pos + 32, text='SM2258AA',
                                       defined=False, xref_count=2)])
        self.assertTrue(b.unmapped_targets('m000')['banks_more'])
        page = b.unmapped_targets('m000', bank_offset=32)
        self.assertFalse(page['banks_more'])
        self.assertEqual([(bank['bank'], bank['kind']) for bank in page['banks']], [('0x50200000', 'unknown')])
        self.assertEqual(page['banks'][0]['top_callers'][0]['name'], 'fixture')

    def test_refinement_requires_work_and_preserves_limited_summary(self):
        binary = self.root / 'fixture.elf'
        binary.write_bytes(elf())
        state = self.root / '.atlas-re/current'

        def fake_start(worker):
            worker.session = {'modules': ['m000']}
            return worker

        with patch.object(GhidraSession, 'start', autospec=True, side_effect=fake_start):
            work = Path(prepare(str(binary), str(self.root / 'device'), state, {})['work'])
        hypothesis = dict(unknown(), status='hypothesis', summary=['Первый путь.', 'Второй путь.', 'Есть неопределённость.'])
        draft = {name: hypothesis for name in SUBSYSTEMS}
        draft['host_and_cache'] = dict(unknown(), summary=['Просмотрена часть совпадений.'])
        write_json(work / 'draft.json', draft)
        write_json(work / 'inventory.json', {'subsystems': {'host_and_cache': [{'module': 'm000', 'address': '0x2000'}]}})
        page = dict(method='search_scalars', module='m000', query='0x6', offset=0, returned=8,
                    page_total=844, **{'pass': 'host_and_cache'}, params={'value': '0x6'})
        audit = dict(function_counts={'m000': 1200}, calls=[page])
        write_json(work / 'search-audit.json', audit)

        self.assertEqual(check_pass(state, 'host_and_cache')['status'], 'REFINEMENT_REQUIRED')
        self.assertEqual(freeze(state)['status'], 'REFINEMENT_REQUIRED')
        self.assertEqual(current(state)[1]['phase'], 'READY')
        audit['calls'].append(dict(page))
        write_json(work / 'search-audit.json', audit)
        self.assertEqual(check_pass(state, 'host_and_cache')['status'], 'REFINEMENT_REQUIRED')
        audit['calls'].append(dict(page, offset=8, params={'value': '0x6', 'offset': 8}))
        write_json(work / 'search-audit.json', audit)
        self.assertEqual(check_pass(state, 'host_and_cache')['status'], 'REFINEMENT_REQUIRED')

        export = export_for(work, binary)
        with patch('atlas_re.flow.rpc', return_value=export):
            snapshot = freeze(state, allow_limited=True)
        self.assertEqual(snapshot['status'], 'FROZEN')
        frozen = read_json(snapshot['draft'])
        host = frozen['host_and_cache']
        self.assertEqual(host['status'], 'not_found')
        self.assertTrue(any('Поиск ограничен' in note for note in host['unknowns']))
        out = self.root / 'rendered'
        render(out, binary, read_json(work / 'triage.json'), frozen, export, work / 'evidence')
        self.assertIn('Просмотрена часть совпадений.', (out / 'subsystems/host_and_cache.md').read_text())

    def test_pagination_covers_results_without_excusing_hard_truncation(self):
        from atlas_re.workflow.audit import evaluate_search_depth

        opening = dict(method='function', module='m000', opened_address='0x1000', **{'pass': 'gc'})
        reference = dict(opening, method='xrefs', opened_address=None)
        page = dict(reference, method='search_bytes', offset=0, page_total=9, returned=5, query='0102')
        last_page = dict(page, offset=5, returned=4)
        audit = dict(function_counts={'m000': 100}, calls=[opening, reference, last_page, page])
        draft = {'gc': unknown()}
        self.assertEqual(evaluate_search_depth(draft, audit, {}), {})
        audit['calls'][-1]['capped'] = True
        self.assertIn('truncated_search', evaluate_search_depth(draft, audit, {})['gc']['reasons'])

    def test_companion_c_and_explicit_finding_transfer(self):
        binary = self.root / 'fixture.elf'
        binary.write_bytes(elf())
        export = export_for(self.root, binary)
        c_meta = export['evidence']['m000_fn_1000.c']
        draft = {'gc': sample()}
        asm = 'm000_fn_1000.asm#L2-L3'
        draft['gc']['proofs'][0]['evidence'] = [asm]
        for success in (True, False):
            c_meta['decompiled'] = success
            result = normalize_after_freeze(draft, export)
            self.assertEqual(result['gc']['proofs'][0]['evidence'],
                             ['m000_fn_1000.c', asm] if success else [asm])
        finding = dict(id='fixture', status='hypothesis', proofs=[])
        draft['other'] = dict(findings=[finding], constants=[], structs=[])
        verdict = make_verdict(draft, export)
        verdict['reviews'][-1].update(status='reject', target_subsystem='gc', evidence=[asm])
        validate_verdict(draft, verdict, export)
        self.assertEqual(_actionable_remarks(verdict, draft)[0]['target_subsystem'], 'gc')

    def test_artifact_pages_preserve_utf8_split_at_byte_limit(self):
        from atlas_re.mcp_bridge import artifact

        payload = '"' + 'a' * 15998 + 'Я"'
        (self.root / 'draft-frozen.json').write_text(payload, encoding='utf-8')
        metadata = {'draft_sha256': digest(canonical(json.loads(payload)))}
        first = artifact(self.root, metadata, 'draft-frozen.json')
        last = artifact(self.root, metadata, 'draft-frozen.json', first['next'])
        self.assertEqual(first['text'] + last['text'], payload)
        self.assertIsNone(last['next'])
        (self.root / 'draft-frozen.json').write_text('"different"')
        with self.assertRaisesRegex(ValueError, 'hash mismatch'):
            artifact(self.root, metadata, 'draft-frozen.json')
