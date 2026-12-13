import gzip
import io
import struct
import tarfile
import tempfile
import unittest
from pathlib import Path

from atlas_re.common import write_json, sha
from atlas_re.mapping.load_map import normalize, pointer_tables, region
from atlas_re.mcp_bridge import Bridge
from atlas_re.triage import Extractor, raw_candidates
from atlas_re.validator import verify_export
from support import elf


def cpio(files):
    archive = bytearray()
    for name, body in [*files, ("TRAILER!!!", b"")]:
        name = name.encode() + b"\0"
        fields = [1, 0o100644, 0, 0, 1, 0, len(body), 0, 0, 0, 0, len(name), 0]
        archive.extend(b"070701" + "".join(f"{v:08x}" for v in fields).encode() + name)
        archive.extend(bytes(-len(archive) % 4) + body)
        archive.extend(bytes(-len(archive) % 4))
    return bytes(archive)


class LoaderTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_tar_gzip_cpio_roles_and_paths(self):
        host = bytearray(elf())
        host[18:20] = b"\x3e\0"
        packed = gzip.compress(
            cpio(
                [
                    ("bin/tool", elf() + b"1"),
                    ("opt/update", bytes(host)),
                    ("../escape", b"danger"),
                    ("opt/firmware/control", elf()),
                ]
            )
        )
        src = self.root / "archive"
        with tarfile.open(src, "w") as archive:
            header = tarfile.TarInfo("payload.gz")
            header.size = len(packed)
            archive.addfile(header, io.BytesIO(packed))
        result = Extractor(self.root / "unpacked", {}).run(src)
        self.assertEqual(
            [r["name"] for r in result["modules"]], ["opt/firmware/control"]
        )
        roles = {r["name"]: r["role"] for r in result["artifacts"]}
        self.assertEqual(roles["bin/tool"], "linux_rootfs")
        self.assertEqual(roles["opt/update"], "host_program")
        self.assertNotIn("../escape", roles)

    def test_shifted_vectors_and_deep_tables(self):
        data = bytearray(170000)
        start = 716
        data[start : start + 32] = bytes.fromhex("2020800f00004000") * 4
        targets = [0x40000000 + 512 * i for i in range(1, 9)]
        struct.pack_into("<8I", data, 140004, *targets)
        self.assertIn(140004, [r["offset"] for r in pointer_tables(data, "little")])
        found = raw_candidates(bytes(data))
        self.assertEqual(
            {c["language"].split(":")[0] for c in found},
            {"ARCompact", "ARCv2", "ARC32"},
        )
        self.assertTrue(all(c["regions"][0]["file_offset"] == start for c in found))
        self.assertEqual((found[0]["base"] - start) % 4096, 4096 - start)

    def test_arbitrary_regions_bss_modes_and_overlap(self):
        a, b = region(13, 13, 0x1003), region(27, 8, 0x2006)
        b.update(memory_size=19, permissions="rw")
        c = dict(
            language="ARM:LE:32:v7",
            regions=[a, b],
            entry_points=[0x1004, 0x1008],
            isa_mode="thumb",
        )
        self.assertTrue(normalize(c, 64)["thumb"])
        with self.assertRaises(ValueError):
            normalize(dict(c, entry_points=[0x2006]), 64)
        with self.assertRaises(ValueError):
            normalize(dict(c, regions=[a, dict(b, va=0x1004)]), 64)

    def test_independent_translations_without_vectors(self):
        data = bytearray(4096)
        for start, va, offsets, table in [
            (100, 0x51000018, [0, 68, 124, 208], 2000),
            (622, 0x30004A82, [0, 100, 212, 296], 2100),
        ]:
            # ARM prologues are word-aligned in file and VA for this fixture.
            start &= ~3
            va &= ~3
            for off in offsets:
                struct.pack_into("<I", data, start + off, 0xE92D4010)
            struct.pack_into("<4I", data, table, *(va + off for off in offsets))
        candidate = next(
            c for c in raw_candidates(bytes(data)) if "translations" in c["reason"]
        )
        self.assertEqual(
            [(r["file_offset"], r["va"]) for r in candidate["regions"]],
            [(100, 0x51000018), (620, 0x30004A80)],
        )

    def test_map_identity(self):
        path = self.root / "load-map.json"
        write_json(path, {})
        ex = dict(
            schema_version=2,
            load_map_path=str(path),
            load_map_sha256=sha(path),
            modules={},
        )
        self.assertTrue(verify_export(ex))
        write_json(path, {"changed": True})
        with self.assertRaisesRegex(ValueError, "map changed"):
            verify_export(ex)

    def test_loader_role_and_phases(self):
        state = self.root / "current"
        w = self.root / "runs" / "attempt"
        write_json(state, {"work": "runs/attempt"})
        write_json(w / "extracted.json", [])
        loader = Bridge(state, False, True)
        for phase in ("READY", "FROZEN", "DONE"):
            write_json(w / "meta.json", {"phase": phase})
            with self.assertRaises(ValueError):
                loader.call("artifact_tree", {})
        write_json(w / "meta.json", {"phase": "BLOCKED"})
        self.assertEqual(loader.call("artifact_tree", {}), [])
        for bridge in (Bridge(state, False), Bridge(state, True)):
            with self.assertRaises(ValueError):
                bridge.call("probe_map", {})
        with self.assertRaises(ValueError):
            loader.call("rename", {})
