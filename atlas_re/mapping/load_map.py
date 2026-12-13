"""Raw-image map validation and bounded address-table hypotheses."""

import collections
import itertools
import re
import struct

ARC = ("ARCompact", "ARCv2", "ARC32")


def region(offset, size, va, permissions="rx"):
    return dict(
        file_offset=offset,
        file_size=size,
        va=va,
        memory_size=size,
        permissions=permissions,
        kind="unknown",
    )


def normalize(candidate, size):
    c = candidate.copy()
    regions = c.get("regions", [region(0, size, c.get("base", 0))])
    if not isinstance(regions, list) or not 1 <= len(regions) <= 64:
        raise ValueError("invalid region count")
    end = -1
    bits = int(c["language"].split(":")[2])
    if bits not in (16, 24, 32, 64):
        raise ValueError("unsupported address width")
    for r in sorted(regions, key=lambda r: r["va"]):
        off, n, va, mem = (
            r[k] for k in ("file_offset", "file_size", "va", "memory_size")
        )
        if (
            any(type(i) is not int for i in (off, n, va, mem))
            or not 0 <= off <= off + n <= size
            or not 0 <= n <= mem
            or not 0 < mem <= 1 << 31
            or va < max(end, 0)
            or va + mem > 1 << bits
            or not re.fullmatch("r?w?x?", r["permissions"])
            or not isinstance(r["kind"], str)
        ):
            raise ValueError("invalid or overlapping load region")
        end = va + mem
    entries = c.get("entry_points", c.get("seeds", []))
    if "entry_points" not in c and c.get("entry") in entries:
        entries = [c["entry"], *(e for e in entries if e != c.get("entry"))]
    if not isinstance(entries, list) or not 1 <= len(entries) <= 128:
        raise ValueError("invalid entry point count")
    for e in entries:
        if type(e) is not int or not any(
            "x" in r["permissions"] and r["va"] <= e < r["va"] + r["file_size"]
            for r in regions
        ):
            raise ValueError("entry outside file-backed executable region")
    mode = c.get("isa_mode", "thumb" if c.get("thumb") else "default")
    if (
        mode not in ("default", "arm", "thumb")
        or mode != "default"
        and not c["language"].startswith("ARM:")
    ):
        raise ValueError("invalid ISA mode")
    modes = c.get("entry_modes", {})
    if not isinstance(modes, dict) or any(
        a not in {str(e) for e in entries}
        or m not in ("arm", "thumb")
        or not c["language"].startswith("ARM:")
        for a, m in modes.items()
    ):
        raise ValueError("invalid per-entry mode")
    if modes:
        c["seed_modes"] = {a: m == "thumb" for a, m in modes.items()}
    c.update(
        regions=regions,
        entry_points=entries,
        seeds=entries,
        entry=entries[0],
        base=min(r["va"] for r in regions),
        isa_mode=mode,
        thumb=mode == "thumb",
    )
    return c


def pointer_tables(data, endian):
    """Runs of aligned, nonconstant words sharing upper address bits."""
    fmt = "<I" if endian == "little" else ">I"
    runs = []
    for block in range(0, len(data), max(65536, (len(data) // 128 + 3) & ~3)):
        stop = min(block + 65536, len(data)) & ~3
        words = struct.iter_unpack(fmt, memoryview(data)[block:stop])
        offset = block
        for high, group in itertools.groupby(words, lambda item: item[0] >> 24):
            values = [w for (w,) in group]
            if high != 255 and len(values) >= 4:
                targets = sorted({w for w in values if not w & 1})
                if (
                    len(targets) >= 3
                    and targets[-1] - targets[0] < max(len(data) * 2, 65536)
                    and (
                        high != 0
                        or (
                            len(targets) >= 4
                            and targets[0] >= 0x400
                            and targets[-1] < max(len(data) * 4, 0x200000)
                            and targets[-1] - targets[0] >= 16
                        )
                    )
                ):
                    runs.append(
                        dict(
                            offset=offset,
                            count=len(values),
                            targets=targets[:: max(1, len(targets) // 64)][:64],
                        )
                    )
            offset += 4 * len(values)
        runs.sort(key=lambda t: -len(t["targets"]))
        del runs[64:]
    return sorted(runs, key=lambda t: -len(t["targets"]))[:64]


def _arc_limm32(raw, endian):
    if endian == "little":
        hi = int.from_bytes(raw[0:2], "little")
        lo = int.from_bytes(raw[2:4], "little")
        return (hi << 16) | lo
    return int.from_bytes(raw, "big")


def arc_vectors(data, endian, tables):
    # ARC700 long immediate J vectors. LE instruction words store high halfword first.
    opcode = bytes.fromhex("2020800f" if endian == "little" else "20200f80")
    vector = re.search(b"(?:" + re.escape(opcode) + b".{4}){4,128}", data, re.S)
    if not vector or not tables:
        return []
    start = vector.start()
    targets = sorted({w for table in tables for w in table["targets"]})
    span_mask = ~((1 << (len(data) - 1).bit_length()) - 1)
    high_targets = [w for w in targets if (w & span_mask) != 0]
    banks = collections.Counter((w & span_mask) for w in (high_targets or targets))
    bank, _ = banks.most_common(1)[0]
    entries = [w for w in targets if bank <= w < bank + len(data) - start]
    if len(entries) < 4 and not high_targets:
        return []

    vec_targets = []
    for pos in range(vector.start(), vector.end(), 8):
        raw_imm = data[pos + 4 : pos + 8]
        vec_targets.append(_arc_limm32(raw_imm, endian))
        if endian == "little":
            vec_targets.append(int.from_bytes(raw_imm, "little"))

    jl_pat = (
        rb"(?:[\x22\x23]\x20\x80\x0f.{4})"
        if endian == "little"
        else rb"(?:\x20[\x22\x23]\x0f\x80.{4})"
    )
    jl_targets = []
    for m in re.finditer(jl_pat, data[start:], re.S):
        if (m.start() & 1) == 0:
            jl_targets.append(_arc_limm32(m.group()[4:8], endian))

    splits = {start, len(data)}
    markers = collections.defaultdict(list)
    for m in re.finditer(rb"[A-Za-z0-9][A-Za-z0-9 ]{15}", data):
        if m.end() > start and (m.end() - start) % 512 == 0:
            markers[m.group()[:8]].append(m.end())
    for positions in markers.values():
        if 2 <= len(positions) <= 32:
            splits.update(p for p in positions if any(data[p : p + 128]))
    cuts = sorted(splits)

    # Keep permissions unchanged ("rx") so address discovery and permission edits stay separate.
    orig_regions = [region(a, b - a, bank + a - start) for a, b in zip(cuts, cuts[1:])]
    r0_size = cuts[1] - cuts[0]
    low_calls = sorted(
        {
            t
            for t in (jl_targets + vec_targets + targets)
            if 0x100 <= t < r0_size and not (t & 1)
        }
    )
    high_r0 = sorted(
        {
            t
            for t in (jl_targets + vec_targets + entries)
            if bank <= t < bank + r0_size and not (t & 1)
        }
    )

    def make_candidate(family, regions, seed_pool, reason, score):
        def mapped_exec(addr):
            return any(r["va"] <= addr < r["va"] + r["file_size"] for r in regions)

        pool = sorted({t for t in seed_pool if not (t & 1) and mapped_exec(t)})
        base_roots = [r["va"] for r in regions if r["va"] in (0, bank)]
        sampled = pool[:: max(1, len(pool) // 64)][:64]
        seeds = list(dict.fromkeys([*base_roots, *sampled]))[:96]
        if not seeds:
            return None
        return dict(
            isa="ARC",
            language=f"{family}:{'LE' if endian == 'little' else 'BE'}:32:default",
            endian=endian,
            base=regions[0]["va"],
            entry=seeds[0],
            seeds=seeds,
            thumb=False,
            regions=regions,
            anchors=len(entries) + len([t for t in low_calls if mapped_exec(t)]),
            pointer_targets=list(dict.fromkeys(entries + [t for t in low_calls if mapped_exec(t)]))[:128],
            score=score,
            reason=reason,
        )

    out = []
    # Keep the original high-bank candidate intact for clean comparison.
    if len(entries) >= 4:
        for family in ARC:
            cand = make_candidate(
                family,
                orig_regions,
                vec_targets + jl_targets + entries,
                "repeated long-immediate jump vectors and clustered absolute table targets",
                1.1,
            )
            if cand:
                out.append(cand)

    # Emit low-bank (0x0) candidate when JL/vector targets address 0x0..r0_size.
    if bank != 0 and r0_size <= 0x40000 and len(low_calls) >= 3:
        low_region = region(cuts[0], r0_size, 0)
        if high_r0:
            split_regions = [low_region, *orig_regions]
            split_reason = "dual-projection low vector/code bank plus high bank from JL/table targets"
        else:
            split_regions = [low_region, *orig_regions[1:]]
            split_reason = "split low vector/code bank (0x0) plus high regions from JL/table targets"
        for family in ARC:
            cand = make_candidate(
                family,
                split_regions,
                low_calls + vec_targets + jl_targets + entries,
                split_reason,
                1.15,
            )
            if cand:
                out.append(cand)
    return out


def sample_offsets(regex, data, alignment=1, budget=256):
    result = []
    step = max(4096, (len(data) + 31) // 32)
    quota = max(1, budget // max(1, (len(data) + step - 1) // step))
    for start in range(0, len(data), step):
        matches = (
            m.start()
            for m in regex.finditer(data, start, min(len(data), start + step))
            if m.start() % alignment == 0
        )
        result.extend(itertools.islice(matches, quota))
    return result


def correlated_regions(data, endian, tables, prologues, strings, thumb):
    matches = collections.defaultdict(set)
    prologues = set(prologues)
    if len(prologues) < 3:
        return None
    for table in tables:
        targets = table["targets"]
        votes = collections.Counter(w - off for w in targets for off in prologues)
        for delta in list(votes):
            if votes[delta] >= 3:
                votes[delta] += sum(w - delta in strings for w in targets)
        best = votes.most_common(2)
        if not best or best[0][1] < 3 or len(best) == 2 and best[0][1] == best[1][1]:
            continue
        delta = best[0][0]
        matches[delta].update(w - delta for w in targets if w - delta in prologues)
    groups = sorted(
        (min(points), max(points), delta, points) for delta, points in matches.items()
    )
    if not 2 <= len(groups) <= 16:
        return None
    regions, entries = [], []
    for i, (start, last, delta, points) in enumerate(groups):
        following = groups[i + 1][0] if i + 1 < len(groups) else len(data)
        if last >= following:
            return None
        stop = min(following, last + 128)
        regions.append(region(start, stop - start, start + delta))
        entries.extend(off + delta for off in sorted(points)[:6])
    language = "ARM:" + ("LE" if endian == "little" else "BE") + ":32:v7"
    candidate = dict(
        isa="ARM",
        language=language,
        endian=endian,
        thumb=thumb,
        regions=regions,
        entry_points=entries,
        pointer_targets=entries,
        anchors=len(entries),
        score=1.05,
        reason="independent table-to-prologue translations in disjoint file ranges",
    )
    try:
        return normalize(candidate, len(data))
    except ValueError:
        return None
