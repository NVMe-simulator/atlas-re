"""Bounded recursive extraction and conservative architecture/load-address candidates."""
import collections
import io
import itertools
import lzma
import re
import shutil
import tarfile
import struct
from .containers.streams import FRAME_MAGICS, decode_frames, embedded_headers, header_offsets
from .mapping.load_map import ARC, arc_vectors, correlated_regions, pointer_tables, region, sample_offsets
from .containers.archives import cpio_header, members, sevenzip_extent, system_path
from .containers.archive_offsets import iso_offsets, stored_zip_offset
from .dossier.artifacts import artifact_coverage, artifact_records
from .containers.cabinet import stored_cabinet
from .containers.fluf_layout import fluf_bot_metadata
from .containers.phison_layout import phison_layout
from .containers.signed_ranges import fluf_ranges, hynix_ranges, phison_ranges
from .containers.smi_signatures import smi_ranges
from .containers.release import bindings
from .observations import collect
from .observations import firmware_properties
from .mapping import record_map
from . import representation
from .containers import smi_directory
from .representation import entropy
from .decoders.records import CONTAINERS as RECORD_CONTAINERS, RecordImage
from .mapping.maxio_vectors import split_vector_banks
from .decoders import builtins as builtin_decoders
from .decoders.api import Transform, swap32
from .decoders.framing import embedded_updates
from .decoders.sections import needs_section, section_for, sector_context
from .decoders.sector_tags import compare_sector_tags
from .containers.hynix_layout import CONTAINERS as HYNIX_CONTAINERS, hynix_container, hynix_sections
from .containers.hynix_layout import transport_metadata as hynix_metadata
from .mapping.smi_overlay import smi_overlay_banks
from .mapping.smi_tagged import tagged_banks
from .mapping.standalone_arm import pair_archived_banks, required_peer, reset_bank, vector_bank
from .mapping.standalone_riscv import riscv_bank
from .mapping.standalone_frames import framed_bank
from .mapping.callbacks import callback_bank
from .mapping.literal_pools import literal_bank
from .analysis.nvme_landmarks import add_protocol_seeds
from .containers.package_layout import archive_kind, arm_banks, digest_directory, vendor_envelope, mas_directory, literal_vector_bank
import zipfile
import zlib
from pathlib import Path
from .common import IntegrityError, MAX_FILE_BYTES, MAX_TOTAL_BYTES, command, digest

MAGICS = {'elf': b'\x7fELF', 'zip': b'PK\x03\x04', '7z': b'7z\xbc\xaf\x27\x1c', **FRAME_MAGICS}


def is_package_metadata(name, data):
    name = name.lower()
    if firmware_properties.matches(name, data):
        return True
    if name.endswith(('.asc', '.sig')):
        return len(data) <= 1024 * 1024 and re.fullmatch(
            rb'-----BEGIN PGP SIGNATURE-----\r?\n(?:[A-Za-z][A-Za-z0-9-]*: [ -~]*\r?\n)*'
            rb'\r?\n[A-Za-z0-9+/=\r\n]+-----END PGP SIGNATURE-----[ \t\r\n]*', data) is not None
    if name.endswith(('.txt', '.metainfo.xml')):
        return re.search(rb'[\x00-\x08\x0e-\x1f]', data) is None
    return name.endswith('.jcat') and (data.startswith(b'\x1f\x8b\x08') or data.lstrip().startswith(b'{'))


def is_system_member(name, depth):
    path = Path(name.replace('\\', '/').lower())
    if depth and path.parent.name in ('isolinux', 'syslinux'):
        if path.name == 'bootlogo' or path.suffix in ('.fnt', '.c32', '.cfg', '.msg', '.pcx'):
            return True
    host_files = {'isolinux.bin','isolinux.cfg','memdisk','ldlinux.c32','boot.cat','command.com','kernel.sys','autoexec.bat','bzimage','.ds_store'}
    return (bool(depth) and (path.name in host_files or path.name.startswith('._') or
            any(t in path.parts for t in ('.trashes','.temporaryitems')))) or system_path(name) or (bool(depth) and name.lower().startswith('boot/') and not name.endswith(('.gz', '.xz', '.cpio')))


def elf_info(data):
    from elftools.elf.elffile import ELFFile
    elf = ELFFile(io.BytesIO(data))
    segments = []
    for seg in elf.iter_segments():
        if seg['p_type'] != 'PT_LOAD' or not seg['p_memsz']:
            continue
        off, size = int(seg['p_offset']), int(seg['p_filesz'])
        if off + size > len(data) or size > seg['p_memsz']:
            raise ValueError('ELF segment outside input')
        segments.append({'start': int(seg['p_vaddr']), 'size': int(seg['p_memsz']),
                         'file_offset': off, 'file_size': size, 'flags': int(seg['p_flags']),
                         'kind': 'unknown', 'reason': 'ELF PT_LOAD; physical memory class not established'})
    if not segments:
        raise ValueError('ELF without loadable segments')
    executable = [s for s in segments if s['flags'] & 1 and s['file_size']]
    if not executable:
        raise ValueError('ELF without file-backed executable code')
    entry = int(elf['e_entry']) & (~1 if elf['e_machine'] == 'EM_ARM' else -1)
    if entry and not any(s['start'] <= entry < s['start'] + s['file_size'] for s in executable):
        raise ValueError('ELF entry outside executable segments')
    return {'format': 'elf', 'isa': elf['e_machine'], 'endian': 'little' if elf.little_endian else 'big',
            'base': min(s['start'] for s in segments), 'entry': int(elf['e_entry']),
            'regions': segments, 'load_status': 'header_defined', 'candidates': []}


def arm_vectors(data, endian, bases):
    """ARM A/R exception entries: unconditional B or literal LDR pc, [pc, +/-imm]."""
    order = '<' if endian == 'little' else '>'
    out = []
    prefix = rb'(?:...\xea|..\x1f\xe5|..\x9f\xe5)' if endian == 'little' else rb'(?:\xea...|\xe5[\x1f\x9f]..)'
    for vector in sample_offsets(re.compile(prefix, re.S), data, alignment=4, budget=1024):
        if vector+32 > len(data):
            continue
        relative, absolute, entries = [], [], []
        for i in range(8):
            at = vector + 4 * i
            word = struct.unpack_from(order + 'I', data, at)[0]
            if word & 0xff000000 == 0xea000000:
                imm = word & 0xffffff
                if imm & 0x800000: imm -= 0x1000000
                target = at + 8 + (imm << 2)
                if 0 <= target < len(data):
                    relative.append(target); entries.append(at)
            elif word & 0xff7ff000 == 0xe51ff000:
                literal = at + 8 + ((word & 4095) if word & (1 << 23) else -(word & 4095))
                if 0 <= literal <= len(data) - 4:
                    target = struct.unpack_from(order + 'I', data, literal)[0]
                    absolute.append(target); entries.append(at)
        if len(entries) < 6 or vector not in entries:
            continue
        options = set(bases)
        for address in absolute:
            options.update(address & ~mask for mask in (0xfff, 0xffff, 0xfffff, 0xffffff))
        if not options: options = {0}
        for base in sorted(options):
            valid = [a for a in absolute if base <= (a & ~1) < base + len(data)]
            if absolute and len(valid) < 3: continue
            modes = {base + at: False for at in entries}
            modes.update({base + off: False for off in relative})
            modes.update({a & ~1: bool(a & 1) for a in valid})
            out.append({'isa': 'ARM', 'language': 'ARM:' + ('LE' if endian == 'little' else 'BE') + ':32:v7',
                        'endian': endian, 'base': base, 'entry': base + vector, 'thumb': False,
                        'seeds': sorted(modes), 'seed_modes': {str(a): thumb for a, thumb in modes.items()},
                        'anchors': len(entries), 'score': .98, 'vector_offset': vector,
                        'base_ambiguous': not absolute and not bases,
                        'reason': 'Cortex-R/A B/LDR-PC vectors; absolute literal targets or pointer-base votes'})
    return out


def override_candidate(isa, base, size, endian='little', entry=None):
    aliases = {'arm': ('ARM', 'ARM:{endian}:32:v7', False),
               'cortex-r': ('ARM', 'ARM:{endian}:32:v7', False),
               'thumb': ('ARM', 'ARM:{endian}:32:v7', True),
               'cortex-m': ('ARM', 'ARM:{endian}:32:Cortex', True),
               'arm64': ('AARCH64', 'AARCH64:{endian}:64:v8A', False),
               'aarch64': ('AARCH64', 'AARCH64:{endian}:64:v8A', False),
               'mips': ('MIPS', 'MIPS:{endian}:32:default', False),
               'mips32': ('MIPS', 'MIPS:{endian}:32:default', False),
               'arc': ('ARC', 'ARCompact:{endian}:32:default', False),
               'riscv': ('RISC-V', 'RISCV:LE:32:default', False),
               'xtensa': ('Xtensa', 'Xtensa:{endian}:32:default', False)}
    if isa.lower() in aliases:
        processor, language, thumb = aliases[isa.lower()]
        if isa.lower() == 'riscv' and endian != 'little':
            raise ValueError('riscv alias supports LE; use an installed full Ghidra language ID')
        language = language.format(endian='LE' if endian == 'little' else 'BE')
    elif ':' in isa:
        processor, language, thumb = isa.split(':')[0], isa, False
        endian = 'big' if ':BE:' in isa else 'little'
    else:
        raise ValueError('unknown ISA alias; supply a full installed Ghidra language ID')
    target = base if entry is None else entry
    thumb = thumb or (processor == 'ARM' and bool(target & 1))
    target = target & ~1 if processor == 'ARM' else target
    if base < 0 or not base <= target < base + size:
        raise ValueError('override entry outside raw image')
    return {'isa': processor, 'language': language, 'endian': endian, 'base': base,
            'entry': target, 'thumb': thumb, 'seeds': [target], 'anchors': 0, 'score': 1,
            'override': True, 'reason': 'explicit user ISA/base; decoding still checked in Ghidra'}


def cortex_vectors(header, endian, size):
    """Keep vector evidence visible even when the rest of an image is dense."""
    sp, reset, *handlers = struct.unpack_from('<16I' if endian == 'little' else '>16I', header)
    if 0x10000000 <= sp < 0x40000000 and not sp & 3 and reset & 1:
        for base in sorted({0, reset & ~0xffff, reset & ~0xfffff, reset & ~0xffffff}):
            valid = [w & ~1 for w in (reset, *handlers) if w & 1 and base <= (w & ~1) < base + size]
            if len(valid) >= 3 and base <= (reset & ~1) < base + size:
                yield dict(isa='ARM', language='ARM:LE:32:Cortex' if endian == 'little' else 'ARM:BE:32:v7',
                           endian=endian, base=base, entry=reset & ~1, thumb=True, seeds=sorted(set(valid)),
                           anchors=len(valid), score=.9, vector_offset=0,
                           reason='stack/reset/vector coherence; base still a hypothesis')


def _rank_maps(candidates, limit):
    unique = {}
    for c in sorted(candidates, key=lambda x: -x['score']):
        unique.setdefault((c['language'], c['base'], c['thumb']), c)
    specific = [c for c in unique.values() if c.get('pointer_targets')]
    return (specific or list(unique.values()))[:limit]


def prefix_candidates(data, limit):
    """Keep a clear first-stage program visible in a mostly opaque image.

    The 64 KiB search bound is also the maximum proposed mapping. Require
    coherent vectors or independent agreement of frames, calls and pointers.
    """
    if limit <= 0:
        return []
    prefix = data[:64 << 10]
    vectors = []
    for endian in ('little', 'big'):
        vectors.extend(cortex_vectors(prefix, endian, len(prefix)))
        vectors.extend(arm_vectors(prefix, endian, []))
        opcode = bytes.fromhex('2020800f' if endian == 'little' else '20200f80')
        if opcode in prefix:
            vectors.extend(arc_vectors(prefix, endian, pointer_tables(prefix, endian)))
    if not vectors and (linked := callback_bank(prefix) or riscv_bank(prefix) or framed_bank(prefix)):
        vectors.append(linked)
    for candidate in vectors:
        candidate.setdefault('regions', [region(0, len(prefix), candidate['base'])])
        candidate['reason'] += '. High entropy outside the entry structure, probe limited to first 64 KiB.'
    return _rank_maps(vectors, limit)


def raw_candidates(data, limit=8):
    """Generate hypotheses. Only a Ghidra probe may select one; decoding density is not proof."""
    from .decoders.micron_program import detached, needs_reset
    if needs_reset(data):
        # A local vote can conflate two different VA deltas in this bank.
        return [candidate] if limit > 0 and (candidate := detached(data)) else []
    if limit > 0 and (candidate := reset_bank(data) or vector_bank(data) or callback_bank(data)
                      or literal_bank(data) or riscv_bank(data) or framed_bank(data)):
        return [candidate]
    if required_peer(data):
        return []
    result = []
    for endian, fmt in [('little', '<'), ('big', '>')]:
        if len(data) < 64:
            continue
        tables = pointer_tables(data, endian)
        result.extend(arc_vectors(data, endian, tables))
        result.extend(cortex_vectors(data, endian, len(data)))
        offsets = sample_offsets(re.compile(rb'[ -~]{8,160}\x00'), data)
        patterns = ((rb'..\x2d\xe9', rb'.\xb5') if endian=='little' else
                    (rb'\xe9\x2d..', rb'\xb5.'))
        prologues = [sample_offsets(re.compile(p, re.S),data,alignment=a) for p,a in zip(patterns,(4,2))]
        for thumb, starts in enumerate(prologues):
            multi = correlated_regions(data, endian, tables, starts, set(offsets), bool(thumb))
            if multi:
                result.append(multi)
        anchors = sorted(set(offsets + prologues[0] + prologues[1]))
        values = {w for table in tables for w in table['targets']}
        for at in range(0, len(data), max(4096, ((len(data)//32)+3)&~3)):
            chunk = data[at:min(at+4096, len(data)&~3)]
            literals = collections.Counter(w for w, in struct.iter_unpack(fmt+'I',chunk) if w>=4096)
            values.update(w for w,n in literals.most_common(24))
        votes = collections.Counter(w-off for w in sorted(values)[:1024] for off in anchors if w >= off)
        bases = [b for b,n in votes.most_common(2) if n >= 3]
        result.extend(arm_vectors(data, endian, bases))
        if not bases:
            continue
        try:
            import capstone as cs
            modes = [('ARM', 'ARM:' + ('LE' if endian == 'little' else 'BE') + ':32:v7', cs.CS_ARCH_ARM, cs.CS_MODE_ARM),
                     ('ARM', 'ARM:' + ('LE' if endian == 'little' else 'BE') + ':32:v7', cs.CS_ARCH_ARM, cs.CS_MODE_THUMB)]
            if endian == 'little':
                modes += [('RISC-V', 'RISCV:LE:32:default', cs.CS_ARCH_RISCV, cs.CS_MODE_RISCV32 | cs.CS_MODE_RISCVC)]
            for isa, language, arch, mode in modes:
                decoder = cs.Cs(arch, mode | (cs.CS_MODE_BIG_ENDIAN if endian == 'big' else 0))
                thumb = isa == 'ARM' and mode == cs.CS_MODE_THUMB
                prologs = prologues[int(thumb)] if isa == 'ARM' else []
                for base in bases:
                    targets = sorted({(w & ~1)-base for w in values if base <= (w&~1) < base+len(data)})
                    starts = list(dict.fromkeys([o for o in targets if o in prologs] + prologs[:6] + targets[:6] + [0]))
                    seeds = []
                    for at in starts[:16]:
                        window = data[at:at+96]
                        if len(window)<8 or len(set(window))<3:
                            continue
                        ins = list(decoder.disasm(window, base+at))
                        covered = sum(i.size for i in ins)
                        flows = sum(i.mnemonic.startswith(('b','j','ret','call')) for i in ins)
                        if covered >= .7*len(window) and flows >= 1:
                            seeds.append(base+at)
                    if len(seeds)>=2 and votes[base]>=3:
                        result.append(dict(isa=isa, language=language, endian=endian, base=base,
                                           entry=seeds[0], seeds=seeds, thumb=thumb,
                                           anchors=votes[base], score=.65, reason='absolute pointer correlations and independent decode windows'))
        except ImportError:
            pass
        for base in bases:
            if votes[base] >= 3:
                seed_offsets = sorted({(w & ~1)-base for w in values
                                       if base <= (w & ~1) < base+len(data) and (w & ~1)-base not in offsets})
                if not seed_offsets:
                    continue
                seeds = [base+o for o in seed_offsets[::max(1,len(seed_offsets)//16)][:16]]
                for isa, language in [(name, name + ':' + ('LE' if endian == 'little' else 'BE') + ':32:default')
                                      for name in (*ARC, 'Xtensa')]:
                    result.append({'isa': isa, 'language': language, 'endian': endian, 'base': base,
                                   'entry': seeds[0], 'seeds': seeds, 'thumb': False,
                                   'anchors': votes[base], 'score': .4, 'reason': 'pointer/string votes; requires installed Ghidra language'})
    return _rank_maps(result, limit)


def select_member(records, selector):
    matches = [r for r in records if selector in (r['id'], r['sha256'])]
    if not matches:
        raise ValueError('member not found, use an artifact id or SHA-256 from inspect')
    if len(matches) > 1:
        ids = ', '.join(r['id'] for r in matches[:8])
        raise ValueError(f'ambiguous member SHA-256, choose an artifact id from inspect ({ids})')
    return matches[0]


def extraction_issue(record, reason, name=None):
    issue = {'reason': reason}
    if name is not None:
        issue['name'] = name
    record.setdefault('extraction_issues', []).append(issue)


class Extractor:
    def __init__(self, work, config, *, decoders=None):
        self.decoders = builtin_decoders() if decoders is None else decoders
        self.work = Path(work); self.work.mkdir(parents=True, exist_ok=True)
        self.config = config
        self.max_file = config.get('max_file_bytes', MAX_FILE_BYTES)
        self.max_total = config.get('max_total_bytes', MAX_TOTAL_BYTES)
        self.max_files = config.get('max_files', 4096)
        self.max_system_files = config.get('max_system_files', 32)
        self.max_archive_entries = config.get('max_archive_entries', 65536)
        self.max_depth = config.get('max_depth', 5)
        self.total = 0; self.seen = {}; self.records = []; self.warnings = []
        self.queue = []
        self.non_system_count = 0; self.system_count = 0; self.skipped_system = 0

    def allow_member(self, name, depth):
        if is_system_member(name, depth):
            if self.system_count >= self.max_system_files:
                self.skipped_system += 1
                return False
            return True
        return self.non_system_count < self.max_files

    def add(self, data, name, parent=None, method='input', offset=0, depth=0, *, segments=None):
        if not data:
            return False
        checksum = digest(data)
        owner = next(r for r in self.records if r['id'] == parent) if parent else None
        # A section reader can use different tags, addresses or flags for identical bytes.
        # Two identical 512-byte sectors can represent sections of different
        # declared lengths. Keep separate tags, target IDs and padding rules.
        contextual = (method == 'hynix_sectors' or
                      method in ('provided_decoded', 'vendor_decoder') and owner and owner['method'] == 'hynix_sectors' or
                      method == 'format_decode' and owner and owner.get('container') in RECORD_CONTAINERS)
        if not contextual and checksum in self.seen and not needs_section(self.decoders, owner, method):
            if owner and self.seen[checksum] != parent:
                alias = dict(artifact=self.seen[checksum], name=name, method=method, offset=offset)
                if segments:
                    alias['segments'] = segments
                owner.setdefault('member_aliases', []).append(alias)
            return False
        is_system = is_system_member(name, depth)
        if is_system:
            if self.system_count >= self.max_system_files:
                self.skipped_system += 1
                return False
        elif self.non_system_count >= self.max_files:
            self.warnings.append('extraction budget reached: ' + name)
            if owner:
                extraction_issue(owner, 'member_limit', name)
            return False
        if len(data) > self.max_file or self.total + len(data) > self.max_total:
            self.warnings.append('extraction budget reached: ' + name)
            if owner:
                extraction_issue(owner, 'size_limit', name)
            return False
        if is_system:
            self.system_count += 1
        else:
            self.non_system_count += 1
        self.total += len(data)
        module = f'm{len(self.records):03d}'
        if not contextual:
            self.seen.setdefault(checksum, module)
        suffix = Path(name).suffix[:12] or '.bin'
        path = self.work / (module + suffix)
        path.write_bytes(data)
        r = {'id': module, 'name': name, 'path': str(path.resolve()), 'sha256': checksum,
             'size': len(data), 'parent': parent, 'method': method, 'offset': offset,
             'depth': depth, 'children': [], 'header_hex': data[:64].hex(),
             'entropy': round(entropy(data), 5),
             'system_budget': is_system, 'analysis': None}
        r['role'] = 'linux_rootfs' if is_system else 'unknown'
        if segments:
            r['segments'] = segments
        if method in representation.METHODS:
            r['profile'] = representation.describe(data)
        if data.startswith(b'\x7fELF') and len(data) >= 20 and int.from_bytes(data[18:20], 'big' if data[5] == 2 else 'little') in (3, 62):
            r['role'] = 'host_program'
        if owner and owner.get('role') in ('linux_rootfs','host_program') and method in ('7z', 'iso_file'):
            r['role'] = 'host_program'
        if depth and is_package_metadata(name, data):
            r['role'] = 'package_metadata'
            r.update(collect(data, r))
        if data.startswith(b'#!') or (method == 'cpio' and firmware_properties.linux_settings(name, data)):
            r['role'] = 'linux_rootfs'
        if data.startswith(b'MZ') and not is_system:
            r['role'] = 'host_program'
        window = min(4096, len(data))
        r['entropy_windows'] = [round(entropy(data[i:i+window]), 3) for i in
                                sorted({(len(data)-window)*j//7 for j in range(8)})]
        self.records.append(r); self.queue.append(r)
        if owner:
            owner['children'].append(module)
        return True

    def decompress(self, data, kind):
        out, _ = decode_frames(data, kind, min(self.max_file, self.max_total-self.total))
        return out

    def unpack_stream(self, r, data, child, kind, start=0, *, outer=False):
        limit = min(self.max_file, self.max_total-self.total)
        out, end = decode_frames(data, kind, limit, start)
        if kind == 'lzma' and len(out) < 32:
            # A zero-filled prefix alone can decode as an empty LZMA-alone stream.
            raise ValueError('LZMA-alone stream too short to identify a payload')
        if (kind == 'lzma' and (not outer or end != len(data))
                and data[start+5:start+13] != b'\xff'*8):
            # A declared length inside sparse parameter tables can make liblzma
            # stop successfully on a run of zeros. Without a trusted outer end,
            # require an actual end marker by decoding with size unknown.
            marked = data[start:start+5] + b'\xff'*8 + data[start+13:end]
            replay, consumed = decode_frames(marked, kind, len(out))
            if replay != out or consumed != len(marked):
                raise ValueError('unconfirmed embedded LZMA-alone extent')
        if kind == 'deflate' and (len(out) < 32 or end != len(data)):
            raise ValueError('raw DEFLATE needs a complete member')
        if not outer and len(out) < 32:
            return
        name = kind+'.bin' if outer else f'embedded_{start}.bin'
        if child(out, name, kind, start):
            self.records[-1]['encoded_extent'] = dict(size=end-start, sha256=digest(memoryview(data)[start:end]))
        if outer:
            r['container'] = kind
            if end < len(data) and any(memoryview(data)[end:]):
                child(data[end:], 'trailing.bin', 'trailing_extent', end)
        return end

    def embedded_compression(self, r, data, child):
        for start, kind in embedded_headers(data):
            if self.total >= self.max_total or self.non_system_count >= self.max_files:
                break
            try:
                self.unpack_stream(r, data, child, kind, start)
            except ValueError:
                continue

    def sevenzip(self, r, *, iso=None):
        binary = shutil.which('7zz') or shutil.which('7z')
        if not binary:
            self.warnings.append('7z unavailable for ' + r['name']); return
        listing = command([binary, 'l', '-slt', '-ba', '--', r['path']], self.work,
                          timeout=30, max_bytes=8 * 1024 * 1024).decode(errors='replace')
        blocks = [b for b in listing.split('\n\n') if ' = ' in b]
        if len(blocks) > self.max_archive_entries:
            extraction_issue(r, 'directory_limit')
            self.warnings.append(f"archive entry scan truncated at {self.max_archive_entries}: {r['id']}")
            blocks = blocks[:self.max_archive_entries]
        entries = []
        for block in blocks:
            props = dict(line.split(' = ', 1) for line in block.splitlines() if ' = ' in line)
            name = props.get('Path')
            if not name or props.get('Folder') == '+':
                continue
            if props.get('Encrypted') == '+':
                r['key_required'] = True
                extraction_issue(r, 'encrypted_member', name)
                continue
            if int(props.get('Size', '0')) > self.max_file:
                extraction_issue(r, 'size_limit', name)
                continue
            entries.append(name)
        entries.sort(key=lambda n: (is_system_member(n, r['depth'] + 1), 'firmware' not in n.lower(), n))
        for name in entries:
            if not self.allow_member(name, r['depth'] + 1):
                if not is_system_member(name, r['depth'] + 1):
                    extraction_issue(r, 'member_limit', name)
                    self.warnings.append('member count budget reached: ' + r['id'])
                    break
                continue
            try:
                out = command([binary, 'x', '-so', '-spd', '-y', '--', r['path'], name], self.work,
                              timeout=60, max_bytes=self.max_file)
            except (OSError, RuntimeError, ValueError) as exc:
                extraction_issue(r, 'extraction_failed', name)
                self.warnings.append(f"{r['id']}: 7z: {name}: {exc}")
                continue
            offset = iso.get(digest(out), 0) if iso else 0
            self.add(out, name, r['id'], 'iso_file' if offset else '7z', offset=offset, depth=r['depth'] + 1)

    def decode_member(self):
        target = self.config.get('decode_member', 'm000')
        parent = select_member(self.records, target)
        if parent['depth'] >= self.max_depth:
            raise ValueError('decoder input at extraction depth limit')
        decoder = self.config.get('decoder')
        method = 'vendor_decoder' if decoder else 'provided_decoded'
        output = self.work.resolve()/'adapter-output.bin' if decoder else Path(self.config['decoded'])
        try:
            if decoder:
                # Only the explicitly selected input. Never pass a vendor-produced child
                # back to the program, or include its stderr/key path in the dossier.
                argv = [decoder[0], parent['path'], str(output), *decoder[1:]]
                try:
                    command(argv, self.work, timeout=60)
                except (OSError, ValueError, RuntimeError, TimeoutError):
                    raise ValueError('decoder failed on ' + parent['id']) from None
            self.attach_payload(parent, output, method)
        finally:
            if decoder:
                output.unlink(missing_ok=True)

    def attach_payload(self, parent, output, method):
        if parent['depth'] >= self.max_depth:
            raise ValueError('decoder input at extraction depth limit')
        if (output.is_symlink() or not output.is_file()
                or output.stat().st_size > min(self.max_file, self.max_total-self.total)):
            raise ValueError('decoded payload missing, unsafe or too large')
        payload = output.read_bytes()
        if digest(payload) == parent['sha256']:
            raise ValueError(parent['id']+': duplicate of stored input')
        if not self.add(payload, 'decoded.bin', parent['id'], method, depth=parent['depth']+1):
            raise ValueError(parent['id']+': empty, duplicate or over-budget decoded payload')
        section = sector_context({r['id']: r for r in self.records}, parent)
        if check := compare_sector_tags(payload, section):
            self.records[-1]['sector_tag_comparison'] = check

    def reject_directory(self, r, exc, prefix=''):
        r['container'] = 'invalid_section_directory'
        extraction_issue(r, 'integrity_failure' if isinstance(exc, IntegrityError) else 'invalid_directory')
        self.warnings.append(f"{r['id']}: {prefix}{exc}")
        return True

    def registered_transport(self, r, data, child, *, fallback=False):
        match = self.decoders.inputs.get(r['sha256'])
        if match:
            decoder, out = match
            r['container'] = decoder.id + '_transport'
            if out.size > min(self.max_file, self.max_total-self.total):
                extraction_issue(r, 'size_limit', out.name)
                return True
            try:
                raw = decoder.decode(data, out, self.work)
                if type(raw) is not bytes or len(raw) != out.size or digest(raw) != out.sha256:
                    raise ValueError('normalized member differs from pinned identity')
                child(raw, out.name, decoder.id+'_normalize')
            except (OSError, ValueError, RuntimeError) as exc:
                extraction_issue(r, 'extraction_failed', out.name)
                self.warnings.append(f"{r['id']}: {decoder.id}: {exc}")
            return True

        decoder = self.decoders.methods.get(r['method'])
        pinned = decoder and decoder.layout
        try:
            if fallback:
                layout = self.decoders.identify(data, fallback=True)
                if layout:
                    r['payload_boundary'] = 'Observed file layout only. No verified directory, transform or map.'
            elif pinned:
                layout = decoder.layout(data, r['name'])
            else:
                parent = self.records[int(r['parent'][1:])] if r['parent'] else None
                layout = self.decoders.identify(data, section=section_for(self.decoders, parent, r))
            if layout is None:
                return False
            if pinned:
                layout.check(len(data))
            if signed := smi_ranges(data, layout.container):
                r['signed_ranges'] = signed
        except (ValueError, OSError, RuntimeError) as exc:
            return self.reject_directory(r, exc, (decoder.id if pinned else 'format')+': ')
        # A format can recognize a raw program without changing or carving
        # its bytes. Keep its original identity, role and opacity checks.
        first = layout.banks[0]
        if first.size == len(data) and first.transform is None:
            r['analysis'] = dict(format='raw', candidates=[first.candidate], load_status='unconfirmed')
            r['transport_metadata'] = dict(raw_format=layout.container)
            if layout.code_scope:
                r['transport_metadata']['code_scope'] = layout.code_scope
            if first.transport_address is not None:
                r.setdefault('transport_address', first.transport_address)
            return True
        r.update(container=layout.container, unplaced=[])
        if layout.code_scope:
            r['transport_metadata'] = dict(code_scope=layout.code_scope)
        # Check the whole directory before handling any entry, including
        # ones earlier than the first mismatch. Keep original stored slices
        # available for inspection, with no automatic decoding or loading.
        rows = [bank.directory_entry(data) for bank in layout.banks]
        if layout.directory:
            r['directory'] = rows
        unverified = any(row.get('reference_hash') != row.get('stored_hash') for row in rows)
        if unverified:
            extraction_issue(r, 'reference_mismatch')
            self.warnings.append(f"{r['id']}: {layout.container}: digest fields differ from stored bytes")
        cursor = 0
        for bank, row in zip(layout.banks, rows, strict=True):
            a, end = bank.offset, bank.offset+bank.size
            method = 'format_member' if bank.autodetect else ('arm_vector_bank' if pinned else 'format_bank')
            if not pinned and not bank.autodetect and not bank.candidate:
                method = 'untested_span'
            payload = data[a:end]
            if unverified:
                method = 'unverified_extent'
            elif bank.transform == 'swap32':
                method = 'swap32'
                payload = swap32(payload)
            elif isinstance(bank.transform, Transform):
                op = bank.transform
                if op.size > min(self.max_file, self.max_total-self.total):
                    extraction_issue(r, 'size_limit', bank.name)
                    continue
                try:
                    decoded = op.decode(payload, op.size)
                    if not isinstance(decoded, bytes) or len(decoded) != op.size or digest(decoded) != op.sha256:
                        raise ValueError('decoded length or SHA-256 mismatch')
                except (ValueError, RuntimeError, OSError) as exc:
                    extraction_issue(r, 'extraction_failed', bank.name)
                    self.warnings.append(f"{r['id']}: {layout.container}: {exc}")
                    continue
                method = 'format_decode'
                payload = decoded
            if (unverified or not pinned or bank.autodetect or bank.candidate) and child(payload, bank.name, method, a):
                item = self.records[-1]
                if method == 'format_decode':
                    item['encoded_extent'] = dict(size=bank.size, sha256=digest(data[a:end]))
                    if isinstance(bank.transform, RecordImage):
                        item['address_records'] = bank.transform.address_records
                if bank.candidate and not unverified:
                    item['analysis'] = dict(format='raw', candidates=[bank.candidate], load_status='unconfirmed')
                    if bank.candidate.get('code_scope'):
                        item['transport_metadata'] = dict(code_scope=bank.candidate['code_scope'])
                if bank.transport_address is not None:
                    item['transport_address'] = bank.transport_address
                row['artifact'] = item['id']
                if cursor < a:
                    r['unplaced'].append(dict(offset=cursor,size=a-cursor))
                if method in ('untested_span', 'unverified_extent'):
                    r['unplaced'].append(dict(offset=a, size=bank.size, artifact=item['id']))
                cursor = end
        if cursor < len(data):
            r['unplaced'].append(dict(offset=cursor,size=len(data)-cursor))
        return True

    def stored_cab(self, r, data):
        try:
            cabinet = stored_cabinet(data, limit=self.max_archive_entries)
        except ValueError as exc:
            extraction_issue(r, 'integrity_failure' if isinstance(exc, IntegrityError) else 'invalid_directory')
            self.warnings.append(f"{r['id']}: {exc}")
            return True
        if cabinet is None:
            return False
        r['transport_metadata'] = dict(r.get('transport_metadata', {}), **cabinet.metadata())
        depth = r['depth']+1
        for member in sorted(cabinet.members, key=lambda m: (is_system_member(m.name, depth),
                                                             'firmware' not in m.name.lower(), m.name)):
            if not self.allow_member(member.name, depth):
                if not is_system_member(member.name, depth):
                    extraction_issue(r, 'member_limit', member.name)
                    break
                continue
            if member.size > self.max_file:
                extraction_issue(r, 'size_limit', member.name)
                continue
            self.add(member.read(data), member.name, r['id'], 'cab_stored', depth=depth, segments=member.segments)
        return True

    def package(self, r, data, child):
        kind = archive_kind(data)
        if kind:
            r['container'] = kind
            if kind == 'cab' and self.stored_cab(r, data):
                return True
            try:
                self.sevenzip(r)
            except (OSError, RuntimeError, ValueError) as e:
                self.warnings.append(f"{r['id']}: {kind}: {e}")
            return True
        if r['method'] in ('arm_vector_bank','format_bank','swap32') or (
                r['method'] == 'fwtag_section' and r['analysis']):
            return True  # Candidate already tied to the child bytes. Still requires Ghidra probe.
        if r['method'] != 'untested_span' and smi_directory.identify(data):
            try:
                outer = smi_directory.read(data)
            except ValueError as exc:
                return self.reject_directory(r, exc)
            # A table describes the transport. Keep all independent bank
            # boundaries and address evidence supplied by the code readers.
            if not self.registered_transport(r, data, child) and not self.vector_banks(r, data, child):
                r['container'] = 'smi_directory'
                for span in outer['transport_regions']:
                    if span['kind'] == 'payload':
                        off = span['offset']
                        child(data[off:off+span['size']], span['member']+'.bin', 'format_member', off)
            if r.get('container') in smi_directory.CONTAINERS:
                r.update(outer)
            return True
        if self.registered_transport(r, data, child):
            return True
        if r['method'] in ('untested_span', 'fwtag_section'):
            return True  # Only an explicit format match can promote this extent.
        if container := hynix_container(data):
            r['container'] = container
            try:
                layout = hynix_sections(data)
            except ValueError as exc:
                extraction_issue(r, 'integrity_failure' if isinstance(exc, IntegrityError) else 'invalid_directory')
                self.warnings.append(f"{r['id']}: {exc}")
            else:
                r.update(directory=layout['directory'], header_offsets=layout['header_offsets'],
                         transport_metadata=hynix_metadata(layout))
                if signed := hynix_ranges(data, layout):
                    r['signed_ranges'] = signed
                for row in layout['directory']:
                    off = row['data_offset']
                    if child(data[off:row['tags_offset']], row['member']+'_'+format(off,'x')+'.bin', 'hynix_sectors', off):
                        row['artifact'] = self.records[-1]['id']
                        self.records[-1]['transport_address'] = row['transport_address']
            r['payload_boundary'] = 'Section names and transport addresses; controller code representation unresolved.'
            return True
        try:
            extents=mas_directory(data)
        except ValueError as exc:
            return self.reject_directory(r, exc)
        if extents:
            r.update(container='mas_fwtag_v001', directory=extents, unplaced=[])
            if extents[0]['offset'] == 0x2000:
                r['transport_metadata'] = dict(variant='YMTC_AUTH_VER001',
                                               primary_sections=int.from_bytes(data[18:20], 'little'),
                                               primary_sha256=data[0x270:0x290].hex())
            split = split_vector_banks(data, extents)
            for row in extents:
                off,n=row['offset'],row['size']; section=data[off:off+n]
                c=split.get(off) or literal_vector_bank(section,row['transport_address'])
                if child(section, f'fwtag_{off:x}.bin','fwtag_section',off):
                    item=self.records[-1];item['transport_address']=row['transport_address']
                    row['artifact']=item['id']
                    if c:
                        item['analysis']=dict(format='raw',candidates=[c],load_status='unconfirmed');continue
                r['unplaced'].append(dict(offset=off,size=n,**({'artifact':row['artifact']} if 'artifact' in row else {})))
            return True
        try:
            rows = digest_directory(data)
            if rows and (signed := smi_ranges(data, 'sha384_directory')):
                r['signed_ranges'] = signed
        except ValueError as exc:
            return self.reject_directory(r, exc)
        if rows:
            r.update(container='sha384_directory', directory=rows)
            for row in rows:
                a,n = row['offset'],row['size']
                child(data[a:a+n], f'section_{a:x}.bin', 'sha384_section', a)
            return True
        envelope = vendor_envelope(data)
        if envelope:
            r['container'], r['header_offsets'] = envelope
            if envelope[0] == 'phison_code_blocks':
                try:
                    layout = phison_layout(data)
                    if layout and (signed := phison_ranges(data, layout)):
                        r['signed_ranges'] = signed
                except ValueError as exc:
                    extraction_issue(r, 'integrity_failure' if isinstance(exc, IntegrityError) else 'invalid_directory')
                    self.warnings.append(f"{r['id']}: {exc}")
                    layout = None
                if layout:
                    r.update(header_offsets=layout['header_offsets'], directory=layout['directory'],
                             transport_regions=layout['regions'],
                             transport_metadata={'controller': layout['controller'], **layout.get('checks', {})})
                    spans = [(s['offset'], s['size']) for s in layout['regions'] if s['kind'] == 'payload']
                elif not r.get('extraction_issues'):
                    ends = [*envelope[1][1:], len(data)]
                    spans = [(a+512, b-a-512) for a,b in zip(envelope[1],ends) if a+512 < b]
                else:
                    spans = []
                for off, size in spans:
                    child(data[off:off+size], f'payload_{off:x}.bin', 'after_block_header', off)
            # Only the two verified ranges establish the start of the trailer.
            # Keep its bytes outside the payload given to an external decoder.
            if envelope[0] == 'fluf002':
                metadata = fluf_bot_metadata(data)
                if metadata:
                    r['transport_metadata'] = metadata
                    r['header_offsets'] = [0, 512]
                    if signed := fluf_ranges(data, metadata):
                        r['signed_ranges'] = signed
                if metadata and metadata.get('signed_prefix_bytes', 0) > metadata['header_size']:
                    off = metadata['header_size']
                    stop = metadata['signed_prefix_bytes']
                    span = dict(offset=off, size=stop-off)
                    if child(data[off:stop], 'fluf_body.bin', 'fluf_body', off):
                        span['artifact'] = self.records[-1]['id']
                    r['unplaced'] = [span]
                    r['transport_regions'] = [dict(kind='header',offset=0,size=off),
                                              dict(kind='payload',offset=off,size=stop-off),
                                              dict(kind='trailer',offset=stop,size=len(data)-stop)]
                else:
                    self.carve_files(r, data, child, start=0)
                    if metadata and not r['children'] and len(data) > metadata['header_size']:
                        off = metadata['header_size']
                        r['unplaced'] = [dict(offset=off, size=len(data)-off)]
            r['payload_boundary'] = 'Transport headers located; no established code extraction or load addresses.'
            return True
        if r['method'] in ('after_block_header', 'hynix_section', 'hynix_sectors', 'fluf_body'):
            if data.startswith(tuple(MAGICS.values())):
                return False  # ordinary archive extraction still applies
            if self.vector_banks(r, data, child):
                return True
            self.carve_files(r, data, child, start=0)
            r['payload_boundary'] = 'Transport span only; no established code format or load address.'
            return True
        if r['depth'] and r['name'].lower().endswith('.enc'):
            r['payload_boundary'] = 'Packaged ENC member; a decoded image or documented format is needed. Filename does not establish a cipher.'
            # A filename cannot pre-empt a verified stream, archive or map.
        return False

    def vector_banks(self, r, data, child):
        banks = tagged_banks(data, arm_banks(data)) or smi_overlay_banks(data)
        if not banks:
            return False
        if len(banks) == 1 and banks[0][0] == 0:
            # Whole-file slices cannot be added as children of themselves.
            # For a provisional first island, expand it only on independent evidence.
            _, length, first = banks[0]
            candidate = first if length == len(data) else vector_bank(data)
            if candidate:
                add_protocol_seeds(data, candidate)
                r['analysis'] = dict(format='raw', candidates=[candidate], load_status='unconfirmed')
                return True
        r['container'] = 'vector_banks'
        placed = []
        for a,n,c in banks:
            if child(data[a:a+n], f'bank_{a:x}.bin', 'arm_vector_bank', a):
                add_protocol_seeds(data[a:a+n], c)
                self.records[-1]['analysis'] = dict(format='raw', candidates=[c], load_status='unconfirmed')
                if c.get('code_scope'):
                    self.records[-1]['transport_metadata'] = dict(code_scope=c['code_scope'])
                placed.append((a,a+n))
        cursor = 0
        r['unplaced'] = []
        for a,end in [*placed, (len(data),len(data))]:
            if a>cursor:
                span=dict(offset=cursor,size=a-cursor)
                if child(data[cursor:a],f'unplaced_{cursor:x}.bin','untested_span',cursor):
                    span['artifact']=self.records[-1]['id']
                r['unplaced'].append(span)
            cursor=end
        return True

    def carve_updates(self, r, data, child):
        try:
            spans = embedded_updates(data, self.decoders)
        except ValueError as exc:
            return self.reject_directory(r, exc)
        if not spans:
            return False
        r.update(container='embedded_updates', unplaced=[])
        cursor = 0
        for start, end in spans:
            aliases = len(r.get('member_aliases', ()))
            if not child(data[start:end], f'update_{start:x}.bin', 'embedded_update', start):
                if len(r.get('member_aliases', ())) == aliases:
                    continue  # Keep rejected extents in the unplaced range.
            if start > cursor:
                r['unplaced'].append(dict(offset=cursor, size=start-cursor))
            cursor = end
        if cursor < len(data):
            r['unplaced'].append(dict(offset=cursor, size=len(data)-cursor))
        return True

    def zip_archive(self, r, data, child):
        # ZipFile accounts for a prepended self-extractor. Parse the directory
        # first so an embedded signature cannot bypass its CRC or encryption flag.
        if not zipfile.is_zipfile(io.BytesIO(data)):
            return False
        r['container'] = 'zip'
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                infos = z.infolist()
                if len(infos) > self.max_archive_entries:
                    extraction_issue(r, 'directory_limit')
                    self.warnings.append(f"archive entry scan truncated at {self.max_archive_entries}: {r['id']}")
                    infos = infos[:self.max_archive_entries]
                infos = sorted(infos, key=lambda f: (
                    is_system_member(f.filename, r['depth'] + 1), 'firmware' not in f.filename.lower(), f.filename))
                for f in infos:
                    if f.flag_bits & 1:
                        r['key_required'] = True
                        extraction_issue(r, 'encrypted_member', f.filename)
                        continue
                    if f.is_dir():
                        continue
                    if f.file_size > self.max_file:
                        extraction_issue(r, 'size_limit', f.filename)
                        continue
                    if not self.allow_member(f.filename, r['depth'] + 1):
                        if not is_system_member(f.filename, r['depth'] + 1):
                            extraction_issue(r, 'member_limit', f.filename)
                            self.warnings.append('member count budget reached: ' + r['id'])
                            break
                        continue
                    try:
                        with z.open(f) as stream:
                            body = stream.read(self.max_file + 1)
                            pos = stored_zip_offset(data, f)
                            if pos and memoryview(data)[pos:pos+len(body)] != body:
                                raise ValueError('stored ZIP member differs from archive bytes')
                            child(body, f.filename, 'zip_stored' if pos else 'zip', pos)
                    except (OSError, EOFError, RuntimeError, ValueError, zlib.error, zipfile.BadZipFile) as e:
                        extraction_issue(r, 'extraction_failed', f.filename)
                        self.warnings.append(f"{r['id']}: ZIP: {e}")
        except (RuntimeError, ValueError, zipfile.BadZipFile) as e:
            extraction_issue(r, 'extraction_failed')
            self.warnings.append(f"{r['id']}: ZIP: {e}")
        return True

    def carve_files(self, r, data, child, *, start=1):
        """Read embedded files without invoking an installer or its interpreter."""
        for kind, magic in MAGICS.items():
            if kind == 'zip':
                continue  # ZIP needs a verified directory, not just a local header.
            end = start
            for pos in header_offsets(re.compile(re.escape(magic)), data, 32, start):
                if self.total >= self.max_total or self.non_system_count >= self.max_files:
                    return
                if pos < end:
                    continue
                if kind == 'elf':
                    member = data[pos:]
                    try:
                        elf_info(member)
                    except Exception:
                        continue  # Invalid embedded ELF, including parser-specific errors.
                    child(member, f'embedded_{pos}.elf', 'carve_elf', pos)
                elif kind == '7z':
                    if stop := sevenzip_extent(data, pos):
                        child(data[pos:stop], f'embedded_{pos}.7z', 'carve_7z', pos)
                        end = stop
                else:
                    try:
                        end = self.unpack_stream(r, data, child, kind, pos) or pos
                    except (ValueError, ImportError):
                        continue
        self.embedded_compression(r, data, child)

    def expand(self, r):
        if r['method'] == 'unverified_extent':
            r['payload_boundary'] = 'Digest mismatch in parent directory. Stored bytes only.'
            return
        data = Path(r['path']).read_bytes()
        child = lambda out, name, method, off=0: self.add(out, name, r['id'], method, off, r['depth'] + 1)
        if 'address_records' in r:
            candidates = record_map.candidates(data, r['address_records'], raw_candidates,
                                               self.config.get('max_candidates', 8))
            if candidates:
                r['analysis'] = dict(format='raw', candidates=candidates, load_status='unconfirmed')
                if candidates[0].get('code_scope'):
                    r['transport_metadata'] = dict(code_scope=candidates[0]['code_scope'])
            return
        if r['role'] != 'unknown' and not (r['role'] == 'host_program' and data.startswith(b'MZ')):
            wrapper = r['role'] == 'host_program' or data.startswith(b'#!')
            if wrapper and not r['system_budget'] and r['depth'] < self.max_depth:
                if not self.zip_archive(r, data, child) and not self.carve_updates(r, data, child):
                    self.carve_files(r, data, child)
            return
        if data.startswith(b'\x7fELF'):
            try:
                r['analysis'] = elf_info(data)
                return
            except Exception as e:
                self.warnings.append(f"{r['id']}: malformed ELF: {e}")
        if r['depth'] >= self.max_depth:
            self.warnings.append('depth budget reached: ' + r['name']); return
        if data.startswith((b'\x28\xb5\x2f\xfd', b'BZh')):
            kind = 'bzip2' if data.startswith(b'BZh') else 'zstd'
            r['container'] = kind
            try:
                self.unpack_stream(r, data, child, kind, outer=True)
            except ValueError as exc:
                extraction_issue(r, 'extraction_failed')
                self.warnings.append(f"{r['id']}: {exc}")
            return
        if self.package(r, data, child):
            if not r.get('extraction_issues'):
                r.update(collect(data, r))
            return
        kind = 'cpio' if cpio_header(data) else None
        if not kind and len(data) >= 512:
            try:
                tarfile.TarInfo.frombuf(data[:512], 'utf-8', 'replace')
                kind = 'tar'
            except tarfile.HeaderError:
                pass
        if kind:
            r['container'] = kind
            scanned = []
            try:
                scanned.extend(itertools.islice(members(data, kind, self.max_file), self.max_archive_entries + 1))
            except (ValueError, tarfile.TarError) as e:
                extraction_issue(r, 'extraction_failed')
                self.warnings.append(f"{r['id']}: {kind}: {e}")
            if len(scanned) > self.max_archive_entries:
                extraction_issue(r, 'directory_limit')
                self.warnings.append(f"archive entry scan truncated at {self.max_archive_entries}: {r['id']}")
                scanned = scanned[:self.max_archive_entries]
            entries = sorted(scanned, key=lambda x: (
                is_system_member(x[0], r['depth'] + 1), 'firmware' not in x[0].lower(), x[0]))
            for name, start, size in entries:
                if not self.allow_member(name, r['depth'] + 1):
                    if not is_system_member(name, r['depth'] + 1):
                        extraction_issue(r, 'member_limit', name)
                        self.warnings.append('member count budget reached: ' + r['id'])
                        break
                    continue
                child(data[start:start+size], name, kind, start)
            return
        if self.zip_archive(r, data, child):
            return
        for kind in ['gzip', 'zlib', 'xz', 'lzma', 'lz4', 'deflate']:
            try:
                self.unpack_stream(r, data, child, kind, outer=True)
                return
            except (ValueError, EOFError, lzma.LZMAError, zlib.error, RuntimeError, ImportError):
                pass
        if data.startswith(b'MZ'):
            try:
                import pefile
                pe = pefile.PE(data=data, fast_load=False)
                def resources(node):
                    for entry in node.entries:
                        if hasattr(entry, 'directory'):
                            resources(entry.directory)
                        elif hasattr(entry, 'data'):
                            d = entry.data.struct
                            child(pe.get_data(d.OffsetToData, d.Size), f'pe_resource_{d.OffsetToData}.bin', 'pe_resource')
                if hasattr(pe, 'DIRECTORY_ENTRY_RESOURCE'):
                    resources(pe.DIRECTORY_ENTRY_RESOURCE)
                off = pe.get_overlay_data_start_offset()
                if off:
                    child(data[off:], 'pe_overlay.bin', 'pe_overlay', off)
                pe.close()
            except Exception as e:
                self.warnings.append(f"{r['id']}: PE resources: {e}")
        if data.startswith(b'7z\xbc\xaf\x27\x1c') or b'CD001' in data[32768:34816] or data.startswith(b'MZ'):
            try:
                self.sevenzip(r, iso=iso_offsets(data))
                if r['children']:
                    r['container'] = '7z'
                    return
            except Exception as e:
                self.warnings.append(f"{r['id']}: 7z: {e}")
        if not r['children'] and self.carve_updates(r, data, child):
            return
        # A checksummed directory in a wrapper can also contain aligned reset
        # vectors. Splitting on those first drops the loader and its provenance.
        if not r['children'] and r['role'] == 'unknown' and self.vector_banks(r, data, child):
            r.update(collect(data, r))
            return
        self.carve_files(r, data, child)
        if data.startswith(tuple(MAGICS[k] for k in ('gzip', 'xz', 'lz4', '7z'))):
            r['container'] = 'compressed'
            return
        if r['children'] or r['role'] != 'unknown':
            return
        # Structural readers and native stream checks run first. A small
        # section can contribute to the aggregate stop even below 64 KiB.
        self.profile_leaf(r, data)
        identify = prefix_candidates if representation.uniform_payload(r) else raw_candidates
        candidates = identify(data, self.config.get('max_candidates', 8))
        if candidates:
            import yaml
            from .common import RESOURCES
            if candidates[0].get('code_scope'):
                r['transport_metadata'] = dict(code_scope=candidates[0]['code_scope'])
            for family in yaml.safe_load((RESOURCES / 'controllers.yaml').read_text())['families']:
                if family['match'].encode() in data or family['match'] in str(self.config.get('controller', '')):
                    r['family_hint'] = family['match']
                    candidates.sort(key=lambda c: c['language'].split(':')[0] not in family['languages'])
                    break
            r['analysis'] = {'format': 'raw', 'candidates': candidates, 'load_status': 'unconfirmed'}
        elif peer := required_peer(data):
            r['transport_metadata'] = dict(required_peer=peer)
        elif not r.get('container') and not r.get('transport_metadata') and not r.get('extraction_issues'):
            self.registered_transport(r, data, child, fallback=True)

    def extract(self, source):
        source = Path(source)
        if source.stat().st_size > self.max_file:
            raise ValueError('input exceeds max_file_bytes')
        self.add(source.read_bytes(), source.name)
        if not self.records:
            raise ValueError('empty firmware image')
        if 'max_depth' not in self.config:
            self.max_depth = self.decoders.package_depths.get(self.records[0]['sha256'], self.max_depth)
        for r in self.queue:
            self.expand(r)
        pending = len(self.queue)
        if directory := self.config.get('decoded_dir'):
            from .containers.target_workspace import supplied_payloads
            if any(self.config.get(k) for k in ('decoded', 'decoder', 'decode_member')):
                raise ValueError('choose one source for decoded data')
            if self.config.get('max_candidates', 8) > 0:
                pair_archived_banks(self.records)
            for record, path in supplied_payloads(self.classify(automatic_only=True), directory):
                self.attach_payload(record, path, 'provided_decoded')
        elif self.config.get('decoded') or self.config.get('decoder'):
            self.decode_member()
        while pending < len(self.queue):
            self.expand(self.queue[pending])
            pending += 1
        if self.config.get('max_candidates', 8) > 0:
            pair_archived_banks(self.records)
        by_member = bindings(self.records)
        for record in self.records:
            if record['id'] in by_member:
                record['releases'] = by_member[record['id']]
        for r in self.leaves():
            self.profile_leaf(r)

    def leaves(self):
        return [r for r in self.records if not r['children'] and r.get('role', 'unknown') == 'unknown'
                and not r.get('container')]

    @staticmethod
    def profile_leaf(r, data=None):
        if ('profile' not in r and r['size'] >= representation.MIN_SAMPLE
                and r['entropy'] >= representation.PROFILE_MIN and (r['analysis'] or {}).get('format') != 'elf'):
            r['profile'] = representation.describe_file(r['path']) if data is None else representation.describe(data)

    def run(self, source):
        self.extract(source)
        return self.classify()

    def classify(self, *, automatic_only=False):
        # A map override may point to a later, externally supplied artifact.
        config = {} if automatic_only else self.config
        leaves = self.leaves()
        modules = [r for r in self.records if r.get('role', 'unknown') == 'unknown' and r['analysis'] and (r['analysis']['format'] == 'elf' or not r['children'])]
        opaque = representation.suspect_payloads(leaves)
        modules = [r for r in modules if r not in opaque]
        # A map hint cannot make opaque bytes readable. Check the same signal
        # as publication before an override can turn a small header into code.
        if not modules and config.keys() & {'hint', 'override', 'module_overrides', 'hypothesis', 'hypotheses'}:
            automatic = self._result(modules, opaque)
            rows = artifact_records(automatic, artifact_coverage(automatic, ()), ())
            risk = representation.encryption_risk(rows, ())
            if automatic['status'] == 'key_required' or risk and risk['action'] == 'stop':
                self.warnings.append('ISA and load-map hints ignored until a readable payload is available')
                return automatic
        override = config.get('override')
        targeted = dict(config.get('module_overrides', {}))
        hypotheses = dict(config.get('hypotheses', {}))
        if 'hypothesis' in config:
            hm, hc = config['hypothesis']
            hypotheses[hm] = hc
        if override or targeted:
            raw = {r['id']: r for r in leaves if r not in opaque and r['method'] != 'unverified_extent' and
                   not (r['analysis'] and r['analysis']['format'] == 'elf')}
            if override:
                if targeted:
                    raise ValueError('choose either a single ISA/base override or module overrides')
                if len(raw) > 1:
                    plausible = [r for r in raw.values() if r['analysis']]
                    if len(plausible) == 1:
                        raw = {plausible[0]['id']: plausible[0]}
                if not raw and opaque and modules:
                    self.warnings.append('ISA/base override ignored. Only the ELF modules are readable.')
                elif not raw:
                    raise ValueError('ISA/base override requires a raw image with a readable representation')
                preferred = sorted(raw.values(), key=lambda r: (not r['analysis'], -r['size']))
                targeted = {r['id']:override for r in preferred[:8]}
            for mid, settings in targeted.items():
                if mid in hypotheses:
                    continue
                if mid not in raw:
                    raise ValueError(f'{mid}: override requires a readable raw leaf')
                record = raw[mid]
                ranges = record.get('address_records', {}).get('ranges', [])
                size = ranges[-1]['address']+ranges[-1]['size']-ranges[0]['address'] if ranges else record['size']
                candidate = override_candidate(size=size, **settings)
                data = Path(record['path']).read_bytes()
                addresses = sorted({w for t in pointer_tables(data, candidate['endian']) for w in t['targets']
                                    if candidate['base'] <= w < candidate['base']+len(data)})
                if len(addresses) >= 3 and not ranges:
                    sampled = addresses[::max(1,len(addresses)//16)][:16]
                    if settings.get('entry') is None and not any(data[:64]):
                        candidate['entry'] = sampled[0]
                    candidate['seeds'] = list(dict.fromkeys([candidate['entry'], *sampled]))
                variants = [candidate]
                if settings['isa'].lower() == 'arc':
                    variants = [dict(candidate, language=candidate['language'].replace('ARCompact', family)) for family in ARC]
                automatic = (record['analysis'] or {}).get('candidates', [])
                matching = {(v['language'],v['base']):v for v in variants}
                for c in automatic:
                    key = c['language'], c['base']
                    if key in matching:
                        enriched = dict(c, override=True)
                        if settings.get('entry') is not None:
                            target = matching[key]['entry']
                            seeds = list(dict.fromkeys([target, *c['seeds']]))
                            enriched.update(entry=target, seeds=seeds, entry_points=seeds)
                        matching[key] = enriched
                variants = list(matching.values()) + [c for c in automatic if (c['language'],c['base']) not in matching]
                record['analysis'] = {'format': 'raw', 'candidates': variants, 'load_status': 'user_override'}
                if record not in modules:
                    modules.append(record)
            modules.sort(key=lambda r: int(r['id'][1:]))
        hint = config.get('hint')
        if hint:
            raw = [r for r in leaves if r not in opaque and r['method'] != 'unverified_extent'
                   and (r['analysis'] or {}).get('format') != 'elf']
            if not raw:
                raise ValueError('ISA/base hint requires a raw image')
            for r in raw:
                if r['id'] in hypotheses:
                    continue
                candidates = (r['analysis'] or {}).get('candidates', [])
                if 'address_records' in r and not hint['isa']:
                    continue
                if hint['isa']:
                    alias = override_candidate(hint['isa'], 0, r['size'], hint['endian'])
                    priority = [c for c in candidates if c['language']==alias['language']]
                else:
                    priority = [dict(c, base=hint['base'], entry=c['entry']+hint['base']-c['base'],
                                     seeds=[e+hint['base']-c['base'] for e in c['seeds']])
                                for c in candidates if 'regions' not in c]
                    if not priority and candidates:
                        priority = [dict(c, base=hint['base'], regions=[dict(r, va=r['va']+hint['base']-c['base'])
                                    for r in c['regions']], entry=c['entry']+hint['base']-c['base'],
                                    entry_points=[e+hint['base']-c['base'] for e in c['seeds']])
                                    for c in candidates if 'regions' in c]
                if hint['isa'] and not priority:
                    for c in candidates:
                        if c['isa'] != alias['isa']:
                            priority.append(dict(alias, base=c['base'], entry=c['entry'], seeds=c['seeds'],
                                                 regions=c.get('regions') or [region(0,r['size'],c['base'])]))
                if priority:
                    r['analysis']['candidates'] = priority + [c for c in candidates if c not in priority]
        for mid, candidate in hypotheses.items():
            r = next((r for r in self.records if r['id']==mid and r not in opaque and r['method'] != 'unverified_extent' and
                      r.get('role','unknown')=='unknown' and not r.get('container')), None)
            if r is None or (r['analysis'] or {}).get('format') == 'elf':
                raise ValueError('probe requires a raw controller candidate')
            r['analysis'] = dict(format='raw', candidates=[dict(candidate, explicit=True)], load_status='unconfirmed')
            if r not in modules:
                modules.append(r)
        for r in modules:
            if 'address_records' in r:
                r['analysis']['candidates'] = [
                    record_map.constrain(c, r['address_records'], r['size']) for c in r['analysis']['candidates']]
        modules.sort(key=lambda r: int(r['id'][1:]))
        return self._result(modules, opaque)

    def _result(self, modules, opaque):
        if modules:
            status = 'ready'
        elif any(r.get('key_required') for r in self.records):
            status = 'key_required'
        elif any(r.get('directory') or r.get('container') in ('phison_code_blocks', 'fluf002', *HYNIX_CONTAINERS)
                 for r in self.records):
            status = 'package_format_unresolved'
        elif any(r.get('container') and not r['children'] for r in self.records):
            status = 'compressed_payload_unresolved'
        elif opaque:
            status = 'representation_unresolved'
        elif any(r.get('payload_boundary') for r in self.records):
            status = 'package_format_unresolved'
        else:
            status = 'unrecognized_payload'
        return {'status': status,
                'modules': modules, 'opaque': [r['id'] for r in opaque], 'artifacts': self.records,
                'warnings': self.warnings, 'skipped_system_files': self.skipped_system,
                'unplaced': [dict(module=r['id'], **span) for r in self.records for span in r.get('unplaced', [])],
                'unresolved_packages': [r['id'] for r in self.records if r.get('payload_boundary') and not r['children']]}
