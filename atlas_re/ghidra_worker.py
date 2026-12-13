"""One JVM owns all temporary programs. Loopback RPC is bridged to stdio MCP."""
import argparse
import contextlib
import hmac
import json
import os
import secrets
import re
import shutil
import tempfile
import fnmatch
import itertools
from collections import defaultdict
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from .mapping.load_map import normalize, pointer_tables
from .analysis.linked_calls import direct_calls, final_calls, peer_module, uses_peer
from .workflow.audit import function_limit, opened_in_pass, remaining_openings
from .common import SUBSYSTEMS, sha, digest, read_json, write_json
from .cli.progress import emit


def is_comparison(ins):
    flow = ins.getFlowType()
    mnemonic = str(ins.getMnemonicString()).lower()
    base, _, suffix = mnemonic.partition('.')
    return (bool(flow.isConditional() and flow.isJump())
            or base.startswith(('cmp', 'cmn', 'tst', 'btst', 'test', 'teq', 'rcmp'))
            or 'f' in suffix.split('.'))


def full_probe_block(candidate):
    """Follow reachable branches across a small, single file-backed ARM block."""
    regions = candidate.get('regions', [])
    return (len(regions) == 1 and candidate.get('isa') == 'ARM'
            and max(len(set(candidate.get(k, ()))) for k in ('pointer_targets', 'addressed_calls')) >= 3
            and 0 < regions[0]['file_size'] == regions[0]['memory_size'] <= 16384)


def select_candidate(scores, margin=.25):
    scores = sorted(scores, key=lambda x: -x['score'])
    if not scores: return None

    def regions(candidate):
        return {(r['file_offset'], r['file_size'], r['va'], r['memory_size'], r['permissions'])
                for r in candidate.get('regions', [])}

    winner = scores[0]
    a = winner['candidate']
    a_regs = regions(a)
    a_sites = {tuple(site) for site in winner.get('decoded_sites', [])}
    a_edges = {tuple(edge) for edge in winner.get('unmapped_flow_edges', [])}
    a_decoded = {tuple(edge) for edge in winner.get('decoded_flow_edges', [])}
    for other in scores[1:]:
        if winner['score'] - other['score'] >= margin:
            break
        b = other['candidate']
        same_arm_map = (a['isa'] == b['isa'] == 'ARM' and a['base'] == b['base']
                        and a['endian'] == b['endian'] and a.get('regions') == b.get('regions'))
        if same_arm_map:
            continue
        b_regs = regions(b)
        common_src = a_sites & {tuple(site) for site in other.get('decoded_sites', [])}
        a_bad = {edge for edge in a_edges if edge[:2] in common_src}
        b_bad = {tuple(edge) for edge in other.get('unmapped_flow_edges', [])
                 if tuple(edge[:2]) in common_src}
        # A file offset can be decoded at more than one VA. The same source
        # instruction must still reference the target in the winning map.
        resolved_superset = (
            a['language'] == b['language']
            and a['endian'] == b['endian']
            and bool(b_regs)
            and b_regs <= a_regs
            and a_bad < b_bad
            and (b_bad - a_bad) <= a_decoded
        )
        if not resolved_superset:
            return None
    return a


def instruction_references(listing, ins):
    """Keep the original instruction as witness and record the actual intermediate VA."""
    # The evidence format represents a VA in the module's code space.
    # An 8051 SFR at 0x80 must never prove a reference to CODE:0080.
    space = ins.getAddress().getAddressSpace()
    for ref in ins.getReferencesFrom():
        target = ref.getToAddress()
        if not target.isMemoryAddress() or target.getAddressSpace() != space:
            continue
        source = int(ins.getAddress().getOffset())
        slot = int(target.getOffset())
        yield {'from': source, 'to': slot, 'type': str(ref.getReferenceType())}
        if not ref.getReferenceType().isData():
            continue
        data = listing.getDefinedDataAt(target)
        if data is None:
            continue
        for outgoing in data.getReferencesFrom():
            dest = outgoing.getToAddress()
            if (outgoing.getReferenceType().isData() and dest.isMemoryAddress()
                    and dest.getAddressSpace() == space):
                yield {'from': source, 'via': slot, 'to': int(dest.getOffset()),
                       'type': str(outgoing.getReferenceType())}


class Backend:
    progress = None

    def __init__(self, work, config, triage):
        import pyghidra
        self.pg = pyghidra
        pyghidra.start(install_dir=Path(config['install_dir']) if config.get('install_dir') else None)
        from ghidra.util.task import TaskMonitor
        self.monitor = TaskMonitor.DUMMY
        self.work = Path(work); self.config = config; self.triage = triage
        self.stack = contextlib.ExitStack(); self.programs = {}; self.selected = {}; self.requested = set()
        self.project_root = Path(self.stack.enter_context(tempfile.TemporaryDirectory(prefix="atlas-ghidra-")))
        self.frozen = False
        self.observed_names = {}; self.index_cache = {}
        self.active_pass = None
        self.search_calls = []
        self.raw_string_cache = {}
        self.candidate_indexes = {}
        self.landmark_cache = {}
        self.decompiled = {}
        self.page_cache = None
        self.scalar_cache = {}; self.top_cache = {}; self.unmapped_cache = {}
        self.evidence = self.work / 'evidence'; self.evidence.mkdir(exist_ok=True)
        self.probes = []

    @contextlib.contextmanager
    def program_context(self, module, suffix, candidate):
        from ghidra.program.flatapi import FlatProgramAPI
        from java.io import File
        location = self.project_root
        # Two inputs can have the same leaf name in different extraction
        # directories. Never reuse imported file bytes across identities.
        source = Path(module['path'])
        checksum = module.get('sha256') or sha(source)
        if not re.fullmatch('[a-f0-9]{64}', checksum):
            raise ValueError('invalid program digest')
        binary = location / (checksum + source.suffix)
        if not binary.exists():
            shutil.copyfile(source, binary)
            if sha(binary) != checksum:
                binary.unlink()
                raise ValueError('imported program differs from the selected artifact')
        with self.pg.open_project(location, module['id'] + suffix, create=True) as project:
            if candidate:
                from ghidra.program.database import ProgramDB
                from ghidra.program.model.lang import LanguageID
                from ghidra.program.util import DefaultLanguageService
                from java.io import FileInputStream
                from java.lang import Object
                language = DefaultLanguageService.getLanguageService().getLanguage(LanguageID(candidate['language']))
                consumer = Object()
                raw = ProgramDB('firmware', language, language.getDefaultCompilerSpec(), consumer)
                try:
                    with self.pg.transaction(raw, 'Register immutable source bytes'):
                        with FileInputStream(str(binary)) as stream:
                            raw.getMemory().createFileBytes(binary.name, 0, binary.stat().st_size, stream, self.monitor)
                    project.getProjectData().getRootFolder().createFile('firmware', raw, self.monitor)
                finally:
                    raw.release(consumer)
            else:
                loader = self.pg.program_loader().source(File(str(binary))).project(project).name('firmware')
                with loader.load() as loaded:
                    loaded.save(self.monitor)
            with self.pg.program_context(project, '/firmware') as program:
                yield FlatProgramAPI(program)

    @staticmethod
    def languages():
        from ghidra.program.util import DefaultLanguageService
        return sorted(str(d.getLanguageID()) for d in
                      DefaultLanguageService.getLanguageService().getLanguageDescriptions(False))

    def map_blocks(self, api, candidate):
        p = api.getCurrentProgram()
        memory = p.getMemory()
        backing = memory.getAllFileBytes().get(0)
        p.setImageBase(api.toAddr(hex(candidate['base'])), True)
        for i, r in enumerate(candidate['regions']):
            address = api.toAddr(hex(r['va']))
            size = r['file_size']
            blocks = []
            if size:
                blocks.append(memory.createInitializedBlock(f'region{i}', address, backing,
                              r['file_offset'], size, False))
            if r['memory_size'] > size:
                blocks.append(memory.createUninitializedBlock(f'bss{i}', address.add(size),
                              r['memory_size']-size, False))
            for block in blocks:
                block.setRead('r' in r['permissions'])
                block.setWrite('w' in r['permissions'])
                block.setExecute('x' in r['permissions'])

    def open(self, module, suffix, candidate=None, *, timeout=None):
        from ghidra.program.util import GhidraProgramUtilities
        if candidate and candidate['language'] not in self.languages():
            raise ValueError('ISA_UNAVAILABLE: ' + candidate['language'])
        ctx = self.program_context(module, suffix, candidate)
        api = ctx.__enter__()
        try:
            p = api.getCurrentProgram()
            if candidate:
                from java.math import BigInteger
                with self.pg.transaction(p, 'Set candidate load address and entry points'):
                    self.map_blocks(api, candidate)
                    reg = p.getRegister('TMode') if candidate['isa'] == 'ARM' else None
                    if reg:
                        for entry in candidate['seeds']:
                            addr = api.toAddr(hex(entry))
                            thumb = candidate.get('seed_modes', {}).get(str(entry), candidate['thumb'])
                            p.getProgramContext().setValue(reg, addr, addr, BigInteger.ONE if thumb else BigInteger.ZERO)
                    follow_block = full_probe_block(candidate)
                    for entry in candidate['seeds']:
                        addr = api.toAddr(hex(entry))
                        if suffix.startswith('_probe'):
                            from ghidra.app.cmd.disassemble import DisassembleCommand
                            from ghidra.program.model.address import AddressSet
                            block = p.getMemory().getBlock(addr)
                            last = block.getEnd()
                            window = (AddressSet(block.getStart(), last) if follow_block else
                                      AddressSet(addr, addr.add(min(127, last.subtract(addr)))))
                            DisassembleCommand(addr, window, True).applyTo(p, self.monitor)
                        else:
                            api.disassemble(addr)
                        if p.getListing().getInstructionAt(addr):
                            p.getSymbolTable().addExternalEntryPoint(addr)
                            api.createFunction(addr, None)
            if suffix.startswith('_probe'):
                return ctx, api
            monitor = self.pg.task_monitor(timeout if timeout is not None else self.config.get('analysis_timeout', 120))
            from ghidra.app.plugin.core.analysis import AutoAnalysisManager
            from ghidra.app.script import GhidraScriptUtil
            GhidraScriptUtil.acquireBundleHostReference()
            try:
                with self.pg.transaction(p, 'Analyze imported firmware'):
                    manager = AutoAnalysisManager.getAnalysisManager(p)
                    manager.initializeOptions(); manager.reAnalyzeAll(None)
                    manager.startAnalysis(monitor, True)
                    if monitor.isCancelled():
                        raise TimeoutError('Ghidra analysis timed out')
                    GhidraProgramUtilities.markProgramAnalyzed(p)
            finally:
                monitor.cancel()
                GhidraScriptUtil.releaseBundleHostReference()
            return ctx, api
        except BaseException:
            ctx.__exit__(None, None, None)
            raise

    def score_probe(self, module, candidate, api, data, table_cache):
        p = api.getCurrentProgram(); listing = p.getListing()
        instructions = list(listing.getInstructions(True))

        def to_file_off(va):
            for r in candidate['regions']:
                if r['va'] <= va < r['va'] + r['file_size']:
                    return r['file_offset'] + va - r['va']
            return None
        offsets = {int(ins.getAddress().getOffset()): int(ins.getLength()) for ins in instructions}
        decoded_sites = {va: off for va in offsets if (off := to_file_off(va)) is not None}
        count = len(instructions)
        manager = p.getFunctionManager()
        functions = int(manager.getFunctionCount())
        flow = [ref for ins in instructions for ref in ins.getReferencesFrom()
                if ref.getReferenceType().isFlow()]
        refs = mapped = unmapped_flow = 0
        unmapped_edges, decoded_edges = set(), set()
        memory = p.getMemory()
        for ref in flow:
            target = ref.getToAddress()
            block = memory.getBlock(target)
            executable = bool(block and block.isExecute())
            decoded = listing.getInstructionAt(target) is not None
            refs += decoded
            mapped += executable
            if not target.isMemoryAddress():
                continue
            unmapped_flow += block is None
            source_va = int(ref.getFromAddress().getOffset())
            source_off = decoded_sites.get(source_va)
            if source_off is None:
                continue
            edge = (source_off, source_va, int(target.getOffset()))
            if block is None:
                unmapped_edges.add(edge)
            elif executable and decoded and edge[2] in decoded_sites:
                decoded_edges.add(edge)
        unmapped_addrs = sorted({target for _, _, target in unmapped_edges})
        endian = candidate['endian']
        if endian not in table_cache:
            table_cache[endian] = {w for t in pointer_tables(data,endian) for w in t['targets']}
        targets = table_cache[endian] | set(candidate.get('pointer_targets', []))
        addressed = set()
        if candidate.get('addressed_calls') and module.get('address_records'):
            expected = set(candidate['addressed_calls'])
            for ref in flow:
                kind = ref.getReferenceType()
                target = ref.getToAddress()
                if (kind.isCall() and not kind.isComputed() and target.isMemoryAddress()
                        and int(target.getOffset()) in expected and listing.getInstructionAt(target) is not None):
                    addressed.add(int(target.getOffset()))
            targets.update(addressed)
        if candidate['isa'] == 'ARM':
            for r in candidate['regions']:
                start = r['file_offset']
                stop = start + min(256, r['file_size'])
                targets.update(int.from_bytes(data[i:i+4], endian) & ~1 for i in range(start,stop-3,4))
        # A run of 32-bit words can exceed a 16-bit program's address space.
        # Only an actual decoded site in the file can be a function hit.
        hits = [t for t in targets if t in decoded_sites and (f := manager.getFunctionAt(api.toAddr(hex(t))))
                and f.getBody().getNumAddresses() >= 4]
        windows = []
        for e in candidate['seeds']:
            if any(abs(e - w['entry']) < 64 for w in windows):
                continue
            span = min(64, int(p.getMemory().getBlock(api.toAddr(hex(e))).getEnd().subtract(api.toAddr(hex(e))))+1)
            covered = sum(n for a,n in offsets.items() if e <= a < e+span)
            windows.append(dict(entry=e, coverage=min(1, covered/span)))
        good = sum(w['coverage'] >= .25 for w in windows)
        strings = set()
        primary = p.getAddressFactory().getDefaultAddressSpace()
        for ins in instructions:
            for ref in ins.getReferencesFrom():
                if not ref.getReferenceType().isData() or ref.getToAddress().getAddressSpace() != primary:
                    continue
                target = int(ref.getToAddress().getOffset())
                for r in candidate['regions']:
                    delta = target - r['va']
                    if 0 <= delta <= r['file_size']-8:
                        off = r['file_offset']+delta
                        if re.match(rb'[ -~]{7,120}\x00', data[off:off+121]):
                            strings.add(target)
        strings = len(strings)
        from ghidra.app.decompiler import DecompInterface
        dc = DecompInterface()
        decompiled = 0
        clean_decompiles = 0
        try:
            dc.openProgram(p)
            for f in itertools.islice(manager.getFunctions(True), 4):
                dr = dc.decompileFunction(f, 3, self.monitor)
                if dr.decompileCompleted() and dr.getDecompiledFunction():
                    decompiled += 1
                    body = str(dr.getDecompiledFunction().getC())
                    if '{' in body and 'halt_baddata' not in body and 'halt_unimplemented' not in body:
                        clean_decompiles += 1
        finally:
            dc.dispose()
        score = (sum(w['coverage'] for w in windows)/len(windows)
                 + mapped/max(1,len(flow)) + min(refs,32)/32
                 + (decompiled + clean_decompiles)/8 + min(strings,4)/4
                 - 0.5 * (unmapped_flow / max(1, len(flow))))
        # A separately verified bank can resolve an external direct call.
        # Keep these edges distinct from local memory in the probe record.
        peer = peer_module(self.triage, self.selected, module, candidate)
        linked = direct_calls(api, self.programs[peer], self.selected[peer], unmapped_edges) if peer else []
        accepted = (candidate['entry'] in offsets and count >= 8 and good >= 2
                    and mapped+len(linked) >= max(2, len(flow)*.55) and decompiled and not candidate.get('base_ambiguous')
                    and (len(hits) >= 3 or strings >= 2))
        if candidate.get('addressed_calls'):
            accepted = accepted and len(addressed.intersection(hits)) >= 3
        # Generic pointer-vote probes seed Ghidra with the very addresses later
        # counted as pointer hits. A successfully decompiled seeded address is
        # not independent evidence of the base. Require actual string xrefs.
        if (not candidate.get('explicit') and not candidate.get('override') and
                candidate.get('reason','').startswith(('absolute pointer correlations','pointer/string votes'))):
            accepted = accepted and strings >= 2
        return dict(module=module['id'], candidate=candidate, score=score,
                    instructions=count, functions=functions, windows=windows,
                    flow_targets=refs, mapped_flow=mapped, unmapped_flow=unmapped_flow,
                    peer_module=peer, peer_call_edges=linked,
                    unmapped_flow_addrs=unmapped_addrs, unmapped_flow_edges=sorted(unmapped_edges),
                    decoded_sites=sorted((off, va) for va, off in decoded_sites.items()),
                    decoded_flow_edges=sorted(decoded_edges),
                    string_refs=strings, pointer_hits=len(hits), decompiled=decompiled,
                    clean_decompiles=clean_decompiles, accepted=bool(accepted))

    def analyze(self, module, candidate=None):
        """A stalled analyzer says nothing about the validity of a bank."""
        try:
            return self.open(module, '_final', candidate)
        except TimeoutError:
            if 'analysis_timeout' in self.config:
                raise
        # A cancelled project can contain partial analysis. Retry from the
        # original bytes in a fresh project before returning a hard error.
        self.probes.append(dict(module=module['id'], stage='analysis', reason='timeout_retry'))
        try:
            return self.open(module, '_retry', candidate, timeout=360)
        except TimeoutError as exc:
            raise TimeoutError(f"Ghidra timed out twice on {module['id']}, {module['name']}") from exc

    def prepare(self):
        write_json(self.work / 'languages.json', self.languages())
        # A reversed archive can put overlays before their resident. Probe
        # independent programs first. Cycles cannot confer acceptance.
        modules = sorted(self.triage['modules'], key=uses_peer)
        for number, module in enumerate(modules, 1):
            emit(self.progress, f"Ghidra {number}/{len(modules)} · {module['id']}")
            if module['analysis']['format'] == 'elf':
                try:
                    ctx, api = self.analyze(module)
                    self.stack.callback(ctx.__exit__, None, None, None)
                    self.programs[module['id']] = api
                    self.selected[module['id']] = module['analysis']
                except (TimeoutError, MemoryError):
                    raise
                except Exception as e:
                    self.probes.append({'module': module['id'], 'error': str(e)})
                continue
            scores = []
            table_cache = {}
            data = Path(module['path']).read_bytes()
            for i, candidate in enumerate(module['analysis']['candidates']):
                try:
                    candidate = normalize(candidate, module['size'])
                    ctx, api = self.open(module, '_probe_' + str(i), candidate)
                    try:
                        item = self.score_probe(module, candidate, api, data, table_cache)
                        self.probes.append(item)
                        if item['accepted']:
                            scores.append(item)
                    finally:
                        ctx.__exit__(None, None, None)
                except (TimeoutError, MemoryError):
                    raise
                except Exception as e:
                    self.probes.append({'module': module['id'], 'candidate': candidate, 'error': str(e)})
            selected = select_candidate(scores)
            if selected is None:
                if scores:
                    self.probes.append(dict(module=module['id'], reason='isa_unresolved' if
                        len({s['candidate']['language'] for s in scores})>1 else 'load_map_unresolved'))
                continue
            try:
                ctx, api = self.analyze(module, selected)
            except (TimeoutError, MemoryError):
                raise
            except Exception as exc:
                self.probes.append(dict(module=module['id'], candidate=selected, error=str(exc), stage='analysis'))
                continue
            self.stack.callback(ctx.__exit__, None, None, None)
            self.programs[module['id']] = api
            self.selected[module['id']] = dict(selected, format='raw', load_status='user_override' if selected.get('override') else 'inferred',
                regions=[dict(r, start=r['va'], size=r['memory_size']) for r in selected['regions']])
            peer = peer_module(self.triage, self.selected, module, selected)
            if peer:
                self.selected[module['id']]['linked_module'] = peer
        write_json(self.work / 'probes.json', self.probes)
        if self.programs:
            self.map_path = self.work / 'load-map.json'
            maps = {}
            summary = {}
            for mid, c in self.selected.items():
                api = self.programs[mid]
                if c['format'] == 'elf':
                    regions = [dict(file_offset=r['file_offset'], file_size=r['file_size'],
                                    va=r['start'], memory_size=r['size'], kind=r['kind'],
                                    permissions=''.join(ch for ch,bit in zip('rwx',(4,2,1)) if r['flags'] & bit))
                               for r in c['regions']]
                    thumb = c['isa']=='EM_ARM' and c['entry'] & 1
                    entries = [c['entry'] & ~1 if thumb else c['entry']]
                else:
                    regions = [{k:r[k] for k in ('file_offset','file_size','va','memory_size','kind','permissions')}
                               for r in c['regions']]
                    thumb = c['thumb']
                    entries = c['entry_points']
                maps[mid] = dict(language=str(api.getCurrentProgram().getLanguageID()), regions=regions,
                                 entry_points=entries, isa_mode='thumb' if thumb else 'default')
                if c.get('seed_modes'):
                    maps[mid]['entry_modes'] = {a:'thumb' if v else 'arm' for a,v in c['seed_modes'].items()}
                targets, banks, calls = self._unmapped_index(mid)
                if calls:
                    maps[mid]['peer'] = dict(module=c['linked_module'], calls=calls)
                alternatives = sorted(
                    ({'language': p['candidate']['language'], 'base': hex(p['candidate']['base']),
                      'score': round(p['score'], 4), 'accepted': p['accepted'],
                      'mapped_flow': p.get('mapped_flow', 0), 'unmapped_flow': p.get('unmapped_flow', 0),
                      'peer_calls': len(p.get('peer_call_edges', ())),
                      'clean_decompiles': p.get('clean_decompiles', 0)}
                     for p in self.probes if p.get('module') == mid and 'candidate' in p and 'score' in p),
                    key=lambda x: -x['score'],
                )[:6]
                summary[mid] = {
                    'language': maps[mid]['language'],
                    'alternatives': alternatives,
                    'unmapped_total': len(targets),
                    'unmapped_flow_total': sum(row['kind'] == 'flow' for row in targets),
                    'linked_module': c.get('linked_module') if calls else None,
                    'peer_calls': len(calls),
                    'top_unmapped': targets[:8],
                    'unmapped_data_banks': banks[:12],
                }
            write_json(self.map_path, maps)
            write_json(self.work / 'map-summary.json', summary)
            self.map_sha = sha(self.map_path)
            self.write_search_audit()
        if not self.programs:
            if any(p.get('reason') == 'isa_unresolved' for p in self.probes):
                raise ValueError('isa_unresolved: competing language decoders')
            if self.probes and all('ISA_UNAVAILABLE:' in p.get('error', '') for p in self.probes):
                raise ValueError('isa_unavailable: ' + json.dumps(self.probes[-8:]))
            raise ValueError('load_map_unresolved: ' + json.dumps(self.probes[-8:]))

    def api(self, module):
        return self.programs[module]

    def index(self, module):
        p = self.api(module).getCurrentProgram()
        version = int(p.getModificationNumber())
        cached = self.index_cache.get(module)
        if cached and cached[0] == version: return cached[1]
        functions = [{'address': hex(int(f.getEntryPoint().getOffset())), 'name': str(f.getName())}
                     for f in p.getFunctionManager().getFunctions(True)]
        strings = [{'address': hex(int(d.getAddress().getOffset())), 'text': str(d.getValue())}
                   for d in p.getListing().getDefinedData(True) if d.hasStringValue()]
        result = {'functions': functions, 'strings': strings}
        self.index_cache[module] = (version, result)
        return result

    def function_entries(self, module):
        return self.index(module)['functions']

    def inventory(self, module, offset=0, limit=200):
        index = self.index(module)
        limit = min(max(int(limit), 1), 500); offset = max(int(offset), 0)
        return {'module': module, 'functions': index['functions'][offset:offset+limit],
                'strings': [dict(s, text=s['text'][:500]) for s in index['strings'][offset:offset+limit]],
                'function_count': len(index['functions']), 'string_count': len(index['strings']), 'offset': offset,
                'more': offset + limit < max(len(index['functions']), len(index['strings'])),
                'regions': self.memory(module), 'load': self.selected[module]}

    def top_functions(self, module, sort_by='callers', offset=0, limit=100):
        if sort_by not in ('callers', 'callees', 'size'):
            raise ValueError('sort_by must be callers, callees, or size')
        p = self.api(module).getCurrentProgram()
        version = int(p.getModificationNumber())
        cache = getattr(self, 'top_cache', {})
        cached = cache.get(module)
        if not cached or cached[0] != version:
            rows = []
            for f in p.getFunctionManager().getFunctions(True):
                rows.append({
                    'address': hex(int(f.getEntryPoint().getOffset())),
                    'name': str(f.getName()),
                    'size': int(f.getBody().getNumAddresses()),
                    'callers': len(f.getCallingFunctions(self.monitor)),
                    'callees': len(f.getCalledFunctions(self.monitor)),
                })
            cache[module] = (version, rows)
            self.top_cache = cache
        rows = sorted(cache[module][1], key=lambda r: (-r[sort_by], -r['size'], int(r['address'], 16)))
        offset = max(0, int(offset)); limit = min(500, max(1, int(limit)))
        return {'module': module, 'sort_by': sort_by, 'functions': rows[offset:offset+limit],
                'total': len(rows), 'offset': offset, 'more': offset + limit < len(rows)}

    def _unmapped_index(self, module):
        """Return out-of-program references, data banks and confirmed calls into a peer."""
        p = self.api(module).getCurrentProgram()
        layout = getattr(self, 'selected', {}).get(module, {})
        peer = layout.get('linked_module') or layout.get('peer', {}).get('module')
        version = (int(p.getModificationNumber()),
                   int(self.api(peer).getCurrentProgram().getModificationNumber()) if peer else None)
        cache = getattr(self, 'unmapped_cache', {})
        cached = cache.get(module)
        if not cached or cached[0] != version:
            mem = p.getMemory()
            functions = p.getFunctionManager()
            grouped = {}
            banks = {}
            edges = set()
            for ins in p.getListing().getInstructions(True):
                src = int(ins.getAddress().getOffset())
                for ref in ins.getReferencesFrom():
                    to = ref.getToAddress()
                    if not to.isMemoryAddress() or mem.getBlock(to) is not None:
                        continue
                    addr = int(to.getOffset())
                    kind = 'flow' if ref.getReferenceType().isFlow() else 'data'
                    slot = grouped.setdefault((addr, kind), {'address': hex(addr), 'kind': kind, 'refs': 0, 'sample_callers': []})
                    slot['refs'] += 1
                    if peer and kind == 'flow' and ref.getReferenceType().isCall():
                        edges.add((src, addr))
                    if len(slot['sample_callers']) < 8 and hex(src) not in slot['sample_callers']:
                        slot['sample_callers'].append(hex(src))
                    if kind == 'data':
                        base = addr & ~0xffff
                        bank = banks.setdefault(base, {'targets': set(), 'refs': 0, 'callers': defaultdict(int)})
                        bank['targets'].add(addr)
                        bank['refs'] += 1
                        function = functions.getFunctionContaining(ins.getAddress())
                        if function is not None:
                            entry = int(function.getEntryPoint().getOffset())
                            bank['callers'][(entry, str(function.getName()))] += 1
            calls = final_calls(self.api(module), self.api(peer), self.selected[peer], edges) if peer else []
            for call in calls:
                slot = grouped[(call['target'], 'flow')]
                slot['linked_module'] = peer
                slot['peer_calls'] = slot.get('peer_calls', 0) + 1
            rows = sorted(grouped.values(), key=lambda x: (-x['refs'], int(x['address'], 16)))
            bank_rows = []
            for base, bank in sorted(banks.items(), key=lambda row: (-row[1]['refs'], row[0])):
                callers = sorted(bank['callers'].items(), key=lambda row: (-row[1], row[0]))[:8]
                bank_rows.append(dict(bank=hex(base), end=hex(base + 0x10000), kind='unknown',
                                      unique_targets=len(bank['targets']), refs=bank['refs'],
                                      sample_addresses=[hex(a) for a in sorted(bank['targets'])[:6]],
                                      top_callers=[dict(address=hex(entry), name=name, refs=count)
                                                   for (entry, name), count in callers]))
            cache[module] = (version, (rows, bank_rows, calls))
            self.unmapped_cache = cache
        return cache[module][1]

    def unmapped_targets(self, module, offset=0, limit=100, bank_offset=0):
        rows, bank_rows, _ = self._unmapped_index(module)
        offset = max(0, int(offset)); limit = min(500, max(1, int(limit)))
        bank_offset = max(0, int(bank_offset))
        return {'module': module, 'targets': rows[offset:offset+limit], 'total': len(rows),
                'flow_total': sum(row['kind'] == 'flow' for row in rows),
                'banks': bank_rows[bank_offset:bank_offset + 32], 'total_banks': len(bank_rows),
                'bank_offset': bank_offset, 'banks_more': bank_offset + 32 < len(bank_rows),
                'offset': offset, 'more': offset + limit < len(rows)}

    def search(self, module, kind, pattern, offset, limit, rows=None):
        if len(pattern) > 256: raise ValueError('search pattern too long')
        glob = pattern.casefold()
        if not any(ch in glob for ch in '*?['): glob = '*' + glob + '*'
        key = 'name' if kind == 'functions' else 'text'
        if rows is None:
            rows = self.index(module)[kind]
        matches = [r for r in rows if fnmatch.fnmatchcase(r[key].casefold(), glob)]
        offset = max(0, int(offset)); limit = min(500, max(1, int(limit)))
        return {'module': module, 'matches': [dict(r, **{key: r[key][:2000]}) for r in matches[offset:offset+limit]],
                'total': len(matches), 'offset': offset, 'more': offset + limit < len(matches)}

    def search_functions(self, module, pattern, offset=0, limit=100):
        return self.search(module, 'functions', pattern, offset, limit)

    def raw_strings(self, module):
        api = self.api(module)
        p = api.getCurrentProgram()
        version = int(p.getModificationNumber())
        cached = self.raw_string_cache.get(module)
        if cached and cached[0] == version:
            return cached[1]
        manager = p.getReferenceManager()
        regions = self.selected[module]['regions']
        rows = {}

        def add(va, value, defined):
            source = next((r['file_offset'] + va - r['start'] for r in regions
                           if r['start'] <= va < r['start'] + r['file_size']), None)
            rows[va] = dict(address=hex(va), file_offset=source, text=value, defined=defined,
                            xref_count=int(manager.getReferenceCountTo(api.toAddr(hex(va)))))

        for item in self.index(module)['strings']:
            add(int(item['address'], 16), item['text'], True)
        chunk_size = 1024 * 1024
        pattern = re.compile(rb'(?<![ -~])[ -~]{4,200}(?=[\r\n]{0,2}\x00)')
        for block in p.getMemory().getBlocks():
            if not block.isInitialized() or not block.isLoaded():
                continue
            block_start = block.getStart()
            start = int(block_start.getOffset())
            size = int(block.getSize())
            for pos in range(0, size, chunk_size):
                lo = max(0, pos - 1)
                hi = min(size, pos + chunk_size + 203)
                data = bytes(api.getBytes(block_start.add(lo), hi - lo))
                for match in pattern.finditer(data):
                    offset = lo + match.start()
                    va = start + offset
                    if pos <= offset < pos + chunk_size and va not in rows:
                        add(va, match.group().decode('ascii'), False)
        ordered = sorted(rows.items(), key=lambda pair: (not pair[1]['defined'], -pair[1]['xref_count'], pair[0]))
        result = [row for _, row in ordered]
        self.raw_string_cache[module] = (version, result)
        return result

    def search_strings(self, module, pattern, offset=0, limit=100, include_raw=True):
        rows = self.raw_strings(module) if include_raw else None
        return self.search(module, 'strings', pattern, offset, limit, rows)

    def search_bytes(self, module, pattern, offset=0, limit=64):
        if pattern.startswith('hex:'):
            needle = bytes.fromhex(pattern[4:].replace(' ', ''))
        else:
            needle = pattern.encode('utf-8')
        if not 1 <= len(needle) <= 256:
            raise ValueError('invalid byte pattern size')
        api = self.api(module)
        p = api.getCurrentProgram()
        offset = max(0, int(offset)); limit = min(200, max(1, int(limit)))
        hits = []
        count = 0
        chunk_size = 1024 * 1024
        overlap = len(needle) - 1
        blocks = [b for b in p.getMemory().getBlocks() if b.isInitialized() and b.isLoaded()]
        for block in blocks:
            block_start = block.getStart()
            start = int(block_start.getOffset())
            size = int(block.getSize())
            for pos in range(0, size, chunk_size):
                # The overlap supplies bytes for matches starting before the
                # next chunk; each starting position is counted exactly once.
                data = bytes(api.getBytes(block_start.add(pos), min(chunk_size + overlap, size - pos)))
                idx = 0
                while (found := data.find(needle, idx)) >= 0:
                    if offset <= count < offset + limit:
                        hits.append({'address': hex(start + pos + found), 'block': str(block.getName())})
                    count += 1
                    idx = found + 1
        return {'module': module, 'matches': hits, 'total': count, 'query': needle.hex(), 'returned': len(hits),
                'truncated': False, 'offset': offset, 'more': offset + limit < count}

    def scalar_hits(self, module, target):
        from ghidra.program.model.address import Address
        from ghidra.program.model.scalar import Scalar

        program = self.api(module).getCurrentProgram()
        version = int(program.getModificationNumber())
        cache = getattr(self, 'scalar_cache', {})
        cached_version, values = cache.get(module, (None, {}))
        if cached_version != version:
            values = {}
        if target in values:
            return values[target]
        functions = program.getFunctionManager()
        hits = []
        for ins in program.getListing().getInstructions(True):
            literal = direct_address = False
            for i in range(ins.getNumOperands()):
                for obj in ins.getOpObjects(i):
                    if isinstance(obj, Scalar) and target in (int(obj.getUnsignedValue()), int(obj.getSignedValue())):
                        literal = True
                    elif isinstance(obj, Address) and obj.isMemoryAddress() and int(obj.getOffset()) == target:
                        direct_address = True
            if literal or direct_address:
                addr = ins.getAddress()
                function = functions.getFunctionContaining(addr)
                entry = int(function.getEntryPoint().getOffset()) if function is not None else None
                # The destination of a conditional branch is not its compared operand.
                hits.append((int(addr.getOffset()), entry, literal and is_comparison(ins)))
        if len(values) >= 8:
            del values[next(iter(values))]
        values[target] = hits
        cache[module] = (version, values)
        self.scalar_cache = cache
        return hits

    def search_scalars(self, module, value, offset=0, limit=64, compare_only=False, group_by_function=True):
        target = int(value, 0)
        offset = max(0, int(offset)); limit = min(200, max(1, int(limit)))
        hits = self.scalar_hits(module, target)
        rows = [row for row in hits if row[2]] if compare_only else hits
        api = self.api(module)
        program = api.getCurrentProgram()
        listing = program.getListing()
        functions = program.getFunctionManager()

        def name(entry):
            return str(functions.getFunctionAt(api.toAddr(hex(entry))).getName()) if entry is not None else None

        def example(row):
            address, _, comparison = row
            return dict(address=hex(address), is_compare=comparison,
                        instruction=str(listing.getInstructionAt(api.toAddr(hex(address)))))

        groups = []
        matches = []
        if group_by_function:
            by_function = defaultdict(list)
            for row in rows:
                by_function[row[1]].append(row)
            ranked = sorted(by_function.items(), key=lambda item: (
                -sum(row[2] for row in item[1]), -len(item[1]), item[0] is None, item[0] or 0
            ))
            page_total = len(ranked)
            for entry, group in ranked[offset:offset+limit]:
                sample = sorted(group, key=lambda row: (not row[2], row[0]))[:3]
                identity = dict(function_address=hex(entry) if entry is not None else None, function=name(entry))
                examples = [example(row) for row in sample]
                groups.append(dict(identity, compare_hits=sum(row[2] for row in group),
                                   total_hits=len(group), examples=examples))
                matches.append(dict(identity, **examples[0]))
        else:
            page_total = len(rows)
            for row in rows[offset:offset+limit]:
                entry = row[1]
                matches.append(dict(example(row), function_address=hex(entry) if entry is not None else None,
                                    function=name(entry)))
        return dict(module=module, value=hex(target), compare_only=compare_only,
                    group_by_function=group_by_function, total=len(rows), all_total=len(hits),
                    compare_total=sum(row[2] for row in hits), page_total=page_total, returned=len(matches),
                    truncated=False, offset=offset, more=offset + limit < page_total, groups=groups, matches=matches)

    def xrefs_from(self, module, address, offset=0, limit=200):
        p = self.api(module).getCurrentProgram(); addr = self.api(module).toAddr(hex(int(address, 0)))
        refs = list(p.getReferenceManager().getReferencesFrom(addr))
        offset = max(0, int(offset)); limit = min(1000, max(1, int(limit)))
        return {'references': [{'from': hex(int(r.getFromAddress().getOffset())),
                    'to': hex(int(r.getToAddress().getOffset())), 'type': str(r.getReferenceType())}
                    for r in refs[offset:offset+limit]], 'more': offset + limit < len(refs)}

    def memory(self, module):
        p = self.api(module).getCurrentProgram()
        return [{'start': int(b.getStart().getOffset()), 'end': int(b.getEnd().getOffset()) + 1,
                 'space': str(b.getStart().getAddressSpace().getName()), 'name': str(b.getName()),
                 'initialized': bool(b.isInitialized()), 'read': bool(b.isRead()), 'write': bool(b.isWrite()),
                 'execute': bool(b.isExecute()), 'kind': 'unknown'} for b in p.getMemory().getBlocks()]

    def read_memory(self, module, address, size=64):
        api = self.api(module); size = min(max(int(size), 1), 4096)
        return {'address': address, 'bytes': bytes(api.getBytes(api.toAddr(hex(int(address, 0))), size)).hex()}

    def read_source_bytes(self, module, offset=0, size=256):
        record = next(r for r in self.triage['artifacts'] if r['id'] == module)
        offset = int(offset); size = min(max(int(size), 1), 4096)
        if not 0 <= offset < record['size']:
            raise ValueError('offset outside source file')
        with Path(record['path']).open('rb') as f:
            f.seek(offset)
            chunk = f.read(size)
        return {
            'module': module,
            'offset': offset,
            'size': len(chunk),
            'total_size': record['size'],
            'hex': chunk.hex(' '),
            'ascii': ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk),
        }

    def xrefs(self, module, address):
        p = self.api(module).getCurrentProgram(); addr = self.api(module).toAddr(hex(int(address, 0)))
        return [{'from': hex(int(r.getFromAddress().getOffset())), 'to': hex(int(r.getToAddress().getOffset())),
                 'type': str(r.getReferenceType())} for r in p.getReferenceManager().getReferencesTo(addr)]

    def function(self, module, address, offset=0, limit=64, focus=None):
        api = self.api(module); p = api.getCurrentProgram(); addr = api.toAddr(hex(int(address, 0)))
        f = p.getFunctionManager().getFunctionContaining(addr)
        if f is None:
            raise ValueError('no function at ' + address)
        entry = int(f.getEntryPoint().getOffset()); stem = f'{module}_fn_{entry:x}'
        focus_pc = int(focus, 0) if focus is not None else None
        if focus_pc is not None and offset:
            raise ValueError('supply either focus or offset')
        if not 1 <= limit <= 256 or offset < 0:
            raise ValueError('offset >= 0 and limit between 1 and 256 required')
        if focus_pc is not None:
            site = api.toAddr(hex(focus_pc))
            if not f.getBody().contains(site) or p.getListing().getInstructionAt(site) is None:
                raise ValueError('focus must be an instruction in the selected function')
        if not self.frozen:
            self.requested.add((module, hex(entry)))
            self.observed_names.setdefault((module, hex(entry)), set()).add(str(f.getName()))
        key = (module, entry, int(p.getModificationNumber()), self.frozen)
        if not self.page_cache or self.page_cache[0] != key:
            self.page_cache = key, self.function_listing(f, p, module, entry, stem)
        lines, locations, callers, callees = self.page_cache[1]
        if focus_pc is not None:
            offset = max(0, locations[focus_pc] - limit // 2)
        stop = offset + limit
        total = max(len(callers), len(callees), *(len(v) for v in lines.values()))
        return dict(module=module, address=hex(entry), function=str(f.getName()), first_line=offset+1,
                    total_lines=total, file_lines={k: len(v) for k,v in lines.items()}, next_offset=stop if stop < total else None,
                    callers=callers[offset:stop], callees=callees[offset:stop],
                    files={k: ''.join(v[offset:stop]) for k, v in lines.items()})

    def function_listing(self, f, p, module, entry, stem):
        from ghidra.app.decompiler import DecompInterface
        decomp = DecompInterface()
        try:
            decomp.openProgram(p)
            r = decomp.decompileFunction(f, 45, self.monitor)
            decompiled = r.getDecompiledFunction() if r.decompileCompleted() else None
            c = decompiled.getC() if decompiled is not None else '/* decompilation unavailable */\n'
        finally:
            decomp.dispose()
        header = f'// module: {module}; entry: {hex(entry)}; function: {f.getName()}\n'
        asm = [header.rstrip()]
        listing = p.getListing()
        locations = {}
        for ins in listing.getInstructions(f.getBody(), True):
            locations[int(ins.getAddress().getOffset())] = len(asm)
            raw = bytes(ins.getBytes()).hex()
            asm.append(f'{hex(int(ins.getAddress().getOffset()))}: {raw}  {ins}')
        texts = {stem + '.c': header + str(c), stem + '.asm': '\n'.join(asm) + '\n'}
        if not self.frozen:
            self.decompiled[stem + '.c'] = decompiled is not None
            for name, text in texts.items():
                (self.evidence / name).write_text(text, encoding='utf-8')
        callers = sorted(
            ({'address': hex(int(c_fn.getEntryPoint().getOffset())), 'name': str(c_fn.getName())}
             for c_fn in f.getCallingFunctions(self.monitor)),
            key=lambda x: int(x['address'], 16),
        )
        mem = p.getMemory()
        fm = p.getFunctionManager()
        callees = []
        seen_callees = set()
        for ins in listing.getInstructions(f.getBody(), True):
            for ref in ins.getReferencesFrom():
                if not ref.getReferenceType().isCall():
                    continue
                to = ref.getToAddress()
                if not to.isMemoryAddress():
                    continue
                to_int = int(to.getOffset())
                if to_int in seen_callees:
                    continue
                seen_callees.add(to_int)
                cf = fm.getFunctionAt(to)
                callees.append({
                    'address': hex(to_int),
                    'name': str(cf.getName()) if cf else None,
                    'mapped': mem.getBlock(to) is not None,
                })
        return {k: v.splitlines(keepends=True) for k, v in texts.items()}, locations, callers, callees

    def create_function(self, module, address, mode=None):
        if self.frozen:
            raise ValueError('snapshot is frozen')
        api = self.api(module)
        p = api.getCurrentProgram()
        raw_addr = int(address, 0)
        is_arm = str(p.getLanguage().getProcessor()) == 'ARM'
        thumb = None
        if mode is not None:
            if mode not in ('arm', 'thumb'):
                raise ValueError('mode must be arm or thumb')
            if not is_arm:
                raise ValueError('mode only valid for ARM')
            thumb = (mode == 'thumb')
        elif is_arm and (raw_addr & 1):
            thumb = True
        target = raw_addr & ~1 if is_arm else raw_addr
        addr = api.toAddr(hex(target))
        block = p.getMemory().getBlock(addr)
        # Never mutate block permissions silently; require an already-mapped executable block.
        if block is None or not block.isInitialized() or not block.isExecute():
            raise ValueError('address outside mapped executable memory (use remap to change map permissions): ' + address)
        self.candidate_indexes.pop(module, None)
        with self.pg.transaction(p, 'Agent create function'):
            if thumb is not None and (reg := p.getRegister('TMode')):
                from java.math import BigInteger
                p.getProgramContext().setValue(reg, addr, addr, BigInteger.ONE if thumb else BigInteger.ZERO)
            listing = p.getListing()
            if listing.getInstructionAt(addr) is None:
                if listing.getDefinedDataAt(addr) is not None:
                    api.clearListing(addr)
                api.disassemble(addr)
            if listing.getInstructionAt(addr) is None:
                raise ValueError('could not disassemble instructions at ' + hex(target))
            fm = p.getFunctionManager()
            f = fm.getFunctionAt(addr)
            if f is None:
                f = api.createFunction(addr, None)
            if f is None:
                f = fm.getFunctionContaining(addr)
            if f is None:
                raise ValueError('could not create function at ' + hex(target))
        entry = int(f.getEntryPoint().getOffset())
        return {
            'module': module,
            'address': hex(entry),
            'function': str(f.getName()),
            'size': int(f.getBody().getNumAddresses()),
        }

    def rename(self, module, address, name):
        if self.frozen:
            raise ValueError('snapshot is frozen')
        from ghidra.program.model.symbol import SourceType
        p = self.api(module).getCurrentProgram()
        with self.pg.transaction(p, 'Agent rename'):
            f = p.getFunctionManager().getFunctionAt(self.api(module).toAddr(hex(int(address, 0))))
            if f is None:
                raise ValueError('function entry required')
            key = (module, hex(int(f.getEntryPoint().getOffset())))
            self.observed_names.setdefault(key, set()).add(str(f.getName()))
            f.setName(name, SourceType.USER_DEFINED)
        return {'renamed': name}

    def define_struct(self, module, name, size, fields):
        from ghidra.program.model.data import (ArrayDataType, ByteDataType, WordDataType,
            DWordDataType, QWordDataType, StructureDataType, DataTypeConflictHandler)
        if not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', name) or not 1 <= size <= 1048576:
            raise ValueError('invalid structure name or size')
        types = {1: ByteDataType.dataType, 2: WordDataType.dataType,
                 4: DWordDataType.dataType, 8: QWordDataType.dataType}
        program = self.api(module).getCurrentProgram()
        layout = StructureDataType(name, size)
        end = 0
        for field in fields:
            offset, width, count = (field[k] for k in ('offset', 'width', 'count'))
            if any(type(n) is not int for n in (offset, width, count)) or width not in types:
                raise ValueError('invalid field width or count')
            if offset < end or count < 1 or offset + width * count > size:
                raise ValueError('field outside structure or overlaps previous field')
            if not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', field['name']):
                raise ValueError('invalid field name')
            dt = types[width]
            if count > 1:
                dt = ArrayDataType(dt, count, width)
            layout.replaceAtOffset(offset, dt, width * count, field['name'], None)
            end = offset + width * count
        with self.pg.transaction(program, 'Define documented structure'):
            stored = program.getDataTypeManager().addDataType(layout, DataTypeConflictHandler.REPLACE_HANDLER)
        return {'type': str(stored.getPathName()), 'size': int(stored.getLength())}

    def set_return_type(self, module, address, type_path):
        from ghidra.program.model.symbol import SourceType
        api = self.api(module)
        program = api.getCurrentProgram()
        dt = program.getDataTypeManager().getDataType(type_path)
        f = program.getFunctionManager().getFunctionAt(api.toAddr(hex(int(address, 0))))
        if dt is None or f is None:
            raise ValueError('existing type path and function entry required')
        with self.pg.transaction(program, 'Set documented return type'):
            f.setReturnType(dt, SourceType.USER_DEFINED)
        return {'address': address, 'type': str(dt.getPathName())}

    def annotate_pointer(self, module, address):
        from ghidra.program.model.data import PointerDataType
        api = self.api(module)
        addr = api.toAddr(hex(int(address, 0)))
        program = api.getCurrentProgram()
        self.candidate_indexes.pop(module, None)
        with self.pg.transaction(program, 'Type data as pointer'):
            api.clearListing(addr, addr.add(program.getDefaultPointerSize() - 1))
            api.createData(addr, PointerDataType())
        return {'address': address}

    def structure(self, module):
        from .analysis.candidate_index import build_index
        if module not in self.candidate_indexes:
            self.candidate_indexes[module] = build_index(self, module)
            self.landmark_cache.pop(module, None)
        return self.candidate_indexes[module]

    def landmark_rows(self, module):
        from .analysis.discovery import landmarks
        index = self.structure(module)
        if module not in self.landmark_cache:
            self.landmark_cache[module] = landmarks(index)
        return self.landmark_cache[module]

    def quick_anchors(self,module,limit=2):
        from .analysis.discovery import quick_anchors
        return quick_anchors(self,module,limit)

    def mechanism_map(self, module, offset=0, limit=8):
        if offset < 0 or not 1 <= limit <= 24:
            raise ValueError('offset >= 0 and limit between 1 and 24 required')
        groups = self.landmark_rows(module)
        opened = {a for m, a in self.requested if m == module}
        # Stable order within the session; coverage changes, cursors do not.
        page = [dict(g, opened=sum(a in opened for a in g['members'])) for g in groups[offset:offset+limit]]
        return dict(module=module, entries=len(self.structure(module)[0]), groups=len(groups),
                    next_offset=offset + limit if offset + limit < len(groups) else None, landmarks=page)

    def call_route(self, module, address, target):
        from .analysis.discovery import call_route
        return call_route(self.structure(module)[0], int(address, 0), int(target, 0))

    def state_changes(self,module,address,offset=0,limit=8):
        from .analysis.effects import effects
        return effects(self,module,address,offset,limit)

    def object_paths(self,module,address,offset=0,limit=12):
        from .analysis.effects import object_paths
        return object_paths(self,module,address,offset,limit)

    def operand_slice(self, module, address):
        from .analysis.operand_slice import local_slice
        return local_slice(self, module, address)

    def access_sites(self, module, address, offset=0, limit=16):
        if offset < 0 or not 1 <= limit <= 64:
            raise ValueError('offset >= 0 and limit between 1 and 64 required')
        api = self.api(module)
        p = api.getCurrentProgram()
        obj = api.toAddr(hex(int(address, 0)))
        refs = p.getReferenceManager().getReferencesTo(obj)
        page = []
        for ref in itertools.islice(refs, offset, offset + limit + 1):
            site = ref.getFromAddress()
            fn = p.getFunctionManager().getFunctionContaining(site)
            page.append(dict(site=hex(int(site.getOffset())), kind=str(ref.getReferenceType()),
                             entry=hex(int(fn.getEntryPoint().getOffset())) if fn else None))
        return dict(object=address, sites=page[:limit], next_offset=offset+limit if len(page)>limit else None)

    def candidate_scan(self, module, subsystem, address=None, tables=None, hints=None, follow_ups=None):
        from .analysis.candidate_index import computed_references, neighbors, ranked, store_bases
        if subsystem not in (*SUBSYSTEMS, 'other'):
            raise ValueError('unknown candidate subsystem')
        index = self.structure(module)
        if address is not None:
            rows, users = index
            source = int(address, 0)
            targets = {int(t, 0) for t in (follow_ups or [])}
            wanted = {int(t, 0) for t in (tables or [])}
            def resolve(entry):
                row = rows[entry]
                if row.get('resolved'):
                    return
                data, flows = computed_references(self, module, entry)
                for table in data:
                    users[table].add(entry)
                row['data'].update(data)
                for dest in flows.intersection(rows) - {entry}:
                    row['calls'].add(dest)
                    rows[dest]['callers'].add(entry)
                row['resolved'] = True
            if wanted - rows[source]['data'] or targets - rows[source]['calls'] - rows[source]['callers']:
                resolve(source)
                for dest in targets.intersection(rows):
                    resolve(dest)
            return neighbors(index, address, tables or [], lambda addr: store_bases(self, module, addr), subsystem)
        result = ranked(index, subsystem)
        if subsystem not in ('gc', 'host_and_cache', 'other'):
            # Prefer a matching shape close to independent textual evidence to
            # the same ubiquitous loop in an unrelated neighborhood.
            groups = {a: g for g in self.landmark_rows(module) for a in g['members']}
            for row in result:
                group = groups[row['address']]
                row['neighborhood'] = group['entry']
                if (all(r.startswith('shape: ') for r in row['reasons']) and
                        any(t.startswith(subsystem + ':') for t in group['terms'])):
                    row['score'] += 3
                    row['reasons'].append('near token in neighborhood ' + group['entry'])
        if subsystem == 'other':
            # Explore residual neighborhoods, not just mechanisms on a wordlist.
            opened = {a for m, a in self.requested if m == module}
            known = {r['address'] for r in result}
            for g in self.landmark_rows(module):
                remaining = [a for a in g['members'] if a not in opened and a not in known]
                if not remaining:
                    continue
                why = 'residual neighborhood ' + g['entry']
                result.append(dict(address=remaining[0], reasons=[why, *g['shapes']],
                                   score=int(not opened.intersection(g['members']))))
        if hints:
            existing = {row['address']: row for row in result}
            api = self.api(module)
            manager = api.getCurrentProgram().getFunctionManager()
            for hint in hints:
                function = manager.getFunctionContaining(api.toAddr(hex(int(hint['address'], 0))))
                if function is None:
                    continue
                addr = hex(int(function.getEntryPoint().getOffset()))
                if addr not in existing:
                    existing[addr] = dict(address=addr, score=0, reasons=[])
                    result.append(existing[addr])
                reason = 'inventory: ' + str(hint.get('reason', ''))[:240]
                if reason not in existing[addr]['reasons']:
                    existing[addr]['reasons'].append(reason)
        return result

    def subsystem_leads(self, strategy="ranked"):
        from .workflow.candidates import lead_count, ranked_leads
        if self.active_pass not in (*SUBSYSTEMS, 'other'):
            raise ValueError('begin a subsystem pass first')
        meta = read_json(self.work / 'meta.json')
        if strategy not in ('ranked', 'mixed'):
            raise ValueError('strategy must be ranked or mixed')
        opened = opened_in_pass(self.search_calls, self.active_pass)
        remaining = remaining_openings(function_limit(meta, self.active_pass), opened)
        ranked = ranked_leads(self.work, meta['modules'], self.active_pass, remaining, opened, scan=self.candidate_scan)
        if strategy == 'ranked' or remaining == 0:
            return ranked
        from .analysis.discovery import mixed_starts
        indexes = {m: self.structure(m)[0] for m in meta['modules']}
        return mixed_starts(ranked, indexes, lead_count(remaining), opened)

    def path_neighbors(self, module, address, table=None):
        if self.active_pass not in (*SUBSYSTEMS, 'other'):
            raise ValueError('begin a subsystem pass first')
        edges = self.candidate_scan(module, self.active_pass, address, [table] if table else [])
        def priority(item):
            _, why = item
            return (not any(r.startswith('store address uses ') for r in why),
                    not any(r.startswith('also called by ') for r in why), -len(why))
        ranked = sorted(edges.items(), key=priority)
        return dict(total=len(edges), neighbors=dict(ranked[:12]))

    def begin_pass(self, name):
        if name not in SUBSYSTEMS and name not in ('inventory', 'other'):
            raise ValueError('unknown pass: ' + name)
        self.active_pass = name
        self.write_search_audit()
        from .analysis.objectives import pass_objectives
        return dict(active_pass=name, objectives=pass_objectives(name))

    def stage_report(self, section, report):
        from .workflow.pass_result import stage_report
        if self.active_pass != section:
            raise ValueError('report does not match the active pass')
        return stage_report(self.work, section, report)

    def write_search_audit(self):
        counts = {mid: int(api.getCurrentProgram().getFunctionManager().getFunctionCount())
                  for mid, api in self.programs.items()}
        write_json(self.work / 'search-audit.json',
                   dict(active_pass=self.active_pass, function_counts=counts, calls=self.search_calls))

    def record_search_call(self, method, params, result=None, *, error=None):
        event = {'pass': self.active_pass, 'method': method, 'module': params.get('module'), 'params': params}
        if error is not None:
            event['error'] = str(error)[:300]
        elif method == 'function':
            event['opened_address'] = result['address']
            if 'total_lines' in result:
                event.update(first_line=result['first_line'], total_lines=result['total_lines'],
                             next_offset=result['next_offset'])
        elif method == 'object_paths':
            event['returned'] = len(result['paths'])
        elif method == 'access_sites':
            event['returned'] = len(result['sites'])
        elif method == 'read_memory':
            event['returned_bytes'] = len(result['bytes']) // 2
        elif method in ('search_scalars', 'search_bytes'):
            event.update(query=result['value'] if method == 'search_scalars' else result['query'],
                         compare_only=result.get('compare_only', False),
                         group_by_function=result.get('group_by_function', False),
                         offset=result['offset'], returned=result['returned'],
                         page_total=result.get('page_total', result['total']), capped=result['truncated'])
        if isinstance(result, dict):
            event.update(more=result.get('more', False), truncated=result.get('truncated', False))
        self.search_calls.append(event)
        self.write_search_audit()

    def unfreeze(self):
        if not getattr(self, 'live_checkpoint', False) and hasattr(self, 'map_sha'):
            from .workflow.live_checkpoint import save_ready
            save_ready(self)
        self.frozen = False
        return {'frozen': False}

    def status(self):
        return {'frozen': self.frozen}

    def freeze(self):
        if sha(self.map_path) != self.map_sha:
            raise ValueError('confirmed load map changed')
        if self.frozen:
            return read_json(self.work / 'ghidra-export.json')
        selected = sorted(self.requested)
        self.page_cache = None  # Recompute every inspected function with final names and types.
        for module, address in sorted(selected):
            self.function(module, address)
        export = {'schema_version': 2, 'report_contract': 2, 'load_map_path': str(self.map_path),
                  'load_map_sha256': self.map_sha, 'source_sha256': self.triage['artifacts'][0]['sha256'],
                  'modules': {}, 'evidence': {}}
        static_data = not getattr(self, 'verify_restore', False) or getattr(self, 'restore_static_data', False)
        if static_data:
            export['static_data_version'] = 1
        for number, (module, api) in enumerate(self.programs.items(), 1):
            emit(self.progress, f'ASM {number}/{len(self.programs)} · {module}')
            p = api.getCurrentProgram()
            primary = str(p.getAddressFactory().getDefaultAddressSpace().getName()) if static_data else None
            record = next(r for r in self.triage['artifacts'] if r['id'] == module)
            data = Path(record['path']).read_bytes()
            ranges = self.memory(module)
            backed = []
            for block in ranges:
                if not block['initialized'] or (static_data and block['space'] != primary):
                    continue
                for seg in self.selected[module]['regions']:
                    lo = max(block['start'], seg['start'])
                    hi = min(block['end'], seg['start'] + seg['file_size'])
                    if lo >= hi:
                        continue
                    off = seg['file_offset'] + lo - seg['start']
                    raw = bytes(api.getBytes(api.toAddr(hex(lo)), hi - lo))
                    if raw != data[off:off + hi - lo]:
                        raise ValueError('Ghidra bytes differ from input (patch/relocation): ' + module)
                    backed.append({'start': lo, 'end': hi, 'file_offset': off, 'sha256': digest(raw)})
            funcs = {}
            for f in p.getFunctionManager().getFunctions(True):
                entry = hex(int(f.getEntryPoint().getOffset()))
                funcs[entry] = {'name': str(f.getName()), 'aliases': sorted(self.observed_names.get((module, entry), set())), 'ranges': [[int(r.getMinAddress().getOffset()),
                                  int(r.getMaxAddress().getOffset()) + 1] for r in f.getBody().getAddressRanges()]}
            references = []
            for owner, address in sorted(selected):
                if owner != module: continue
                f = p.getFunctionManager().getFunctionAt(api.toAddr(hex(int(address, 0))))
                if f is None: continue
                listing = p.getListing()
                for ins in listing.getInstructions(f.getBody(), True):
                    references.extend(instruction_references(listing, ins))
            data_objects = []
            for d in p.getListing().getDefinedData(True):
                if not static_data and not (d.isArray() or d.isStructure()):
                    continue
                address = d.getAddress()
                start = int(address.getOffset())
                item = dict(start=start, end=start + int(d.getLength()), type=str(d.getDataType().getName()))
                if static_data:
                    if item['end'] <= start:
                        continue
                    item['space'] = str(address.getAddressSpace().getName())
                data_objects.append(item)
            export['modules'][module] = {'sha256': record['sha256'], 'size': record['size'],
                'binary': record['path'], 'language': str(p.getLanguageID()),
                'base': int(p.getImageBase().getOffset()), 'endian': 'big' if p.getLanguage().isBigEndian() else 'little',
                'load_status': self.selected[module]['load_status'], 'regions': ranges,
                'backed': backed, 'functions': funcs, 'references': references, 'data_objects': data_objects}
            if static_data:
                from .analysis.inventory_archive import frozen_static_data
                metadata = export['modules'][module]
                metadata['static_data'] = frozen_static_data(module, metadata, primary, data)
            p.save('Atlas frozen evidence', self.monitor)
        for module, address in sorted(selected):
            stem = f'{module}_fn_{int(address, 0):x}'
            for ext in ('.c', '.asm'):
                path = self.evidence / (stem + ext)
                export['evidence'][path.name] = {'module': module, 'address': address,
                    'sha256': digest(path.read_bytes()), 'lines': len(path.read_text().splitlines())}
                if ext == '.c':
                    export['evidence'][path.name]['decompiled'] = self.decompiled[path.name]
        if not getattr(self, 'verify_restore', False) or getattr(self, 'restore_inventory', False):
            from .analysis.inventory_archive import add_inventory_asm
            export['inventory_asm_version'] = 1
            add_inventory_asm(self, export)
        if 'static_decompile' in self.config:
            if self.config['static_decompile']:
                from .analysis.inventory_archive import add_inventory_c
                add_inventory_c(self, export, self.config['static_decompile'])
        elif not getattr(self,'verify_restore',False):
            from .workflow.checkpoint import pack
            pack(self, export)
        write_json(self.work / 'ghidra-export.json', export)
        self.frozen = True
        return export

    def call(self, method, params, readonly=False):
        reads = {
            'inventory', 'function', 'read_memory', 'read_source_bytes',
            'xrefs', 'xrefs_from', 'search_functions', 'search_strings',
            'search_bytes', 'search_scalars', 'top_functions', 'unmapped_targets',
        }
        if readonly and method not in reads:
            raise ValueError('skeptic session is read-only')
        if readonly and not self.frozen:
            raise ValueError('review starts after freeze')
        if hasattr(self, 'map_sha') and sha(self.map_path) != self.map_sha:
            raise ValueError('confirmed load map changed')
        if self.frozen and not readonly and method not in ('freeze', 'unfreeze', 'status'):
            raise ValueError('writer session is frozen')
        allowed = reads | {'rename', 'annotate_pointer', 'define_struct', 'set_return_type',
                           'mechanism_map', 'quick_anchors', 'access_sites', 'state_changes', 'object_paths', 'operand_slice', 'call_route',
                           'create_function', 'subsystem_leads', 'path_neighbors', 'stage_report', 'freeze', 'unfreeze', 'status', 'begin_pass', 'candidate_scan', 'function_entries'}
        if method not in allowed:
            raise ValueError('unknown method')
        navigation = {'mechanism_map', 'quick_anchors', 'access_sites', 'state_changes', 'object_paths', 'operand_slice', 'call_route', 'subsystem_leads', 'path_neighbors'}
        if readonly or method not in reads | navigation:
            result = getattr(self, method)(**params)
            if not readonly and getattr(self, 'live_checkpoint', False):
                from .workflow.live_checkpoint import MUTATIONS, save_ready
                if method in MUTATIONS:
                    save_ready(self, changed=params['module'])
                    self.write_search_audit()
            return result
        if method == 'function' and self.active_pass in (*SUBSYSTEMS, 'other'):
            meta = read_json(self.work / 'meta.json')
            limit = function_limit(meta, self.active_pass)
            if meta.get('bounded_passes') and limit is not None:
                opened = opened_in_pass(self.search_calls, self.active_pass)
                if len(opened) >= limit:
                    api = self.api(params['module'])
                    fn = api.getCurrentProgram().getFunctionManager().getFunctionContaining(
                        api.toAddr(hex(int(params['address'], 0))))
                    if fn is None or (params['module'], hex(int(fn.getEntryPoint().getOffset()))) not in opened:
                        raise ValueError('Function budget reached. Report the last established link in unknowns.')
        try:
            result = getattr(self, method)(**params)
        except Exception as exc:
            self.record_search_call(method, params, error=exc)
            raise
        self.record_search_call(method, params, result)
        return result


def main():
    p = argparse.ArgumentParser(); p.add_argument('--work', required=True)
    p.add_argument('--progress-fd', type=int)
    p.add_argument('--restore-dir', type=Path);p.add_argument('--legacy-project', type=Path)
    a = p.parse_args(); work = Path(a.work); ready = a.restore_dir or work
    if a.progress_fd is not None:
        os.set_inheritable(a.progress_fd, False)
    b = Backend(work, read_json(work / 'ghidra-config.json'), read_json(work / 'triage.json'))
    try:
        if a.progress_fd is not None:
            b.progress = b.stack.enter_context(os.fdopen(a.progress_fd, 'w', encoding='utf-8'))
        try:
            if a.restore_dir:
                from .workflow.checkpoint import restore_programs
                restore_programs(b, a.legacy_project)
            else:
                b.prepare()
                if 'static_decompile' not in b.config:
                    from .workflow.live_checkpoint import save_ready
                    save_ready(b)
        except ValueError as exc:
            if str(exc).startswith(('load_map_unresolved:', 'isa_unavailable:', 'isa_unresolved:')):
                write_json(work / 'blocked.json', {'reason': str(exc).split(':', 1)[0]})
            raise
        token, read_token = secrets.token_hex(32), secrets.token_hex(32)
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass
            def do_POST(self):
                auth = self.headers.get('Authorization', '').removeprefix('Bearer ')
                if not (hmac.compare_digest(auth, token) or hmac.compare_digest(auth, read_token)):
                    self.send_error(403); return
                size = int(self.headers.get('Content-Length', '0'))
                if not 0 < size <= 1024 * 1024:
                    self.send_error(413); return
                try:
                    request = json.loads(self.rfile.read(size))
                    if request['method'] == 'shutdown' and auth == token:
                        server.stopping = True
                        value = {'stopping': True}
                    else:
                        value = b.call(request['method'], request.get('params', {}), auth == read_token)
                    response = {'result': value}
                except Exception as e:
                    response = {'error': str(e)}
                data = json.dumps(response).encode()
                self.send_response(200); self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(data))); self.end_headers(); self.wfile.write(data)
        with HTTPServer(('127.0.0.1', 0), Handler) as server:
            endpoint = {'url': f'http://127.0.0.1:{server.server_port}'}
            session = {**endpoint, 'token': token,
                       'modules': list(b.programs), 'bounded_passes': True}
            write_json(ready / 'skeptic-session.json', dict(session, token=read_token))
            write_json(ready / 'session.json', session)
            (ready / 'session.json').chmod(0o600); (ready / 'skeptic-session.json').chmod(0o600)
            server.stopping = False
            while not server.stopping:
                server.handle_request()
    finally:
        b.stack.close()

if __name__ == '__main__':
    main()
