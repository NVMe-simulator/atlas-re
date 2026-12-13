r"""Offline acceptance of twelve pinned SSD updates, one private Docker container per update.

python tests/corpus/corpus12.py /path/to/corpus --output result.json

Every previously open image must still yield checked instructions. A previously
blocked image may open, or retain its verified early-stop diagnosis.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile


HERE = Path(__file__).resolve().parent
ASM = re.compile(r'^(0x[0-9a-f]+): ([0-9a-f]+)  (.+)$')


def check(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def fetch(folder, case):
    """Only on explicit --fetch. Check bytes before publishing a local copy."""
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / case['file']
    check(target.parent == folder and not target.is_symlink(), 'invalid input file')
    if not target.exists():
        with tempfile.NamedTemporaryFile(dir=folder) as tmp:
            request = urllib.request.Request(case['url'], headers={'User-Agent': 'atlas-re/0.7'})
            with urllib.request.urlopen(request, timeout=40) as response:
                while chunk := response.read(1 << 20):
                    check(tmp.tell() + len(chunk) <= 64 << 20, 'corpus download exceeds limit')
                    tmp.write(chunk)
            tmp.flush()
            check(sha(tmp.name) == case['sha256'], 'unexpected download hash')
            os.link(tmp.name, target)
    check(target.is_file() and sha(target) == case['sha256'], 'unexpected cached hash')


def source_digest(package):
    digest = hashlib.sha256()
    files = sorted(path for path in package.rglob('*') if path.is_file() and '__pycache__' not in path.parts)
    for path in files:
        digest.update(path.relative_to(package).as_posix().encode() + b'\x00' + bytes.fromhex(sha(path)))
    return digest.hexdigest()


def ancestry(records, module):
    from atlas_re.dossier.artifacts import location

    chain = []
    while module is not None:
        record = records[module]
        item = {k: record[k] for k in ('id', 'name', 'size', 'method', 'role', 'sha256')}
        item['location'] = location(record['method'], record['offset'], record.get('segments'))
        chain.append(item)
        module = record['parent']
    return list(reversed(chain))


def bank_offset(path):
    """Translate a bank path relative to the pinned file, excluding that file itself."""
    offset = 0
    for i, record in enumerate(path):
        loc = record['location']
        if loc['kind'] == 'parent_file_extent':
            position = loc['parent_file_offset']
        elif i == len(path)-1 and record['method'] == 'swap32':
            position = loc['parent_file_offset']
        elif i == len(path)-1 and record['method'] == 'format_decode':
            position = loc['parent_stream_offset']
        else:
            raise ValueError('bank is not a continuous extent of the pinned member')
        check(type(position) is int and position >= 0, 'invalid bank offset')
        offset += position
    return offset


def verify_bank(case, records, member, chain):
    """Read from the pinned file directly, including for nested directories."""
    path = chain[1:]
    record = records[chain[-1]['id']]
    if case.get('standalone_bundle'):
        # The paired-bank challenge writes a deterministic, uncompressed ZIP.
        # Its offsets are measured in that ZIP, never in the original vendor file.
        check(len(path) == 1 and record['method'] == 'zip_stored', 'expected a direct ZIP bank')
        with zipfile.ZipFile(member['path']) as bundle:
            info = bundle.getinfo(record['name'])
            check(info.compress_type == zipfile.ZIP_STORED and not info.flag_bits and not info.extra
                  and info.file_size == record['size'] and bundle.read(info) == Path(record['path']).read_bytes(),
                  'different bank bytes in the anonymous archive')
            off = info.header_offset + 30 + len(info.filename.encode('ascii'))
            check(record['offset'] == off, 'wrong physical ZIP member offset')
    else:
        off = bank_offset(path)
    stored = record.get('encoded_extent', record) if path else record
    for parent, child in zip(chain, path):
        rec = records[child['id']]
        size = rec.get('encoded_extent', rec)['size']
        check(rec['offset'] + size <= parent['size'], 'bank outside its parent')
    with Path(member['path']).open('rb') as encoded:
        encoded.seek(off)
        bank = encoded.read(stored['size'])
    check(len(bank) == stored['size'], 'truncated bank')
    if path and record['method'] == 'swap32':
        check(len(bank) % 4 == 0, 'partial swap32 word')
        bank = b''.join(bank[j:j+4][::-1] for j in range(0, len(bank), 4))
    if path and record['method'] == 'format_decode':
        check(hashlib.sha256(bank).hexdigest() == stored['sha256'] and
              sha(record['path']) == record['sha256'] == case['bank_sha256'][hex(off)],
              'stored extent or expected decoded bytes differ')
    else:
        check(hashlib.sha256(bank).hexdigest() == sha(record['path']) == record['sha256'],
              'mapped bank and transport bytes differ')
    return off


def checked_instructions(page, source, mapping, call):
    instructions = []
    filename = next(k for k in page['files'] if k.endswith('.asm'))
    for line in page['files'][filename].splitlines():
        match = ASM.fullmatch(line)
        if not match:
            continue
        address, raw, disassembly = match.groups()
        pc, opcode = int(address, 16), bytes.fromhex(raw)
        backed = [r for r in mapping['regions'] if 'x' in r['permissions']
                  and r['va'] <= pc and pc + len(opcode) <= r['va'] + r['file_size']]
        if len(backed) != 1:
            continue
        offset = backed[0]['file_offset'] + pc - backed[0]['va']
        check(source[offset:offset+len(opcode)] == opcode, f'{address} listing/source byte mismatch')
        check(call('read_memory', address=address, size=len(opcode))['bytes'] == raw,
              f'{address} listing/Ghidra memory mismatch')
        instructions.append(dict(va=address, file_offset=offset, hex=raw, asm=disassembly))
    return filename, instructions


def instruction_sample(bridge, mid, record, mapping):
    def call(tool, **params):
        return bridge.call(tool, dict(module=mid, **params))

    inventory = call('inventory', limit=32)
    ranked = []
    for candidate in inventory['functions']:
        refs = call('xrefs', address=candidate['address'])
        incoming = [ref for ref in refs if 'CALL' in ref['type']]
        ranked.append((candidate, incoming))
    ranked.sort(key=lambda pair: -len(pair[1]))
    source = Path(record['path']).read_bytes()
    check(hashlib.sha256(source).hexdigest() == record['sha256'], f'{mid} artifact hash mismatch')
    anchors = []
    for lead in call('quick_anchors', limit=3)['by_section']['host_and_cache']:
        if lead['kind'] != 'instruction_sequence':
            continue
        sites = lead['sites']
        check(sites and sites[0] == lead['site'] and len(sites) == len(set(sites)), 'invalid instruction-sequence sites')
        sequence = []
        for site in sites:
            page = call('function', address=lead['entry'], focus=site, limit=1)
            _, listing = checked_instructions(page, source, mapping, call)
            check(len(listing) == 1 and listing[0]['va'] == site, 'anchor site absent from Ghidra listing')
            sequence.extend(listing)
        anchors.append(dict(**lead, instructions=sequence))
    def candidates():
        yield from ((c, refs, 'inventory_page') for c, refs in ranked)
        # Dense low-address trampoline tables can fill the whole first page. If
        # that sample failed, try recognized functions at actual map entries.
        seen = {int(c['address'], 16) for c, _ in ranked}
        entries = set(mapping['entry_points']) - seen
        for offset in range(32, min(inventory['function_count'], 2048), 128):
            if not entries:
                break
            for c in call('inventory', offset=offset, limit=128)['functions']:
                pc = int(c['address'], 16)
                if pc in entries:
                    entries.remove(pc)
                    yield c, [r for r in call('xrefs', address=c['address']) if 'CALL' in r['type']], 'map_entry'

    for candidate, incoming, selection in candidates():
        page = call('function', address=candidate['address'], limit=9)
        filename, instructions = checked_instructions(page, source, mapping, call)
        if len(instructions) < 4 or len({i['hex'] for i in instructions}) < 3:
            continue
        return dict(function_count=inventory['function_count'], load_status=inventory['load']['load_status'],
                    map_evidence=inventory['load'].get('reason', inventory['load']['format']),
                    host_instruction_anchors=anchors,
                    sample=dict(selection=selection, name=page['function'], entry=page['address'], call_xrefs=incoming[:3],
                                asm_instruction_count=page['file_lines'][filename]-1,
                                instructions=instructions))
    return dict(function_count=inventory['function_count'], sample=None)


def check_stop(case, run, index):
    """Keep unexplained failures separate from the four known unresolved deliveries."""
    risk = index['coverage'].get('encryption')
    if case.get('expected') == 'BLOCKED_PACKAGE_FORMAT_UNRESOLVED':
        check(run['status'] == case['expected'] and run.get('next_action') == 'report_blocker'
              and run.get('remaining_attempts') == 0, 'expected a terminal package diagnosis')
        check(risk and risk == run['coverage'].get('encryption') and risk['assessment'] == 'possible_encryption'
              and risk['action'] == 'stop' and risk['artifacts'], 'missing or inconsistent entropy diagnosis')
    return risk


def verify_case(case):
    from atlas_re.flow import abort, begin_pass, finalize, prepare
    from atlas_re.mcp_bridge import Bridge
    from atlas_re.validator import validate

    source = Path('/input') / case['file']
    check(sha(source) == case['sha256'], 'archive SHA-256 differs from manifest')
    row = {k: case[k] for k in ('file', 'model', 'sha256', 'member', 'member_sha256')}
    if 'url' in case:
        row['url'] = case['url']
    row.update(opened=False, modules=[])
    with tempfile.TemporaryDirectory(prefix='corpus12-') as tmp:
        state = Path(tmp) / 'current'
        out = Path(tmp) / 'published'
        try:
            start = time.monotonic()
            run = prepare(str(source), out, state, {})
            row['prepare_seconds'] = round(time.monotonic() - start, 3)
            row['status'] = run['status']
            work = Path(run['work'])
            triage = json.loads((work / 'triage.json').read_bytes())
            records = {r['id']: r for r in triage['artifacts']}
            if 'banks' in case and case['member'] == '@input':
                pinned = [r for r in records.values() if r['parent'] is None]
            else:
                pinned = [r for r in records.values() if r['name'] == case['member']]
            check(len(pinned) == 1, 'pinned controller member missing or ambiguous')
            member = pinned[0]
            check(sha(member['path']) == member['sha256'] == case['member_sha256'],
                  'nested member SHA-256 differs from manifest')
            row['member_origin'] = ancestry(records, member['id'])
            row['member_format'] = member.get('container') or '@module'
            check(row['member_origin'][0]['sha256'] == case['sha256'], 'artifact root digest mismatch')
            row['formats'] = list(dict.fromkeys(r['container'] for r in records.values() if r.get('container')))
            row['coverage'] = run['coverage']
            if member.get('container') in ('cxm830_transport', 'exm04b6q_transport'):
                from atlas_re.decoders.exm850 import known_members
                rows = []
                for rec in records.values():
                    if rec['method'] not in ('cxm830_normalize','exm04b6q_normalize'):
                        continue
                    path = ancestry(records, rec['id'])
                    check(any(a['id'] == member['id'] for a in path), 'normalization outside pinned member')
                    parent = records[rec['parent']]
                    expected = ('e5ccbea77c48b535525cf394240f454c00aaba1928707fad8dd060b9c38fb5ba'
                                if rec['method']=='cxm830_normalize' else known_members()[parent['sha256']]['sha256'])
                    check(sha(rec['path']) == rec['sha256'] == expected, 'normalized artifact identity mismatch')
                    raw = Path(rec['path']).read_bytes()
                    banks = [b for b in records.values() if b['parent']==rec['id'] and b['method']=='arm_vector_bank']
                    for bank in banks:
                        lo = bank['offset']
                        check(raw[lo:lo+bank['size']] == Path(bank['path']).read_bytes(), 'bank extent mismatch')
                    rows.append(dict(name=rec['name'], sha256=expected, size=len(raw), transport_sha256=parent['sha256'],
                                     directory=rec.get('directory',[]), bank_offsets=[b['offset'] for b in banks]))
                count = 1 if member['container']=='cxm830_transport' else 7
                check(len(rows)==count, 'missing pinned normalized variant')
                row['normalized_artifacts'] = rows
            if member.get('header_offsets'):
                row['member_headers'] = member['header_offsets']
            if member.get('transport_metadata'):
                row['transport_metadata'] = member['transport_metadata']
            if member.get('directory'):
                row['directory_entries'] = len(member['directory'])
            if case.get('expected_sector_geometry'):
                check(member.get('container') == 'hynix_eksschep', 'pinned EKSSCHEP container missing')
            if member.get('container') == 'hynix_eksschep':
                directory = member['directory']
                children = [r for r in records.values() if r['parent'] == member['id'] and r['method'] == 'hynix_sectors']
                raw = Path(member['path']).read_bytes()
                for entry in directory:
                    lo, hi = entry['data_offset'], entry['tags_offset']
                    check(int.from_bytes(raw[entry['offset']+16:entry['offset']+20], 'little') == entry['declared_length']
                          and int.from_bytes(raw[entry['offset']+20:entry['offset']+24], 'little') == entry['padding_bytes']
                          and entry['declared_length'] + entry['padding_bytes'] == hi-lo, 'declared section length mismatch')
                    matches = [r for r in children if r['offset'] == lo and r['size'] == hi-lo]
                    check(len(matches) == 1 and Path(matches[0]['path']).read_bytes() == raw[lo:hi],
                          'extracted sector range differs from member')
                row['sector_layout'] = dict(sections=len(directory), sectors=sum(e['sector_count'] for e in directory),
                                            tag_max=max(e['tag_max'] for e in directory))
                check(len(directory) == len(children), 'sector child count mismatch')
                if 'expected_sector_geometry' in case:
                    check([len(directory), row['sector_layout']['sectors']] == case['expected_sector_geometry']
                          and row['sector_layout']['tag_max'] < 65536, 'pinned sector geometry differs')
            if member.get('transport_regions'):
                row['transport_region_counts'] = dict(Counter(r['kind'] for r in member['transport_regions']))
            if run['status'] != 'READY':
                check(run['status'].startswith('BLOCKED_'), 'unexpected prepare status')
                done = finalize(state, out, blocked=True)
                detached = validate(out)
                simulator = json.loads((out / 'simulator.json').read_bytes())
                check(done['validation']['ok'] and detached['ok'] and not simulator['sections'],
                      'blocked dossier failed validation')
                row['diagnosis'] = run.get('diagnosis')
                row['encryption'] = check_stop(case, run, simulator)
                row['validation'] = {k: detached[k] for k in ('ok', 'verification', 'asm_instructions')}
                row['validation']['publication_input_hash_checked'] = done['validation']['input_hash_checked']
                if os.getenv('ATLAS_SAVE_BLOCKED') == '1':
                    shutil.copytree(out, '/publication/dossier')
                return row

            maps = json.loads((work / 'load-map.json').read_bytes())
            begin_pass(state, 'other')
            bridge = Bridge(state, False)
            for mid in run['modules']:
                record = records[mid]
                chain = ancestry(records, mid)
                scoped = next((i for i, link in enumerate(chain) if link['id'] == member['id']), None)
                item = dict(id=mid, name=record['name'], method=record['method'], origin=chain,
                            sha256=record['sha256'], language=maps[mid]['language'], regions=maps[mid]['regions'])
                item['code_scope'] = run['coverage'].get('code_scope', {}).get(mid)
                row['modules'].append(item)
                if scoped is None or any(link['role'] in ('host_program', 'linux_rootfs', 'package_metadata')
                                         for link in chain[scoped:]):
                    item['excluded'] = 'outside the pinned controller payload or classified as host/metadata'
                    continue
                item.update(instruction_sample(bridge, mid, record, maps[mid]))
                if 'banks' in case:
                    item['member_offset'] = verify_bank(case, records, member, chain[scoped:])
                    if case['format'] == '@module':
                        check(record['id'] == member['id'], 'expected a standalone mapped member')
                if item['sample'] and item['function_count'] > 0:
                    row['opened'] = True
                else:
                    item['excluded'] = 'no distinct file-backed instructions in the sampled functions'
            check(row['opened'], 'READY yielded no demonstrated controller instructions')
            return row
        finally:
            if state.exists():
                abort(state)


def container_case(corpus, case, image, snapshot, publication=None):
    cmd = ['docker', 'run', '--rm', '--init', '-i', '--network', 'none',
           '--cpus', '2', '--memory', '1600m', '--memory-swap', '1600m',
           '-e', 'ATLAS_NATIVE=1', '-e', 'JAVA_TOOL_OPTIONS=-XX:ActiveProcessorCount=2 -Xmx800m -XX:+UseSerialGC',
           '-e', 'PYTHONPATH=/repo', '-e', 'PYTHONDONTWRITEBYTECODE=1',
           *(['-v', f'{publication}:/publication', '-e', 'ATLAS_SAVE_BLOCKED=1'] if publication else []),
           '-v', f'{snapshot}:/repo:ro',
           '-v', f'{corpus}:/input:ro', '-w', '/tmp', image, 'python', '/repo/corpus12.py', '--worker']
    result = subprocess.run(cmd, input=json.dumps(case), text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(result.stderr.strip()[-1800:] or f'worker exit {result.returncode}')
    return json.loads(result.stdout)


def save(path, report):
    encoded = json.dumps(report, indent=2, ensure_ascii=False) + '\n'
    if path:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent, delete=False) as tmp:
            tmp.write(encoded)
        os.replace(tmp.name, path)
    else:
        sys.stdout.write(encoded)


def pinned_cases():
    cases = json.loads((HERE / 'vendors.json').read_bytes())
    check(len(cases) == len({c['file'] for c in cases}) == len({c['sha256'] for c in cases}) == 12,
          'expected twelve distinct deliveries')
    check(all(c.get('expected') in ('READY', 'BLOCKED_PACKAGE_FORMAT_UNRESOLVED') for c in cases),
          'missing or unknown regression expectation')
    return cases


def main():
    if sys.argv[1:] == ['--worker']:
        case = json.load(sys.stdin)
        digest = source_digest(Path('/repo/atlas_re'))
        result = verify_case(case)
        props = (Path(os.environ['GHIDRA_INSTALL_DIR']) / 'Ghidra/application.properties').read_text()
        result['tools'] = dict(python=sys.version.split()[0], pyghidra=importlib.metadata.version('pyghidra'),
                               ghidra=re.search(r'^application.version=(.+)$', props, re.M)[1].strip(), atlas_source_sha256=digest)
        print(json.dumps(result))
        return 0
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('corpus', nargs='?', type=Path)
    source.add_argument('--fetch', action='store_true', help='fetch pinned inputs into temporary storage; use local MX500 ISO')
    parser.add_argument('--keep-blocked', type=Path, help='new output directory for validated diagnostic dossiers')
    parser.add_argument('--image', default='atlas-re-atlas:latest')
    parser.add_argument('--min-open', type=int, help='optional higher target in addition to all pinned READY cases')
    parser.add_argument('--require-open', action='append', default=[], metavar='FILE', help='require this pinned file to open')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    cases = pinned_cases()
    if args.min_open is not None and not 0 <= args.min_open <= 12:
        parser.error('--min-open must be between 0 and 12')
    if set(args.require_open) - {c['file'] for c in cases}:
        parser.error('--require-open must identify a pinned corpus filename')
    if args.fetch:
        for case in cases:
            if 'url' not in case:
                local = HERE.parents[1] / case['file']
                if not local.is_file() or sha(local) != case['sha256']:
                    parser.error(f"--fetch requires your local {case['file']} in the checkout root "
                                 f"(SHA-256 {case['sha256']}); or pass a directory of 12 pinned inputs")
    image = subprocess.check_output(['docker', 'image', 'inspect', '-f', '{{.Id}}', args.image], text=True).strip()
    with tempfile.TemporaryDirectory(prefix='atlas-corpus12-source-') as tmp:
        snapshot = Path(tmp)
        shutil.copytree(HERE.parents[1] / 'atlas_re', snapshot / 'atlas_re', ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        shutil.copyfile(__file__, snapshot / 'corpus12.py')
        if args.fetch:
            args.corpus = snapshot / 'inputs'
            args.corpus.mkdir()
            for case in cases:
                if 'url' in case:
                    fetch(args.corpus, case)
                else:
                    shutil.copyfile(HERE.parents[1] / case['file'], args.corpus / case['file'])
        if args.keep_blocked:
            args.keep_blocked.mkdir(parents=True, exist_ok=False)
        return assess(cases, args, image, snapshot)


def assess(cases, args, image, snapshot):
    required = {c['file'] for c in cases if c['expected'] == 'READY'} | set(args.require_open)
    minimum = max(len(required), args.min_open or 0)
    report = dict(generated_utc=datetime.now(timezone.utc).isoformat(timespec='seconds'), docker_image=image,
                  atlas_source_sha256=source_digest(snapshot / 'atlas_re'), runner_sha256=sha(snapshot / 'corpus12.py'),
                  scope='Static Ghidra import and sampled controller instructions verified against member bytes.',
                  requested=len(cases), minimum_open=minimum, required_files=sorted(required), cases=[])
    for index, case in enumerate(cases, 1):
        print(f'[{index}/{len(cases)}] {case["file"]}', file=sys.stderr, flush=True)
        try:
            if args.keep_blocked:
                with tempfile.TemporaryDirectory(dir=args.keep_blocked) as tmp:
                    row = container_case(args.corpus.resolve(), case, image, snapshot, Path(tmp).resolve())
                    if row['status'].startswith('BLOCKED_'):
                        name = Path(case['file']).stem
                        (Path(tmp) / 'dossier').rename(args.keep_blocked / name)
                        row['blocked_dossier'] = name
            else:
                row = container_case(args.corpus.resolve(), case, image, snapshot)
            check(row['tools']['atlas_source_sha256'] == report['atlas_source_sha256'], 'worker source digest mismatch')
        except (OSError, RuntimeError, ValueError) as exc:
            row = dict(file=case['file'], model=case['model'], sha256=case['sha256'], member=case['member'],
                       member_sha256=case['member_sha256'], opened=False, status='ERROR', error=str(exc), modules=[])
        print(f'  {row["status"]}' + (f' {row["error"]}' if 'error' in row else ''), file=sys.stderr, flush=True)
        report['cases'].append(row)
        report['statuses'] = dict(Counter(r['status'] for r in report['cases']))
        report['opened'] = sum(r['opened'] for r in report['cases'])
        report['verified_modules'] = sum(bool(m.get('sample')) for r in report['cases'] for m in r['modules'])
        report['complete'] = index == len(cases)
        opened = {r['file'] for r in report['cases'] if r['opened']}
        report['missing_required'] = sorted(required - opened)
        report['gate_passed'] = (report['complete'] and 'ERROR' not in report['statuses'] and
                                 report['opened'] >= minimum and not report['missing_required'])
        if args.output or report['complete']:
            save(args.output, report)
    print(f'{report["opened"]}/{len(cases)} opened, required {minimum}', file=sys.stderr)
    if report['missing_required']:
        print('Required packages still closed: ' + ', '.join(report['missing_required']), file=sys.stderr)
    return 0 if report['gate_passed'] else 1


if __name__ == '__main__':
    sys.exit(main())
