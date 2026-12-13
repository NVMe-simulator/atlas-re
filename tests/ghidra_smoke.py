"""Exercise the full Ghidra integration on synthetic programs."""
import argparse
import struct
import json
import sys
import tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from atlas_re.workflow.backend import GhidraSession, rpc
from atlas_re.common import SUBSYSTEMS, read_json, write_json
from support import elf, make_verdict, sample, unknown
import subprocess


def cli(argv):
    proc = subprocess.run([sys.executable, '-m', 'atlas_re.run', *argv], capture_output=True, text=True)
    if proc.returncode:
        raise RuntimeError(proc.stdout + proc.stderr)
    return json.loads(proc.stdout)



def arm_raw(base=0x20000000):
    data = bytearray(256)
    for i in range(8):
        struct.pack_into('<I', data, i*4, 0xe59ff018)
        handler = 64 + i*16
        struct.pack_into('<I', data, 32+i*4, base+handler+(i == 7))
        if i == 7:
            data[handler:handler+8] = bytes.fromhex('07200130704700bf')
        else:
            struct.pack_into('<IIII', data, handler, 0xe3a00000+i, 0xe2800001, 0xe12fff1e, 0xe1a00000)
    return bytes(data)


def complete_elf_survey(state, work, address, refs):
    session = work / 'session.json'
    rpc(session, 'begin_pass', name='inventory')
    batch = cli(['survey', '--state', str(state)])
    path = work / 'observation.json'
    assert len(batch['functions']) == batch['total'] == 1
    offset = 0
    while offset is not None:
        part = rpc(session, 'function', module='m000', address=address, offset=offset, limit=1)
        offset = part['next_offset']
    write_json(path, [dict(module='m000', address=address, observation='Returns a constant.',
                           sections=['gc'], evidence=refs[0])])
    assert cli(['survey', '--record', str(path), '--state', str(state)])['status'] == 'SURVEY_COMPLETE'
    for name in (*SUBSYSTEMS, 'other'):
        rpc(session, 'begin_pass', name=name)
        args = ['--subsystem', name, '--state', str(state)]
        task = cli(['next-candidate', *args])
        while task['status'] == 'TRACE':
            addr = task['candidate']['address']
            fn = rpc(session, 'function', module='m000', address=addr)
            assert addr == address
            proof = dict(module='m000', address=addr, function=fn['function'], claim='Returns one.', evidence=refs)
            t = dict(module='m000', address=addr, verdict='not_relevant', summary='Constant return.',
                     last_link='Return register.', proofs=[proof], follow_ups=[], shared_tables=[])
            if name == 'gc':
                t.update(verdict='relevant', logic='return 1;')
            write_json(path, t)
            task = cli(['record-trace', *args, '--trace-file', str(path)])
        assert task['reason'] == 'exhausted'


def revise_vectors(state, work, session, address, reports, export):
    from atlas_re.mcp_bridge import Bridge

    verdict = make_verdict(reports, export)
    row = next(r for r in verdict['reviews'] if r['id'] == 'gc')
    row.update(needs_revision=True, follow_up='What does the second vector handler return?')
    path = work / 'verdict.json'
    write_json(path, verdict)
    cli(['revise', '--state', str(state), '--review', str(path)])
    begin = ['pass', '--begin', 'gc', '--state', str(state)]
    task = cli(begin)
    assert task['remaining_new_functions'] == 1 and task['remarks'][0]['follow_up'] == row['follow_up']
    session.call('function', module='m000', address=address)
    session.call('function', module='m000', address='0x200000b0')
    assert cli(begin)['remaining_new_functions'] == 0
    try:
        session.call('function', module='m000', address='0x20000050')
    except ValueError as exc:
        assert 'budget reached' in str(exc)
    else:
        raise AssertionError('revision exceeded its budget')

    draft = read_json(work / 'draft.json')
    draft['gc']['unknowns'].append('The second handler has no demonstrated link to GC.')
    write_json(work / 'draft.json', draft)
    bundle = cli(['freeze', '--state', str(state)])
    page = Bridge(state, True).call('read_artifact', {'path': bundle['review_scope']})
    scope = json.loads(page['text'])
    assert set(scope['sections']) == {'gc'}
    updated = make_verdict(read_json(work / 'draft-frozen.json'), read_json(work / 'ghidra-export.json'))
    updated['reviews'] = [r for r in updated['reviews'] if r['id'] in scope['required_ids']]
    updated['review_scope_sha256'] = page['sha256']
    return updated


def check_review_pages(state, work, verdict):
    from atlas_re.mcp_bridge import Bridge

    args = ['--state', str(state)]
    page = cli(['review-page', '--limit', '1', *args])
    assert cli(['resume-plan', *args])['next_action'] == 'review_page'
    assert cli(['review-page', *args]) == page
    reader = Bridge(state, True)
    while page['status'] == 'REVIEW_PAGE':
        scope = reader.call('review_claim', {})
        ids = [row['id'] for row in scope['required_ids']]
        assert ids == page['required_ids'] and len(ids) == 1
        result = dict(verdict, review_scope_sha256=scope['review_scope_sha256'],
                      reviews=[r for r in verdict['reviews'] if r['id'] in ids])
        path = work / 'part.json'
        write_json(path, result)
        page = cli(['record-review', '--result', str(path), *args])
    assert page['status'] == 'REVIEW_COMPLETE'
    assert read_json(page['review']) == verdict
    assert cli(['resume-plan', *args])['next_action'] == 'finalize'


def run_case(work, data, name, address, triage_config):
    work.mkdir(parents=True, exist_ok=True)
    binary = work / name; binary.write_bytes(data)
    state = work / '.atlas-re/current'
    output = work / 'device'
    options = triage_config.get('override', {})
    argv = ['prepare', str(binary), '--state', str(state), '--out', str(output)]
    if name == 'fixture.elf':
        argv.append('--full-survey')
    if name == 'vectors.bin':
        argv.extend(['--function-budget', '1'])
    if options:
        argv += ['--isa', options['isa'], '--base', hex(options['base'])]
    ready = cli(argv)
    assert ready['status'] == 'READY', ready
    work = Path(ready['work'])
    session = GhidraSession(work, {})
    session.session = read_json(work / 'session.json')
    try:
        if name == 'vectors.bin':
            from atlas_re.mcp_bridge import Bridge
            cli(['pass', '--begin', 'inventory', '--state', str(state)])
            inventory = dict(subsystems={key: [] for key in SUBSYSTEMS}, other_candidates=[],
                             map_warnings=[], unknowns=['No classified storage subsystem in this fixture.'])
            receipt = Bridge(state, False).call('stage_report', {'section': 'inventory', 'report': inventory})
            assert receipt['status'] == 'STAGED'
            assert cli(['record-pass', '--subsystem', 'inventory', '--result', receipt['result'],
                        '--state', str(state)])['status'] == 'OK'
            assert read_json(work / 'inventory.json') == inventory
            begin = ['pass', '--begin', 'gc', '--state', str(state)]
            assert 'leads' not in cli(begin)
            assert Bridge(state, False).call('subsystem_leads', {}) == cli(begin + ['--with-leads'])['leads']
        session.call('function', module='m000', address=address)
        session.call('rename', module='m000', address=address, name='fixture_one')
        layout = session.call('define_struct', module='m000', name='fixture_state', size=4,
                              fields=[{'name': 'value', 'offset': 0, 'width': 4, 'count': 1}])
        assert layout['size'] == 4
        if name == 'fixture.elf':
            session.call('set_return_type', module='m000', address=address, type_path=layout['type'])
            # A normal prepare must reconnect a lost writer without losing
            # analysis changes, active pass, draft, time budget or audit.
            import time
            session.call('begin_pass', name='inventory')
            write_json(work/'draft.json', {'gc': unknown()})
            saved = {k: (work/k).read_bytes() for k in ('draft.json','search-audit.json','load-map.json')}
            endpoint = session.session
            assert (work/'live/programs.json').is_file()
            session.call('shutdown')
            for _ in range(100):
                try:
                    session.call('status')
                except OSError:
                    break
                time.sleep(.05)
            plan = cli(['resume-plan', '--state', str(state)])
            assert plan['next_action'] == 'continue_analysis' and plan['active_pass'] == 'inventory'
            again = cli(argv)
            assert again['work'] == str(work) and again['status'] == 'READY'
            assert again['session_clock']['started_at_utc'] == ready['session_clock']['started_at_utc']
            session.session = read_json(work/'session.json')
            assert session.session['token'] != endpoint['token']
            assert session.call('status')['frozen'] is False
            assert all((work/k).read_bytes() == v for k,v in saved.items())
            session.call('set_return_type', module='m000', address=address, type_path=layout['type'])
        matches = session.call('search_functions', module='m000', pattern='fixture*')['matches']
        assert any(f['address'] == address and f['name'] == 'fixture_one' for f in matches), matches
        session.call('search_strings', module='m000', pattern='not_present')
        session.call('xrefs_from', module='m000', address=address)
        evidence = session.call('function', module='m000', address=address)
        assert evidence['function'] == 'fixture_one'
        if name == 'pool.bin':
            # Raw imports lack relocation/type metadata. Type the literal as a pointer;
            # Ghidra derives its outgoing reference from the original little-endian bytes.
            session.call('annotate_pointer', module='m000', address=hex(int(address,0)+12))
        files = evidence['files']
        reports = {s: unknown() for s in SUBSYSTEMS}; r = sample()
        r['proofs'][0].update(address=address, function='fixture_one')
        r['constants'][0]['address'] = address
        if name == 'pool.bin':
            base = int(address, 0)
            r['constants'][0].update(address=hex(base + 16), origin='data', value=7)
        refs = [key + '#L1-L' + str(len(text.splitlines())) for key, text in files.items()]
        # Simulate a stale C citation from a previous subsystem after a type edit.
        refs = [ref.split('#')[0] + '#L900-L999' if '.c#' in ref else ref for ref in refs]
        r['proofs'][0]['evidence'] = refs; r['constants'][0]['evidence'] = refs
        reports['gc'] = r
        write_json(work / 'draft.json', reports)
        # This fixture supplies evidence directly to exercise freeze and publication.
        if name == 'fixture.elf':
            assert cli(['freeze', '--state', str(state)])['status'] == 'REFINEMENT_REQUIRED'
            from atlas_re.workflow.recovery import unknown_other_report
            reports['other'] = unknown_other_report()
            write_json(work / 'draft.json', reports)
            complete_elf_survey(state, work, address, [r for r in refs if '.asm#' in r])
            assert cli(['freeze', '--state', str(state)])['status'] == 'FROZEN'
        else:
            from atlas_re.workflow.recovery import unknown_other_report
            reports['other'] = unknown_other_report()
            write_json(work / 'draft.json', reports)
            assert cli(['freeze', '--state', str(state)])['status'] == 'FROZEN'
        ex = read_json(work / 'ghidra-export.json')
        if name in ('fixture.elf','vectors.bin'):
            from atlas_re.workflow.checkpoint import restore_worker
            import time
            checkpoint = work / 'checkpoints'
            assert list(checkpoint.glob('*.gzf')) and read_json(work/'meta.json')['checkpoint_sha256']
            session.call('shutdown')
            for _ in range(100):
                try: session.call('status')
                except OSError: break
                time.sleep(.05)
            if name == 'fixture.elf':
                # Reject corruption rather than accepting similarly named functions.
                audit = work / 'search-audit.json'; original = audit.read_bytes()
                old_session = (work/'session.json').read_bytes()
                audit.write_bytes(original + b' ')
                try:
                    restore_worker(state)
                except RuntimeError as exc:
                    assert 'audit changed' in str(exc), exc
                else:
                    raise AssertionError('changed audit accepted')
                finally:
                    audit.write_bytes(original)
                assert read_json(work/'meta.json')['phase'] == 'FROZEN'
                assert (work/'session.json').read_bytes() == old_session
            restored = restore_worker(state)
            assert restored['status'] == 'WORKER_RESTORED'
            assert restore_worker(state)['status'] == 'WORKER_ALREADY_LIVE'
            session.session = read_json(work/'session.json')
        if name.endswith('.bin'):
            assert ex['modules']['m000']['base'] == 0x20000000, ex['modules']['m000']
            assert ex['modules']['m000']['backed'][0]['start'] == 0x20000000
        if name == 'vectors.bin':
            thumb = rpc(work / 'skeptic-session.json', 'function', module='m000', address='0x200000b0')
            assert '7047' in next(v for k,v in thumb['files'].items() if k.endswith('.asm'))
        try:
            rpc(work / 'skeptic-session.json', 'rename', module='m000', address=address, name='forbidden')
        except ValueError: pass
        else: raise AssertionError('skeptic mutation accepted')
        if name == 'pool.bin':
            references = ex['modules']['m000']['references']
            assert any(r['from'] == base and r.get('via') == base + 12 and r['to'] == base + 16
                       for r in references), references
        reports = read_json(work / 'draft-frozen.json')
        verdict = (revise_vectors(state, work, session, address, reports, ex) if name == 'vectors.bin'
                   else make_verdict(reports, ex))
        if name in ('fixture.elf', 'vectors.bin'):
            check_review_pages(state, work, verdict)
        else:
            write_json(work / 'verdict.json', verdict)
        result = cli(['finalize', '--state', str(state), '--out', str(output), '--review', str(work / 'verdict.json')])
        assert result['validation']['ok'] and result['validation']['constants'] == 1, result
        assert not read_json(work / 'final-validation.json')
        assert not read_json(work / 'before-skeptic-validation.json')
        if name == 'vectors.bin':
            archived = read_json(work / 'revisions/r1/verdict.json')
            assert 'host_and_cache' in archived['carried_from']['ids']
            assert 'gc' not in archived['carried_from']['ids']
        return dict(case=name, **result['validation'])
    finally:
        try:
            session.call('shutdown')
        except OSError:
            pass



def probe_disjoint_regions(work):
    from atlas_re.mcp_bridge import Bridge
    work.mkdir(parents=True)
    state = work / 'current'
    source = work / 'split.bin'
    base = 0x51000000
    entries = [base+128*i for i in range(6)]
    data = bytearray(1024)
    for i, entry in enumerate(entries):
        offset = entry-base
        delta = (entries[(i+1)%len(entries)]-(entry+56))//4
        struct.pack_into('<14I',data,offset,*([0xe2800001]*12),0xeb000000|(delta&0xffffff),0xe12fff1e)
    struct.pack_into('<6I',data,832,*entries)
    source.write_bytes(bytes(60)+data)
    cli(['prepare',str(source),'--state',str(state),'--out',str(work/'result'),'--isa','arm','--base','0'])
    loader = Bridge(state,False,loader=True)
    assert 'ARCompact:LE:32:default' in loader.call('languages',{})
    hypothesis = dict(language='ARM:LE:32:v7', entry_points=entries, isa_mode='arm', regions=[
        dict(va=base,file_offset=60,file_size=800,memory_size=800,permissions='rx',kind='code'),
        dict(va=0x52000000,file_offset=860,file_size=224,memory_size=256,permissions='rw',kind='data')])
    displaced = dict(hypothesis, entry_points=[a+0x100000 for a in entries],
                     regions=[dict(r,va=r['va']+0x100000) for r in hypothesis['regions']])
    wrong = dict(module='m000',hypothesis=json.dumps(displaced))
    assert loader.call('probe_map',wrong)['status']=='BLOCKED_LOAD_MAP_UNRESOLVED'
    try:
        loader.call('probe_map',wrong)
    except ValueError as exc:
        assert 'duplicate' in str(exc)
    else:
        raise AssertionError('duplicate probe accepted')
    prepared = loader.call('probe_map',dict(module='m000',hypothesis=json.dumps(hypothesis)))
    try:
        assert prepared['status']=='READY',prepared
        export = rpc(Path(prepared['work'])/'session.json','freeze')
        module = export['modules']['m000']
        assert [(r['start'],r['file_offset']) for r in module['backed']] == [(base,60),(0x52000000,860)]
        assert any(not r['initialized'] and r['write'] and not r['execute'] and r['end']-r['start']==32
                   for r in module['regions'])
        return dict(case='disjoint_regions', ok=True, file_blocks=2, bss_bytes=32)
    finally:
        cli(['abort','--state',str(state)])


def probe_callback_tables(root):
    from random import Random
    from zipfile import ZipFile
    from mapping.test_framed_banks import TARGETS, image as framed_image
    from mapping.test_riscv import image

    source = root/'callbacks.zip'
    out = root/'callbacks'
    noise = Random(274).randbytes(128 << 10)
    with ZipFile(source, 'w') as archive:
        archive.writestr('1.bin', image(32, 0x80300000, compressed=True))
        archive.writestr('2.bin', image(64, 0x120003000, outlined=True))
        for i, (language, base) in enumerate(TARGETS, 3):
            archive.writestr(f'{i}.bin', framed_image(language, base, separate=i == 4))
        archive.writestr('prefix.bin', arm_raw() + noise)
        archive.writestr('opaque.bin', noise)
    result = cli(['scan', str(source), '--out', str(out), '--require-firmware'])
    assert result['validation']['ok'] and result['detached']['ok']
    index = read_json(out/'simulator.json')
    modules = index['modules']
    assert len(modules) == len(TARGETS)+3
    assert {(m['language'], m['base']) for m in modules.values()} == {
        ('RISCV:LE:32:default', 0x80300000), ('RISCV:LE:64:default', 0x120003000),
        ('ARM:LE:32:v7', 0x20000000), *TARGETS}
    assert all(m['functions'] >= 6 and m['decompiled_functions'] for m in modules.values())
    coverage = index['coverage']
    ids = {r['name']: r['id'] for r in coverage['artifacts']}
    assert coverage['encryption']['action'] == 'skip_affected'
    assert coverage['encryption']['artifacts'] == [ids['opaque.bin']]
    assert dict(parent=ids['prefix.bin'], file_offset=65536, size=len(arm_raw())+len(noise)-65536) in coverage['unplaced']
    return dict(name='callback_tables', modules=len(modules), instructions=result['validation']['asm_instructions'])


def probe_address_records(root):
    from zipfile import ZipFile
    from mapping.test_address_records import ihex, relative_calls, sparse_image, srec, uf2
    source = root/'address-records.zip'
    out = root/'address-records'
    body = relative_calls()
    with ZipFile(source, 'w') as archive:
        archive.writestr('1', ihex(sparse_image()))
        archive.writestr('2', b''.join(srec(3, 0x80104000+i, body[i:i+128])
                                       for i in range(0, len(body), 128))+srec(7, 0x80104000))
        archive.writestr('3', b''.join(uf2(body[i:i+256], i//256, 0x90104000+i, total=3)
                                       for i in (512, 0, 256)))
    result = cli(['scan', str(source), '--out', str(out), '--require-firmware'])
    assert result['validation']['ok'] and result['detached']['ok']
    modules = read_json(out/'simulator.json')['modules']
    assert {m['base']: m['functions'] for m in modules.values()} == {0x8000000: 4, 0x80104000: 6, 0x90104000: 6}
    mid = next(key for key, m in modules.items() if m['base'] == 0x8000000)
    assert cli(['lookup', str(out), mid, '0x8090000', '--size', '4'])['bytes'] == '10b50028'
    missing = cli(['lookup', str(out), mid, '0x8020000', '--size', '4'])
    assert missing['bytes'] is None and not missing['locations']
    return dict(name='address_records', modules=len(modules), instructions=result['validation']['asm_instructions'])


def run_cases(root):
    # Raw probes require independent entry windows. Place the original literal-pool
    # handler after the mixed ARM/Thumb fixture and point a real exception slot at it.
    pool = bytearray(arm_raw())
    struct.pack_into('<I', pool, 32+4*6, 0x20000100)
    pool += struct.pack('<IIIII', 0xe59f0004, 0xe1a00000, 0xe12fff1e, 0x20000110, 7)
    cases = [('elf', elf(), 'fixture.elf', '0x1000', {}),
             ('raw_override', arm_raw(), 'raw.bin', '0x20000040',
              {'override': {'isa': 'arm', 'base': 0x20000000}}),
             ('arm_literal_pool', bytes(pool), 'pool.bin', '0x20000100',
              {'override': {'isa': 'arm', 'base': 0x20000000}}),
             ('arm_thumb_vectors', arm_raw(), 'vectors.bin', '0x20000040', {})]
    results = []
    for key, data, name, address, config in cases:
        print('Running ' + key, flush=True)
        results.append(run_case(root / key, data, name, address, config))
        print(json.dumps(results[-1]), flush=True)
    results.append(probe_disjoint_regions(root/'loader'))
    results.append(probe_callback_tables(root))
    results.append(probe_address_records(root))
    from experiment_smoke import probe_experiments
    results.append(probe_experiments())
    write_json(root / 'report.json', {'ok': True, 'cases': results})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--work', type=Path, help='keep the projects and report in this directory')
    args = parser.parse_args()
    if args.work:
        run_cases(args.work.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix='atlas-ghidra-smoke-') as name:
            run_cases(Path(name))


if __name__ == '__main__':
    main()
