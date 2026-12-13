"""Exercise the CONTRIBUTING.md decoder walkthrough against real Ghidra (no OEM input)."""
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def run():
    with tempfile.TemporaryDirectory(prefix='atlas-contributor-') as tmp:
        work = Path(tmp)
        # Register the example only in a private copy. Nothing under /repo needs to be writable.
        package = work / 'atlas_re'
        shutil.copytree(ROOT / 'atlas_re', package, ignore=shutil.ignore_patterns('__pycache__'))
        init = package / 'decoders/__init__.py'
        registry = init.read_text()
        for module, symbol, collection in (('demo', 'DEMO', 'DECODERS'), ('family', 'FAMILY', 'FORMATS')):
            shutil.copyfile(ROOT/f'examples/decoder/{module}.py', package/f'decoders/{module}.py')
            marker = collection + ' = ('
            if registry.count(marker) != 1:
                raise ValueError('update the registration step in CONTRIBUTING.md and this smoke test')
            registry = registry.replace(marker, f'from .{module} import {symbol}\n{marker}\n    {symbol},')
        init.write_text(registry)
        shutil.copytree(ROOT/'examples/decoder', work/'examples/decoder')
        (work/'tests/decoders').mkdir(parents=True)
        subprocess.run([sys.executable, '-S', '-m', 'atlas_re.run', 'new-decoder', 'lab_raw', '--raw'],
                       cwd=work, check=True, stdout=sys.stderr)
        subprocess.run([sys.executable, ROOT/'examples/decoder/make_sample.py', work/'sample.pack'], check=True)
        for revision in (1, 2):
            subprocess.run([sys.executable, ROOT/'examples/decoder/make_sample.py', work/f'family{revision}.pack',
                            '--revision', str(revision)], check=True)
        env = dict(os.environ, PYTHONPATH=str(work), ATLAS_NATIVE='1')
        subprocess.run([sys.executable, Path(__file__).resolve(), '--worker', str(work)], cwd=work, env=env, check=True)


def worker(work):
    from atlas_re.flow import abort, begin_pass
    from atlas_re.mcp_bridge import Bridge
    from atlas_re.triage import Extractor

    src = work/'sample.pack'
    state = work/'state'
    ready = json.loads(subprocess.check_output([sys.executable, '-m', 'atlas_re.run', 'prepare', str(src),
                                                '--state', str(state), '--out', str(work/'result')]))
    try:
        assert ready['status'] == 'READY'
        mid, = ready['modules']
        root, elf = json.loads((Path(ready['work'])/'triage.json').read_bytes())['artifacts']
        assert (elf['id'], elf['parent'], elf['method']) == (mid, root['id'], 'demo_normalize')
        begin_pass(state, 'other')
        bridge = Bridge(state, False)
        block = bridge.call('read_memory', dict(module=mid, address='0x1000', size=8))['bytes']
        assert block == (ROOT/'examples/fixture.elf').read_bytes()[4096:4104].hex() == '0100a0e31eff2fe1'
        fn = bridge.call('function', dict(module=mid, address='0x1000'))
        listing = next(v for k, v in fn['files'].items() if k.endswith('.asm')).splitlines()[1:]
        assert len(listing) == 2
    finally:
        abort(state)
    changed = work/'other.pack'
    data = bytearray(src.read_bytes()); data[-1] ^= 1; changed.write_bytes(data)
    ext = Extractor(work/'negative', {}); ext.extract(changed)
    assert all(r['method'] != 'demo_normalize' for r in ext.records)
    from atlas_re.scan import inspect_source, scan
    for path in (work/'family1.pack', work/'family2.pack'):
        discovered = inspect_source(str(path), {})
        assert discovered['candidates'] == ['m001']
        assert discovered['artifacts'][1]['method'] == 'format_decode'
        assert discovered['artifacts'][1]['sha256'] == elf['sha256']
    broken = work/'broken.family'
    broken.write_bytes(path.read_bytes()[:-1]+b'!')
    assert not inspect_source(str(broken), {})['candidates']
    embedded = work/'outer.data'
    prefix = b'unknown-wrapper'
    embedded.write_bytes(prefix + path.read_bytes() + b'end')
    wrapped = inspect_source(str(embedded), {})
    assert wrapped['candidates'] == ['m002']
    root, inner, decoded = wrapped['artifacts']
    assert root['container'] == 'embedded_updates' and inner['method'] == 'embedded_update'
    assert inner['location']['parent_file_offset'] == len(prefix) and decoded['sha256'] == elf['sha256']
    embedded.write_bytes(prefix + broken.read_bytes() + b'end')
    assert not inspect_source(str(embedded), {})['candidates']
    embedded.write_bytes(prefix + path.read_bytes() + b'end')
    publication = scan(str(embedded), work/'family-output', {}, decompile='all')
    assert publication['detached']['ok'] and publication['detached']['asm_instructions'] == 2
    assert publication['modules'] == ['m002'] and publication['mode'] == 'static'
    program = work/'anonymous.bin'
    example = runpy.run_path(str(work/'tests/decoders/test_decoder_lab_raw.py'))['example']
    program.write_bytes(example(0x3c000))
    result = scan(str(program), work/'raw-output', {}, decompile='all')
    assert result['modules'] == ['m000'] and result['mode'] == 'static', result
    index = json.loads((work/'raw-output/simulator.json').read_text())
    bank = index['modules']['m000']
    assert bank['base'] == 0x3c000 and bank['asm_files'] == 4 and bank['load_status'] == 'inferred', bank
    assert result['detached']['asm_instructions'] == 20
    program.write_bytes(example(0x81000000))
    mapped = inspect_source(str(program), {})['artifacts'][0]['candidates'][0]
    assert mapped['entry'] == 0x81000080
    print(json.dumps(dict(status='READY', module=mid, method=elf['method'], sha256=elf['sha256'],
                          member_file_offset=4096, va='0x1000', hex=block, listing=listing,
                          mutated_input_rejected=True), indent=2))


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '--worker':
        worker(Path(sys.argv[2]))
    else:
        run()
