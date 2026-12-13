"""One tiny stripped ELF, real Ghidra, zero agent calls. Symbols are oracle only."""
import json
from pathlib import Path
import tempfile
from ghidra_smoke import cli
from atlas_re.mcp_bridge import Bridge

# Offsets and expected effects refer to the tiny C oracle only.
SITES = (
    ('indexed', 8, 'indexed_access'),
    ('increment', 8, 'increment'),
    ('decrement', 8, 'decrement'),
    ('retreat', 12, 'masked_decrement'),
    ('advance', 12, 'masked_increment'),
    ('threshold', 8, 'threshold'),
    ('select_min', 36, 'running_comparison'),
)


def run(tmp):
    fixtures = Path(__file__).parent / 'fixtures'
    binary = fixtures / 'discovery.elf'
    symbols = {name: hex(int(addr, 16)) for name, addr in
               (line.split() for line in (fixtures / 'discovery.symbols').read_text().splitlines())}
    state = tmp / 'current'
    ready = cli(['prepare', str(binary), '--state', str(state), '--out', str(tmp/'out'),
                 '--function-budget', str(len(SITES))])
    assert ready['status'] == 'READY', ready
    bridge = Bridge(state, False)
    def call(tool, **kw):
        return bridge.call(tool, dict(module='m000', **kw))
    try:
        inventory = call('mechanism_map')
        tables = [t for g in inventory['landmarks'] for t in g['table_leads']]
        entries = [a for g in inventory['landmarks'] for a in g['members']]
        next_offset = inventory['next_offset']
        while next_offset is not None:
            page = call('mechanism_map', offset=next_offset)
            tables.extend(t for g in page['landmarks'] for t in g['table_leads'])
            entries.extend(a for g in page['landmarks'] for a in g['members'])
            next_offset = page['next_offset']
        assert inventory['entries'] == len(set(entries)) == len(entries) >= 20, inventory
        assert all(symbols[name] in entries for name in ('combine', 'extra', 'lookup', 'commit', 'tick'))
        targets = {w['target'] for t in tables if t['base'] == symbols['steps'] for w in t['without_entry']}
        assert targets == {symbols['leaf'+str(n)] for n in range(17,21)} - set(entries), tables
        hits = {}
        for name, anchor in [('ftl_mapping', 'lookup'), ('rain', 'combine'), ('other', 'extra')]:
            cli(['pass', '--begin', name, '--state', str(state)])
            leads = bridge.call('subsystem_leads', {})
            hits[name] = next((i for i, r in enumerate(leads, 1) if r['address'] == symbols[anchor]), None)
            assert hits[name], (anchor, leads, symbols)
        route = call('call_route', address=symbols['tick'], target=symbols['combine'])
        hops = route['hops']
        assert [h['target'] for h in hops] == [symbols['commit'], symbols['combine']], route
        sites = call('access_sites', address=symbols['flag'])['sites']
        store = next(row for row in sites if row['entry'] == symbols['commit'] and row['kind'] == 'WRITE')
        try:
            call('operand_slice', address=store['site'])
        except ValueError as exc:
            assert 'open function' in str(exc), exc
        else:
            raise AssertionError('slice bypassed opening budget')
        page = call('function', address=symbols['commit'], focus=store['site'], limit=2)
        assert any(store['site'] + ':' in v for v in page['files'].values())
        sliced = call('operand_slice', address=store['site'])
        assert sliced['status'] == 'candidate_slice' and sliced['operations'], sliced
        writer = next(row for row in call('access_sites', address=symbols['parity'])['sites']
                      if row['entry'] == symbols['combine'] and row['kind'] == 'WRITE')
        call('function', address=symbols['combine'], focus=writer['site'])
        effects = call('state_changes', address=symbols['combine'])
        assert any(w['site']==writer['site'] and 32 in w['raw_store_bits'] for w in effects['writes']), effects
        paths = call('object_paths', address=symbols['flag'])
        assert any(r['entry']==symbols['commit'] for r in paths['paths']), paths
        graph = call('operand_slice', address=writer['site'])
        assert any(o['op'] == 'INT_XOR' for o in graph['operations']), graph
        cli(['pass', '--begin', 'gc', '--state', str(state)])
        checks = {}
        for fn, offset, kind in SITES:
            site = hex(int(symbols[fn], 16)+offset)
            call('function', address=symbols[fn], focus=site)
            result = call('operand_slice', address=site)
            matches = [r for r in result['patterns'] if r['kind'] == kind]
            assert len(matches) == 1 and matches[0]['status'] == 'candidate', result
            checks[kind] = matches[0]
        assert checks['indexed_access']['byte_offset_mask'] == '0x1fc'
        assert checks['masked_increment']['local_cases'] == [dict(value=62, stored=63), dict(value=63, stored=0)]
        assert checks['masked_decrement']['local_cases'] == [dict(value=0, stored=63), dict(value=1, stored=0)]
        assert checks['decrement']['local_cases'][0] == dict(value=0, stored=0xffffffff)
        assert checks['masked_increment']['mask'] == '0x3f'
        assert checks['increment']['bits'] == 32
        assert checks['running_comparison']['comparison'] == 'INT_LESS'
        assert {r['value']: r['predicate'] for r in checks['threshold']['local_cases']} == {45: False, 46: False, 47: True}
        return dict(entries=len(entries), top6_rank=hits, table_targets=len(targets), call_hops=len(hops), flag_xrefs=len(sites),
                    slice_operations=len(graph['operations']), patterns=sorted(checks))
    finally:
        cli(['abort', '--state', str(state)])


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as folder:
        print(json.dumps(run(Path(folder))))
