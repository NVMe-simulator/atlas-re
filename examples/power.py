"""What-if example using only the power state descriptors of an Atlas dossier.

Use atlas-re validate DIR first. Each request is an independent thought experiment.
No APST policy, transition energy, queue latency or NAND timing is inferred.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys


def require(condition, message):
    if not condition:
        raise ValueError(message)


def evidence(record):
    data = bytes.fromhex(record['hex'])
    require(len(data) == 160 and sha256(data).hexdigest() == record['sha256'], 'bad descriptor evidence')
    return data


def verify_states(raw, states):
    require(len(states) == 5, 'expected five descriptors')
    for i, state in enumerate(states):
        mp, _, flags, entry, leave = struct.unpack_from('<HBBII', raw, 32*i)
        require((state['id'], state['operational'], state['max_power_uw'],
                 state['entry_latency_us'], state['exit_latency_us']) ==
                (i, not bool(flags & 2), mp*(100 if flags & 1 else 10000), entry or None, leave or None),
                'power state differs from the archived bytes')


def profiles(index, artifacts):
    for obs in index['observations']:
        if obs['kind'] != 'nvme_power_states' and 'proposed_states' not in obs:
            continue
        item = artifacts[obs['artifact']]
        require(obs['status'] == 'hypothesis' and obs['artifact_sha256'] == item['sha256'], 'wrong scope or artifact')
        if obs['kind'] == 'nvme_power_states':
            table, = [r for r in item['nvme_psd'] if r['sha256'] == obs['span_sha256']]
            raw = evidence(table)
            states = obs['states']
            variant = 'package_defaults'
        else:
            require(obs['kind'] == 'phison_nvme_fields' and obs['scope'] == 'masked_fields', 'unexpected mask')
            table, = [r for r in item['nvme_psd'] if r['sha256'] == obs['psd_sha256']]
            record, = [r for r in item['phison_nvme'] if r['sha256'] == obs['span_sha256']
                       and r.get('mask', {}).get('sha256') == obs['mask_sha256']]
            raw = bytes((x & ~m) | (y & m) for x, y, m in
                        zip(evidence(table), evidence(record), evidence(record['mask']), strict=True))
            require(sha256(raw).hexdigest() == obs['proposed_sha256'], 'unexpected masked result')
            states = obs['proposed_states']
            variant = 'masked_candidate'
        verify_states(raw, states)
        yield obs['artifact'], variant, sha256(raw).hexdigest(), states


def scenario(state, idle, after):
    """Assume a sleep request after a timeout, non-cancellable entry and wake on arrival."""
    entry, leave = state['entry_latency_us'], state['exit_latency_us']
    require(entry and leave and not state['operational'], 'expected non-operational state with both latencies')
    # A request at the timeout wins the tie. Arrival during entry waits for entry and then exit.
    if idle <= after:
        phase, asleep, delay = 'awake', 0, 0
    elif idle < after+entry:
        phase, asleep, delay = 'entering', 0, after+entry-idle+leave
    else:
        phase, asleep, delay = 'asleep', idle-after-entry, leave
    return dict(state=state['id'], idle_us=idle, arrival_phase=phase, resident_us=asleep,
                extra_wait_us=delay, resident_energy_at_max_pj=asleep*state['max_power_uw'])


def evaluate(folder, intervals, after):
    require(type(after) is int and after >= 0 and intervals and
            all(type(t) is int and t >= 0 for t in intervals), 'expected nonnegative microseconds')
    index = json.loads((folder/'simulator.json').read_bytes())
    require(index['schema_version'] == 3, 'expected simulator.json v3')
    raw = (folder/'provenance.json').read_bytes()
    require(sha256(raw).hexdigest() == index['sha256']['provenance.json'], 'provenance hash mismatch')
    provenance = json.loads(raw)
    require(index['source_sha256'] == provenance['source_sha256'], 'source hash mismatch')
    artifacts = {row['id']: row for row in provenance['artifacts']}
    results = []
    for mid, variant, fingerprint, states in profiles(index, artifacts):
        scenarios = [scenario(state, idle, after) for idle in intervals for state in states if not state['operational']]
        results.append(dict(artifact=mid, variant=variant, table_sha256=fingerprint, scenarios=scenarios))
    require(results, 'no complete five-state descriptor table in this dossier')
    return dict(source_sha256=index['source_sha256'], status='hypothesis', enter_after_us=after,
                assumptions=['independent idle intervals', 'host wins a tie with entry timeout',
                             'non-cancellable entry', 'request wakes the controller',
                             'resident energy at declared maximum excludes both transitions'],
                profiles=results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--idle-us', nargs='+', type=int, required=True)
    parser.add_argument('--enter-after-us', type=int, required=True)
    args = parser.parse_args()
    try:
        result = evaluate(args.folder, args.idle_us, args.enter_after_us)
    except (ValueError, KeyError, TypeError, OSError, AttributeError) as exc:
        sys.exit(f'power example: {exc}')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
