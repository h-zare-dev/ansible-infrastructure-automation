"""Conservative one-host waves and evidence checks. No remote access."""
import math


PROFILES = {'balanced': 'general', 'forwarding': 'port_forward',
            'tunnel': 'gre_tunnel', 'tcp_endpoint': 'pasarguard_node'}


def waves(names, hosts):
    # The operator's first host is the canary. Alternate pools when possible.
    remaining = list(names)
    previous = None
    while remaining:
        name = next((n for n in remaining if hosts[n].get('server_pool', 'default') != previous), remaining[0])
        remaining.remove(name)
        previous = hosts[name].get('server_pool', 'default')
        yield name


# Admission floors, not performance targets. Avoid drawing conclusions from SSH alone.
MIN_RTT_SAMPLES = 10
MIN_BPS = 1_000_000
MIN_PPS = 100


class InsufficientEvidence(ValueError):
    pass


def evidence(report):
    if report['status'] == 'CRITICAL' or not report['default_route_interfaces']:
        raise ValueError('unhealthy baseline')
    links = {name: report['interfaces'][name] for name in report['default_route_interfaces']}
    if not all(link['qdisc'] for link in links.values()):
        raise ValueError('queue coverage required')
    runtime = report['runtime']
    count = runtime.get('tcp_rtt_samples') if isinstance(runtime, dict) else None
    if type(count) is not int or count < MIN_RTT_SAMPLES:
        raise InsufficientEvidence('INSUFFICIENT_SAMPLES')
    sample = {
        'cpu': report['cpu']['busy_pct'], 'memory': report['memory']['used_pct'],
        'conntrack': report['conntrack']['used_pct'], 'drops': report['softnet_deltas']['dropped'],
        'rtt': report['runtime']['median_tcp_rtt_ms'],
        'retransmits': report['tcp_deltas']['retransmits_per_100_out_segments'],
        'seconds': report['sample_seconds'],
    }
    for key in ('rx_bps', 'tx_bps', 'rx_pps', 'tx_pps', 'rx_drops_delta', 'tx_drops_delta'):
        sample[key] = sum(v[key] for v in links.values())
    sample['queue'] = sum(q['drops_total'] for v in links.values() for q in v['qdisc'])
    if any(type(x) not in (int, float) or not math.isfinite(x) or x < 0 for x in sample.values()):
        raise ValueError('incomplete sample')
    if not sample['seconds']:
        raise ValueError('empty window')
    if sample['rx_pps'] + sample['tx_pps'] < MIN_PPS or sample['rx_bps'] + sample['tx_bps'] < MIN_BPS:
        raise InsufficientEvidence('INSUFFICIENT_TRAFFIC')
    return sample


def compare(before, after):
    try:
        a, b = evidence(before), evidence(after)
        for key in ('default_route_interfaces',):
            if before[key] != after[key]:
                return 'INCOMPARABLE'
        if before['runtime']['container_started_at'] != after['runtime']['container_started_at']:
            return 'RUNTIME_CHANGED'
        if not .9 <= b['seconds'] / a['seconds'] <= 1.1:
            return 'INCOMPARABLE'
        for metric in ('bps', 'pps'):
            def total(s):
                return s['rx_' + metric] + s['tx_' + metric]
            if not .75 <= total(b) / total(a) <= 1.25:
                return 'INCOMPARABLE'
        if (b['rtt'] > a['rtt'] * 1.5 + 5 or b['retransmits'] > a['retransmits'] + 1
                or any(b[k] > a[k] + 10 for k in ('cpu', 'memory', 'conntrack'))
                or any(b[k] > a[k] for k in ('drops', 'queue', 'rx_drops_delta', 'tx_drops_delta'))):
            return 'DEGRADED'
        return 'OK'
    except InsufficientEvidence as error:
        return str(error)
    except (ValueError, KeyError, TypeError, ArithmeticError):
        return 'EVIDENCE_UNAVAILABLE'
