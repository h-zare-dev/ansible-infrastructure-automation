#!/usr/bin/python
"""Bounded, read-only Linux measurements for the infrastructure audit."""
from __future__ import annotations

DOCUMENTATION = r'''
module: linux_audit
short_description: Sample Linux resource and network counters without tuning
options:
  sample_seconds:
    description: Seconds between counter snapshots (1 through 10).
    type: int
    default: 3
'''
EXAMPLES = r'''
- name: Sample host
  linux_audit:
    sample_seconds: 3
'''
RETURN = r'''
report:
  description: Sanitized measurements, findings and coverage.
  returned: success
  type: dict
'''
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import time
import urllib.request


def read(path):
    try:
        return Path(path).read_text(errors='replace')
    except OSError:
        return None


def integer(path):
    try:
        return int(read(path))
    except (TypeError, ValueError):
        return None


def command(*args):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=3, check=False)
        return r.stdout.strip() if r.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def mapping(path):
    data = read(path)
    if data is None:
        return {}
    result = {}
    for line in data.splitlines():
        parts = line.replace(':', ' ').split()
        if len(parts) >= 2:
            try:
                result[parts[0]] = int(parts[1])
            except ValueError:
                pass
    return result


def protocols(path):
    lines = (read(path) or '').splitlines()
    result = {}
    for header, values in zip(lines[::2], lines[1::2]):
        h, v = header.split(), values.split()
        if len(h) != len(v) or not h or h[0] != v[0]:
            continue
        for key, value in zip(h[1:], v[1:]):
            try:
                result[h[0] + key] = int(value)
            except ValueError:
                pass
    return result


def delta(before, after):
    return after - before if before is not None and after is not None and after >= before else None


def softnet():
    try:
        rows = [[int(v, 16) for v in line.split()[:3]] for line in (read('/proc/net/softnet_stat') or '').splitlines()]
        return [sum(col) for col in zip(*rows)] if rows and all(len(r) == 3 for r in rows) else None
    except ValueError:
        return None


CT_COUNTERS = ('insert_failed', 'drop', 'early_drop')


def conntrack():
    # Unsupported procfs counters are different from malformed or unreadable data.
    try:
        text = Path('/proc/net/stat/nf_conntrack').read_text()
    except FileNotFoundError:
        tool = shutil.which('conntrack')
        if not tool:
            return 'unsupported', {}
        lines = (command(tool, '-S') or '').splitlines()
        try:
            rows = [dict(field.split('=', 1) for field in line.split()) for line in lines]
            return 'netlink', {key: sum(int(row[key]) for row in rows) for key in CT_COUNTERS if rows}
        except (ValueError, KeyError):
            return 'netlink', {}
    except (OSError, UnicodeError):
        return 'procfs', {}
    try:
        header, *rows = [line.split() for line in text.splitlines()]
        return 'procfs', {key: sum(int(row[header.index(key)], 16) for row in rows)
                          for key in CT_COUNTERS if key in header and rows}
    except (ValueError, IndexError):
        return 'procfs', {}


def snapshot():
    cpu = {}
    for line in (read('/proc/stat') or '').splitlines():
        cols = line.split()
        if cols and cols[0].startswith('cpu'):
            try:
                cpu[cols[0]] = [int(x) for x in cols[1:9]]
            except ValueError:
                continue
    net = {}
    for line in (read('/proc/net/dev') or '').splitlines()[2:]:
        iface, sep, values = line.partition(':')
        if sep:
            try:
                net[iface.strip()] = [int(x) for x in values.split()]
            except ValueError:
                pass
    ct_source, counters = conntrack()
    return {'cpu': cpu, 'net': net, 'tcp': {**protocols('/proc/net/snmp'), **protocols('/proc/net/netstat')},
            'softnet': softnet(), 'conntrack': counters, 'ct_source': ct_source, 'vm': mapping('/proc/vmstat'), 'time': time.monotonic()}


def cpu_usage(a, b):
    if not a or not b or len(a) != len(b) or len(a) < 8:
        return None
    changes = [delta(x, y) for x, y in zip(a, b)]
    if None in changes or not sum(changes):
        return None
    total = sum(changes)
    pct = lambda x: round(100 * x / total, 2)
    return {'busy_pct': pct(total - changes[3] - changes[4]), 'iowait_pct': pct(changes[4]),
            'steal_pct': pct(changes[7]), 'softirq_pct': pct(changes[6])}


def rate(a, b, seconds, factor=1):
    d = delta(a, b)
    return round(d * factor / seconds, 2) if d is not None and seconds > 0 else None


def pressure(resource):
    text = read('/proc/pressure/' + resource)
    if not text:
        return None
    values = {}
    for line in text.splitlines():
        try:
            kind, *parts = line.split()
            values[kind] = float(next(x.split('=')[1] for x in parts if x.startswith('avg10=')))
        except (ValueError, StopIteration, IndexError):
            continue
    return values or None


def collector_coverage():
    # Query only the local standard exporter, never follow redirects or use proxies.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        with opener.open('http://127.0.0.1:9100/metrics', timeout=2) as response:
            data = response.read(2_000_001)
            if len(data) > 2_000_000:
                return None
        return {family: (b'\n' + family.encode() + b'{') in data or (b'\n' + family.encode() + b' ') in data
                for family in ('node_cpu_seconds_total', 'node_memory_MemAvailable_bytes', 'node_network_receive_bytes_total',
                               'node_netstat_Tcp_RetransSegs', 'node_nf_conntrack_entries', 'node_softnet_dropped_total')}
    except (OSError, ValueError):
        return None


def runtime_evidence(docker):
    # Return only numeric limits and start times. Do not copy peer addresses or container config.
    processes = {}
    for entry in Path('/proc').glob('[0-9]*/comm'):
        name = (read(entry) or '').strip()
        if name not in {'xray', 'pg-node', 'haproxy', 'node_exporter', 'prometheus-node', 'docker-proxy'}:
            continue
        limits = read(entry.parent / 'limits') or ''
        match = re.search(r'^Max open files\s+(\d+|unlimited)\s+(\d+|unlimited)', limits, re.M)
        if match and len(processes.setdefault(name, [])) < 16:
            processes[name].append({'soft': match[1], 'hard': match[2]})
    starts = None
    if docker:
        ids = (command('docker', 'ps', '-q') or '').split()[:64]
        if ids and all(re.fullmatch('[a-f0-9]{12,64}', item) for item in ids):
            values = command('docker', 'inspect', '--format', '{{.State.StartedAt}}', *ids)
            if values:
                starts = sorted(values.splitlines())
    output = command('ss', '-tinH', 'state', 'established') or ''
    samples = sorted(float(v) for v in re.findall(r'\brtt:([0-9]+(?:\.[0-9]+)?)/', output))
    return {'open_files': processes, 'container_started_at': starts, 'tcp_rtt_samples': len(samples),
            'median_tcp_rtt_ms': samples[len(samples) // 2] if samples else None}


def collect(seconds):
    a = snapshot()
    time.sleep(seconds)
    b = snapshot()
    elapsed = b['time'] - a['time']
    mem = mapping('/proc/meminfo')
    total, avail = mem.get('MemTotal'), mem.get('MemAvailable')
    used = round(100 * (total - avail) / total, 2) if total and avail is not None else None
    current, maximum = integer('/proc/sys/net/netfilter/nf_conntrack_count'), integer('/proc/sys/net/netfilter/nf_conntrack_max')
    ct_pct = round(100 * current / maximum, 2) if current is not None and maximum else None
    interfaces = {}
    try:
        routes = json.loads(command('ip', '-j', 'route', 'show', 'default') or 'null')
        uplinks = sorted({r['dev'] for r in routes if 'dev' in r}) if isinstance(routes, list) else None
    except (ValueError, TypeError):
        uplinks = None
    try:
        qdisc = json.loads(command('tc', '-s', '-j', 'qdisc', 'show') or 'null')
    except ValueError:
        qdisc = None
    for iface, end in b['net'].items():
        if iface == 'lo' or len(end) < 16 or '/' in iface:
            continue
        start = a['net'].get(iface, [])
        if len(start) < 16:
            start = [None] * 16
        base = Path('/sys/class/net') / iface
        speed = integer(base / 'speed')
        interfaces[iface] = {
            'rx_bps': rate(start[0], end[0], elapsed, 8), 'tx_bps': rate(start[8], end[8], elapsed, 8),
            'rx_pps': rate(start[1], end[1], elapsed), 'tx_pps': rate(start[9], end[9], elapsed),
            'rx_errors_delta': delta(start[2], end[2]), 'tx_errors_delta': delta(start[10], end[10]),
            'rx_drops_delta': delta(start[3], end[3]), 'tx_drops_delta': delta(start[11], end[11]),
            'link_speed_mbps': speed if speed is not None and speed > 0 else None,
            'mtu': integer(base / 'mtu'), 'rx_queues': len(list((base / 'queues').glob('rx-*'))) if (base / 'queues').is_dir() else None,
            'tx_queues': len(list((base / 'queues').glob('tx-*'))) if (base / 'queues').is_dir() else None,
            'qdisc': [{'kind': q.get('kind'), 'drops_total': q.get('drops'), 'overlimits_total': q.get('overlimits'),
                       'backlog_bytes': q.get('backlog'), 'qlen': q.get('qlen')} for q in qdisc if q.get('dev') == iface] if isinstance(qdisc, list) else None}
    tcp_names = ('Tcp:RetransSegs', 'Tcp:OutSegs', 'TcpExt:ListenOverflows', 'TcpExt:ListenDrops', 'TcpExt:TCPBacklogDrop')
    tcp = {k: delta(a['tcp'].get(k), b['tcp'].get(k)) for k in tcp_names}
    tcp['established'] = b['tcp'].get('Tcp:CurrEstab')
    socket_stats = {}
    for line in (read('/proc/net/sockstat') or '').splitlines():
        kind, _, values = line.partition(':')
        cols = values.split()
        socket_stats[kind] = {k: int(v) for k, v in zip(cols[::2], cols[1::2]) if v.isdigit()}
    tcp['socket_summary'] = socket_stats or None
    if tcp['Tcp:OutSegs'] and tcp['Tcp:RetransSegs'] is not None:
        tcp['retransmits_per_100_out_segments'] = round(100 * tcp['Tcp:RetransSegs'] / tcp['Tcp:OutSegs'], 2)
    else:
        tcp['retransmits_per_100_out_segments'] = None
    soft = {k: delta(a['softnet'][i], b['softnet'][i]) if a['softnet'] and b['softnet'] else None
            for i, k in enumerate(('processed', 'dropped', 'time_squeeze'))}
    source = b['ct_source'] if a['ct_source'] == b['ct_source'] else 'changed'
    ct = {k: delta(a['conntrack'].get(k), b['conntrack'].get(k)) if source != 'changed' else None
          for k in CT_COUNTERS}
    file_nr = (read('/proc/sys/fs/file-nr') or '').split()
    fd = [int(x) for x in file_nr] if len(file_nr) == 3 and all(x.isdigit() for x in file_nr) else None
    findings = []
    def finding(key, value, warning, critical, detail):
        status = 'UNKNOWN' if value is None else 'CRITICAL' if value >= critical else 'WARNING' if value >= warning else 'OK'
        findings.append({'metric': key, 'status': status, 'value': value, 'next_check': detail})
    cpu = cpu_usage(a['cpu'].get('cpu'), b['cpu'].get('cpu'))
    finding('cpu_busy_pct', cpu['busy_pct'] if cpu else None, 80, 95, 'Inspect per-core CPU, steal and softirq over comparable load.')
    finding('cpu_steal_pct', cpu['steal_pct'] if cpu else None, 5, 15, 'Check hypervisor contention over a longer interval.')
    finding('memory_used_pct', used, 80, 95, 'Inspect available memory, PSI and OOM history.')
    finding('conntrack_pct', ct_pct, 75, 90, 'Check conntrack failures and memory before changing capacity.')
    for key, value in {**{'softnet_' + k: v for k, v in soft.items() if k != 'processed'},
                       **{'conntrack_' + k: v for k, v in ct.items()}, 'listen_overflows': tcp['TcpExt:ListenOverflows'],
                       'oom_kills': delta(a['vm'].get('oom_kill'), b['vm'].get('oom_kill'))}.items():
        finding(key, value, 1, float('inf'), 'Confirm sustained increments and correlate with traffic; short samples are diagnostic.')
    for iface, counters in interfaces.items():
        for metric in ('rx_drops_delta', 'tx_drops_delta', 'rx_errors_delta', 'tx_errors_delta'):
            finding(iface + '_' + metric, counters[metric], 1, float('inf'), 'Check interface counter rates under similar traffic; distinguish virtual and physical links.')
    services = {name: command('systemctl', 'is-active', name) for name in ('docker.service', 'prometheus-node-exporter.service', 'node_exporter.service', 'pasarguard.service', 'haproxy.service', 'portfw-nft.service')}
    # is-active exits nonzero for inactive; distinguish it from unavailable systemd.
    services = {name: status or command('systemctl', 'show', '--property=ActiveState', '--value', name) for name, status in services.items()}
    sysctl = {name: (read('/proc/sys/' + name.replace('.', '/')) or '').strip() or None for name in (
        'net.core.somaxconn', 'net.core.netdev_max_backlog', 'net.core.rmem_max', 'net.core.wmem_max', 'net.ipv4.tcp_rmem',
        'net.ipv4.tcp_wmem', 'net.ipv4.tcp_congestion_control', 'net.core.default_qdisc', 'net.ipv4.ip_forward')}
    coverage = collector_coverage()
    docker_rows = command('docker', 'ps', '-a', '--format', '{{.Names}}\t{{.State}}\t{{.Image}}') if services['docker.service'] == 'active' else None
    containers = None if docker_rows is None else {}
    for row in (docker_rows or '').splitlines():
        name, sep, details = row.partition('\t')
        state, _, image = details.partition('\t')
        if re.fullmatch(r'(?:docker\.io/)?pasarguard/node(?::[^/@]+)?(?:@[^/]+)?', image):
            name = 'pasarguard'
        for kind in ('pasarguard', 'node-exporter', 'node_exporter', 'gluetun', 'pia'):
            if sep and kind in name.lower():
                bucket = containers.setdefault(kind, {})
                if state in ('running', 'exited', 'dead', 'paused', 'restarting', 'created', 'removing'):
                    bucket[state] = bucket.get(state, 0) + 1
                break

    statuses = {f['status'] for f in findings}
    status = next((s for s in ('CRITICAL', 'WARNING', 'UNKNOWN', 'OK') if s in statuses), 'UNKNOWN')
    try:
        os_info = platform.freedesktop_os_release() if hasattr(platform, 'freedesktop_os_release') else {}
    except OSError:
        os_info = {}
    uptime = (read('/proc/uptime') or '').split()
    cpuinfo = (read('/proc/cpuinfo') or '').splitlines()
    model = next((line.split(':', 1)[1].strip() for line in cpuinfo if line.startswith('model name') and ':' in line), None)
    return {'schema': 1, 'sample_seconds': round(elapsed, 2), 'status': status, 'findings': findings,
            'runtime': runtime_evidence(services['docker.service'] == 'active'),
            'kernel': platform.release(), 'os': os_info.get('PRETTY_NAME'), 'virtualization': command('systemd-detect-virt'),
            'logical_cpus': os.cpu_count(), 'cpu_model': model, 'load_average': list(os.getloadavg()), 'cpu': cpu, 'per_core': {k: cpu_usage(a['cpu'].get(k), v) for k, v in b['cpu'].items() if k != 'cpu'},
            'memory': {'total_kib': total, 'available_kib': avail, 'used_pct': used, 'swap_total_kib': mem.get('SwapTotal'), 'swap_free_kib': mem.get('SwapFree')},
            'pressure_avg10': {k: pressure(k) for k in ('cpu', 'memory', 'io')}, 'conntrack': {'count': current, 'max': maximum, 'used_pct': ct_pct, 'deltas': ct, 'counter_source': source},
            'tcp_deltas': tcp, 'softnet_deltas': soft, 'interfaces': interfaces, 'default_route_interfaces': uplinks, 'sysctl': sysctl,
            'fd_allocated_unused_max': fd, 'uptime_seconds': float(uptime[0]) if uptime else None, 'reboot_required': Path('/run/reboot-required').exists(),
            'services': services, 'container_state_counts': containers, 'resolver_nameserver_count': sum(line.startswith('nameserver ') for line in (read('/etc/resolv.conf') or '').splitlines()) if read('/etc/resolv.conf') is not None else None,
            'local_exporter_coverage': coverage}


def main():
    from ansible.module_utils.basic import AnsibleModule
    module = AnsibleModule(argument_spec={'sample_seconds': {'type': 'int', 'default': 3}}, supports_check_mode=True)
    seconds = module.params['sample_seconds']
    if not 1 <= seconds <= 10 or platform.system() != 'Linux':
        module.fail_json(msg='Linux only; sample_seconds must be 1 through 10.')
    module.exit_json(changed=False, report=collect(seconds))


if __name__ == '__main__':
    main()
