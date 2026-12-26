#!/usr/bin/python
"""Adaptive settings for the existing optimization role (host namespace only)."""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

DOCUMENTATION = r'''
module: optimization_adaptive
short_description: Plan and reconcile adaptive host network memory
description:
  - Internal module of the optimization role.
  - Supports read-only reporting, check mode, explicit apply and rollback.
options:
  mode:
    type: str
    required: true
    choices: [report, apply, rollback]
  transaction:
    type: str
    default: ""
  profile:
    type: str
    default: auto
  legacy_profile:
    type: str
    default: network-host
  groups:
    type: list
    elements: str
    default: []
  hardware:
    type: dict
    required: true
  hints:
    type: dict
    default: {}
  tcp_memory_policy:
    type: str
    choices: [preserve, budget]
    default: preserve
  qdisc_mode:
    type: str
    choices: [preserve, persist_only]
    default: preserve
  sysctl_file:
    type: path
    required: true
author: ansible-infrastructure-automation maintainers
'''
EXAMPLES = r'''
- name: Inspect adaptive parameters
  optimization_adaptive:
    mode: report
    hardware: {}
    sysctl_file: /etc/sysctl.d/99-vpn-network-tuning.conf
'''
RETURN = r'''
summary:
  description: Sanitized hardware, current values, proposed values and warnings.
  type: dict
  returned: always
'''

MIB = 1024 ** 2
PROFILES = {'general', 'pasarguard_node', 'pia_gateway', 'pasarguard_pia',
            'gre_tunnel', 'port_forward', 'haproxy'}
ENDPOINTS = {'pasarguard_node', 'pia_gateway', 'pasarguard_pia', 'haproxy'}
BUFFER_KEYS = ('net.core.rmem_max', 'net.core.wmem_max',
               'net.core.rmem_default', 'net.core.wmem_default',
               'net.ipv4.tcp_rmem', 'net.ipv4.tcp_wmem')
CT = 'net.netfilter.nf_conntrack_max'
COUNT = 'net.netfilter.nf_conntrack_count'
TCP_MEM = 'net.ipv4.tcp_mem'
QDISC = 'net.core.default_qdisc'
KEYS = (*BUFFER_KEYS, CT, COUNT, TCP_MEM, QDISC,
        'net.ipv4.tcp_moderate_rcvbuf', 'net.ipv4.tcp_notsent_lowat',
        'net.ipv4.tcp_available_congestion_control',
        'net.ipv4.tcp_congestion_control', 'net.core.netdev_max_backlog',
        'net.core.netdev_budget', 'net.core.netdev_budget_usecs')
MARKER = '# Managed by Ansible: native VPN optimization'
BACKUP_DIR = Path('/var/lib/ansible-optimization')
PROFILE_DIR = Path('/etc/sysctl.d')


def profile_for(explicit, groups, legacy):
    if explicit != 'auto':
        if explicit not in PROFILES:
            raise ValueError('Unknown workload profile: ' + explicit)
        return explicit, 'explicit inventory override'
    g = set(groups)
    node = bool(g & {'pasarguard_nodes', 'pasarguard-nodes'}) or legacy == 'vpn-node'
    pia = bool(g & {'pia_gateways', 'pia_gateway', 'pia_nodes'})
    if node and pia:
        return 'pasarguard_pia', 'PasarGuard and PIA membership'
    if node:
        return 'pasarguard_node', 'PasarGuard membership or vpn-node alias'
    if pia:
        return 'pia_gateway', 'PIA membership'
    for name, aliases in (
        ('haproxy', {'haproxy', 'haproxy_nodes'}),
        ('gre_tunnel', {'gre_tunnel', 'gre_tunnels', 'tunnel_nodes'}),
        ('port_forward', {'port_forward_nodes', 'port-forward'}),
    ):
        if g & aliases:
            return name, 'inventory group ' + name
    return 'general', 'conservative fallback'


def normalized(value):
    return ' '.join(str(value).split())


def number(value):
    return int(value) if value is not None else 0


def plan(hardware, hints, live, profile, tcp_policy='preserve', qdisc_mode='preserve'):
    """Pure calculation. Live reads are strings; budgets are bytes unless labelled."""
    h = {key: int(value or 0) for key, value in hints.items()}
    if any(value < 0 for value in h.values()):
        raise ValueError('Optimization hints must be non-negative integers')
    ram = number(hardware.get('ram_mib'))
    limit = number(hardware.get('cgroup_memory_mib'))
    ram = min(ram, limit) if ram and limit else ram or limit
    cpus = number(hardware.get('effective_cpus')) or number(hardware.get('logical_cpus')) or 1
    warnings = []
    desired = {}
    if not ram:
        warnings.append('Unknown RAM: preserve memory settings.')
    # App reserve is deliberately separate from the socket maximum.
    reserve_pct = {'pasarguard_pia': 65, 'pasarguard_node': 55,
                   'pia_gateway': 55, 'haproxy': 45}.get(profile, 40)
    connections = h.get('connections', 0)
    if connections >= 20000:
        reserve_pct = max(65, reserve_pct)
    reserve = h.get('application_reserve_mib') or ram * reserve_pct // 100
    available = max(0, ram - reserve)
    if ram and reserve >= ram:
        warnings.append('Application reserve exhausts RAM; preserve TCP and conntrack capacity.')
    bdp = h.get('bandwidth_mbps', 0) * h.get('rtt_ms', 0) * 125
    endpoint = profile in ENDPOINTS
    cap = 0
    if endpoint and available >= 128:
        # Saturation guard: single-core/small-memory hosts do not get large queues.
        ceiling = min(64, max(2, available // 192))
        ceiling = min(ceiling, 8 if cpus <= 2 else 16 if ram <= 16384 else 64)
        base = 4 if ram < 4096 else 8 if ram < 8192 else 16 if ram <= 16384 else 32
        # A known long path can increase the baseline only within the budget.
        # Aggregate link speed is not an estimate of every flow's BDP.
        requested = max(base, (bdp + MIB - 1) // MIB)
        candidates = [x for x in (2, 4, 8, 16, 32, 64) if x <= ceiling]
        cap = next((x for x in candidates if x >= requested), candidates[-1])
        override = h.get('tcp_max_mib', 0)
        if override:
            if not 2 <= override <= 64 or override > max(2, available // 128):
                raise ValueError('TCP maximum override must be 2–64 MiB and fit the memory budget')
            cap = override
        if bdp > cap * MIB:
            warnings.append('Path BDP exceeds candidate cap; measure per-flow throughput before applying.')
        if all(key in live for key in BUFFER_KEYS):
            maximum = cap * MIB
            for key in BUFFER_KEYS[:2]:
                desired[key] = str(maximum)
            for key in BUFFER_KEYS[2:4]:
                desired[key] = str(min(number(live[key]), 262144, maximum))
            for key in BUFFER_KEYS[4:]:
                minimum, default, _ = map(int, live[key].split())
                if not 0 < minimum <= default or minimum > maximum:
                    raise ValueError('Invalid live TCP buffer vector: ' + key)
                default = min(max(minimum, min(default, 262144)), maximum)
                desired[key] = f'{minimum} {default} {maximum}'
        else:
            warnings.append('Incomplete socket buffer keys: preserve the entire buffer family.')
        if live.get('net.ipv4.tcp_moderate_rcvbuf') == '0':
            warnings.append('TCP receive autotuning is disabled; investigate before changing policy.')
    elif h.get('tcp_max_mib'):
        warnings.append('TCP ceiling override ignored for non-endpoint or insufficient-memory profile.')
    page = number(hardware.get('page_size_bytes'))
    budget = min(available * MIB // 5, ram * MIB * 8 // 100)
    if tcp_policy == 'budget' and endpoint and page and budget >= 16 * MIB and TCP_MEM in live:
        pages = budget // page
        if hardware.get('tcp_allocated_pages') is None or number(hardware.get('tcp_allocated_pages')) >= pages // 2:
            warnings.append('Current TCP memory is unknown or above candidate low threshold; preserve tcp_mem.')
        else:
            desired[TCP_MEM] = f'{pages // 2} {pages * 3 // 4} {pages}'
    if tcp_policy == 'preserve':
        warnings.append('tcp_mem left unchanged (including any existing persistent override).')
    tracked = max(h.get('tracked_connections', 0), h.get('expected_users', 0) * 36)
    if CT in live and COUNT in live and available >= 128:
        count = number(live[COUNT])
        current = number(live[CT])
        # Approximate 1 KiB per entry including overhead; not a hard allocation.
        ct_budget = min(4194304, available * MIB * 8 // 100 // 1024)
        demand = max(count * 2, tracked * 3 // 2)
        target = min(ct_budget, ((demand + 16383) // 16384) * 16384)
        desired[CT] = str(max(current, target))
        if demand > ct_budget or current > ct_budget:
            warnings.append('Conntrack demand/current capacity exceeds estimated memory budget; no shrink.')
        if count * 100 >= current * 70:
            warnings.append('Conntrack utilization >=70%; investigate load and lifetimes.')
    if qdisc_mode == 'persist_only':
        if QDISC in live and hardware.get('fq_available'):
            desired[QDISC] = 'fq'
        else:
            warnings.append('fq capability not established: preserve default qdisc.')
    if connections >= 20000:
        warnings.append('High connection count: compare app RSS, socket memory, CPU and OOM metrics.')
    warnings.append('Existing container namespaces, active qdiscs, RPS/RFS, IRQs and offloads are unchanged.')
    return desired, {
        'effective_ram_mib': ram, 'effective_cpus': cpus,
        'application_reserve_mib': reserve, 'remaining_memory_mib': available,
        'tcp_socket_max_candidate_mib': cap, 'path_bdp_bytes': bdp,
        'tcp_global_budget_candidate_bytes': budget, 'page_size_bytes': page,
        'warnings': warnings,
    }


def read_text(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return None


def read_live(keys):
    values = {}
    for key in keys:
        value = read_text('/proc/sys/' + key.replace('.', '/'))
        if value is not None:
            values[key] = normalized(value)
    return values


def run(argv):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=15, check=False)
    return result.returncode, result.stdout.strip()


def probe(hardware):
    hw = dict(hardware)
    hw['page_size_bytes'] = os.sysconf('SC_PAGE_SIZE')
    hw['effective_cpus'] = min(number(hw.get('logical_cpus')) or 1,
                               len(os.sched_getaffinity(0)))
    # cgroup v2: walk the current process's ancestors, honouring tighter quotas.
    cgroup = read_text('/proc/self/cgroup') or ''
    match = next((line[3:] for line in cgroup.splitlines() if line.startswith('0::')), None)
    if match is not None:
        root = Path('/sys/fs/cgroup')
        path = root / match.lstrip('/')
        while path == root or root in path.parents:
            memory = read_text(path / 'memory.max')
            if memory and memory.isdigit():
                limit = max(1, int(memory) // MIB)
                hw['cgroup_memory_mib'] = min(limit, hw.get('cgroup_memory_mib', limit))
            cpu = (read_text(path / 'cpu.max') or '').split()
            if len(cpu) == 2 and cpu[0].isdigit() and cpu[1].isdigit() and int(cpu[1]):
                hw['effective_cpus'] = min(hw['effective_cpus'], max(1, int(cpu[0]) // int(cpu[1])))
            if path == root:
                break
            path = path.parent
    hw['numa_nodes'] = len(list(Path('/sys/devices/system/node').glob('node[0-9]*')))
    meminfo = read_text('/proc/meminfo') or ''
    available = re.search(r'^MemAvailable:\s+(\d+) kB', meminfo, re.M)
    if available:
        hw['mem_available_mib'] = int(available.group(1)) // 1024
    iface = hw.get('uplink') or ''
    if re.fullmatch(r'[A-Za-z0-9_.:-]+', iface):
        nic = Path('/sys/class/net') / iface
        hw['rx_queues'] = len(list((nic / 'queues').glob('rx-*')))
        hw['tx_queues'] = len(list((nic / 'queues').glob('tx-*')))
        driver = nic / 'device/driver'
        hw['nic_driver'] = driver.resolve().name if driver.exists() else 'virtual/unknown'
        if shutil.which('tc'):
            rc, output = run(['tc', 'qdisc', 'show', 'dev', iface])
            hw['active_qdisc'] = output if not rc else 'unavailable'
    if shutil.which('modprobe'):
        hw['fq_available'] = (run(['modprobe', '--dry-run', 'sch_fq'])[0] == 0)
    sockstat = read_text('/proc/net/sockstat') or ''
    match = re.search(r'^TCP:.*\bmem (\d+)', sockstat, re.M)
    if match:
        hw['tcp_allocated_pages'] = int(match.group(1))
    softnet = read_text('/proc/net/softnet_stat') or ''
    rows = [line.split() for line in softnet.splitlines() if len(line.split()) >= 3]
    hw['softnet_dropped_total'] = sum(int(row[1], 16) for row in rows)
    hw['softnet_time_squeeze_total'] = sum(int(row[2], 16) for row in rows)
    return hw


def setting(line):
    m = re.match(r'^\s*-?([\w./]+)\s*=\s*(.*?)\s*$', line)
    return (m.group(1).replace('/', '.'), normalized(m.group(2))) if m else (None, None)


def update_profile(old, desired):
    if old and not old.startswith(MARKER):
        raise ValueError('Refusing to edit a sysctl file not owned by optimization.')
    lines = (old or MARKER + '\n').splitlines()
    result = [line for line in lines if setting(line)[0] not in desired]
    if not desired:
        return old
    # Keep untouched lines and comments, append selected settings exactly once.
    result += [f'{key} = {value}' for key, value in sorted(desired.items())]
    return '\n'.join(result) + '\n'


def conflicts(path, desired):
    found = []
    for directory in ('/usr/lib/sysctl.d', '/usr/local/lib/sysctl.d',
                      '/run/sysctl.d', '/etc/sysctl.d'):
        for other in sorted(Path(directory).glob('*.conf')):
            if other.resolve() == path.resolve():
                continue
            content = read_text(other)
            for line in (content or '').splitlines():
                key, value = setting(line)
                if key in desired and value != desired[key]:
                    found.append(f'{other}: {key}')
    other = Path('/etc/sysctl.conf')
    if other.resolve() != path.resolve():
        for line in (read_text(other) or '').splitlines():
            key, value = setting(line)
            if key in desired and value != desired[key]:
                found.append(f'{other}: {key}')
    return sorted(set(found))


def identity(iface):
    if not iface or not re.fullmatch(r'[A-Za-z0-9_.:-]+', iface):
        raise ValueError('A valid default IPv4 uplink is required for adaptive apply')
    commands = [['ip', '-4', 'route', 'show', 'default'],
                ['ip', '-4', '-o', 'addr', 'show', 'dev', iface],
                ['tc', 'qdisc', 'show', 'dev', iface]]
    values = []
    for idx, cmd in enumerate(commands):
        rc, output = run(cmd)
        if rc:
            raise ValueError('Network identity probe failed: ' + cmd[0])
        if idx == 1:
            output = sorted(re.findall(r'\binet\s+(\S+)', output))
        values.append(output)
    values.append(hashlib.sha256(Path('/etc/resolv.conf').read_bytes()).hexdigest())
    if shutil.which('docker'):
        rc, output = run(['docker', 'ps', '-q'])
        values.append((rc, sorted(output.splitlines())))
    return values


def atomic(path, content, mode):
    fd, name = tempfile.mkstemp(dir=path.parent, prefix='.optimization-')
    try:
        with os.fdopen(fd, 'w') as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def write_live(values):
    if not values:
        return
    rc, _ = run(['sysctl', '-w'] + [f'{key}={value}' for key, value in values.items()])
    if rc or read_live(values) != values:
        raise ValueError('Targeted sysctl apply or effective-state verification failed')


def private_backup(path):
    if not path.exists():
        BACKUP_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    metadata = BACKUP_DIR.lstat()
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o077:
        raise ValueError('Backup directory must be root-owned and private')
    if path.exists() or path.is_symlink():
        metadata = path.lstat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o077:
            raise ValueError('Backup file must be root-owned and private')


def file_state(path):
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError('Sysctl profile must be an ordinary file')
    if path.exists() and (path.stat().st_uid != 0 or path.stat().st_mode & 0o022):
        raise ValueError('Sysctl profile must be root-owned and not group/world writable')
    return path.read_text() if path.exists() else None


def check_rollback(values):
    if CT in values:
        current = read_live([CT, COUNT])
        count = current.get(COUNT)
        if int(values[CT]) < int(current.get(CT, values[CT])) and (
                count is None or int(values[CT]) < (int(count) * 5 + 3) // 4):
            raise ValueError('Rollback would shrink conntrack below current usage plus 25% reserve')
    if TCP_MEM in values:
        current = read_live([TCP_MEM]).get(TCP_MEM)
        if current and int(values[TCP_MEM].split()[0]) < int(current.split()[0]):
            allocation = probe({}).get('tcp_allocated_pages')
            if allocation is None or allocation >= int(values[TCP_MEM].split()[0]):
                raise ValueError('Rollback TCP memory threshold is below current allocation')


def restore(path, snapshot):
    values = snapshot['before_live']
    changed = {key: val for key, val in values.items() if read_live([key]).get(key) != val}
    check_rollback(changed)
    write_live(changed)
    if snapshot['before_file'] is None:
        path.unlink(missing_ok=True)
    else:
        atomic(path, snapshot['before_file'], snapshot['before_mode'])


def reconcile(params, check_mode):
    # Report/check never create a lock or backup directory. Serialize real
    # adaptive operations on this host; legacy must not be run concurrently.
    if params['mode'] == 'report' or check_mode:
        return reconcile_locked(params, check_mode)
    backup = BACKUP_DIR / '.lock'
    private_backup(backup)
    fd = os.open(backup, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return reconcile_locked(params, check_mode)
    finally:
        os.close(fd)


def reconcile_locked(params, check_mode):
    path = Path(params['sysctl_file'])
    if not path.is_absolute() or path.parent != PROFILE_DIR:
        raise ValueError('Adaptive mode requires an absolute /etc/sysctl.d profile path')
    backup = BACKUP_DIR / (path.name + '.json')
    pending = BACKUP_DIR / (path.name + '.pending.json')
    if pending.exists() or pending.is_symlink():
        raise ValueError(f'Interrupted transaction; inspect private snapshot {pending} before proceeding')
    hw = probe(params['hardware'])
    live = read_live(KEYS)
    profile, reason = profile_for(params['profile'], params['groups'], params['legacy_profile'])
    old = file_state(path)
    mode = params['mode']
    desired, summary = ({}, {'warnings': []}) if mode == 'rollback' else plan(
        hw, params['hints'], live, profile, params['tcp_memory_policy'], params['qdisc_mode'])
    summary.update(profile=profile, selection_reason=reason, hardware=hw,
                   overrides=params['hints'], current=live, proposed=desired,
                   unsupported=sorted(set(KEYS) - set(live)), mode=mode,
                   rollback_file=str(backup))
    if mode == 'rollback':
        if not backup.exists():
            raise ValueError('No adaptive rollback snapshot exists')
        private_backup(backup)
        snapshot = json.loads(backup.read_text())
        if params.get('transaction') and snapshot.get('transaction') != params['transaction']:
            raise ValueError('Rollback snapshot belongs to another operation')
        summary['proposed'] = snapshot['before_live']
        if old == snapshot['before_file'] and all(
                live.get(key) == value for key, value in snapshot['before_live'].items()):
            return False, summary
        if old != snapshot['after_file']:
            raise ValueError('Managed file drifted since last apply; refusing rollback')
        check_rollback({key: value for key, value in snapshot['before_live'].items()
                        if live.get(key) != value})
        if not check_mode:
            before = identity(hw.get('uplink'))
            restore(path, snapshot)
            if params.get('transaction') and (
                    (path.read_text() if path.exists() else None) != snapshot['before_file'] or
                    any(read_live([k]).get(k) != v for k, v in snapshot['before_live'].items())):
                raise ValueError('Rollback verification failed')
            if identity(hw.get('uplink')) != before:
                raise ValueError('Network identity changed during rollback; stop and inspect')
        return True, summary
    new = update_profile(old, desired)
    conflicting = conflicts(path, desired)
    summary['potential_conflicts'] = conflicting
    if hw.get('mem_available_mib', 1000000) < max(128, summary['effective_ram_mib'] // 10):
        summary['warnings'].append('Low MemAvailable: collect OOM and application RSS metrics before apply.')
    delta = {key: value for key, value in desired.items() if live.get(key) != value}
    summary['live_delta'] = delta
    changed = bool(delta or new != old)
    if mode == 'report' or check_mode:
        summary['would_change'] = changed
        return changed and mode != 'report', summary
    if conflicting:
        raise ValueError('Conflicting persistent sysctl definitions: ' + ', '.join(conflicting))
    if not changed:
        return False, summary
    before = identity(hw.get('uplink'))
    if TCP_MEM in delta:
        fresh = probe(params['hardware']).get('tcp_allocated_pages')
        if fresh is None or fresh >= int(delta[TCP_MEM].split()[0]):
            raise ValueError('TCP allocation exceeds proposed low threshold at apply time')
    private_backup(backup)
    snapshot = {'transaction': params.get('transaction', ''), 'before_file': old, 'after_file': new,
                'before_mode': stat.S_IMODE(path.stat().st_mode) if path.exists() else 0o644,
                'before_live': {key: live[key] for key in delta}}
    atomic(pending, json.dumps(snapshot), 0o600)
    try:
        write_live(delta)
        if new != old:
            atomic(path, new, snapshot['before_mode'])
        if identity(hw.get('uplink')) != before:
            raise ValueError('Default route, IPv4, qdisc, resolver or Docker identity changed')
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        try:
            restore(path, snapshot)
        except (OSError, ValueError, subprocess.SubprocessError) as rollback_error:
            raise ValueError(f'{error}; automatic rollback failed: {rollback_error}; inspect {pending}') from error
        pending.unlink()
        raise ValueError(f'{error}; previous settings restored') from error
    os.replace(pending, backup)
    summary['applied'] = read_live(desired)
    return True, summary


def main():
    from ansible.module_utils.basic import AnsibleModule
    module = AnsibleModule(argument_spec={
        'mode': dict(type='str', required=True, choices=['report', 'apply', 'rollback']),
        'transaction': dict(type='str', default=''),
        'profile': dict(type='str', default='auto'),
        'legacy_profile': dict(type='str', default='network-host'),
        'groups': dict(type='list', elements='str', default=[]),
        'hardware': dict(type='dict', required=True),
        'hints': dict(type='dict', default={}),
        'tcp_memory_policy': dict(type='str', default='preserve', choices=['preserve', 'budget']),
        'qdisc_mode': dict(type='str', default='preserve', choices=['preserve', 'persist_only']),
        'sysctl_file': dict(type='path', required=True),
    }, supports_check_mode=True)
    try:
        changed, summary = reconcile(module.params, module.check_mode)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        module.fail_json(msg=str(error))
    module.exit_json(changed=changed, summary=summary)


if __name__ == '__main__':
    main()
