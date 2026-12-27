#!/usr/bin/env python3
"""Manage inventory locally and optionally publish Prometheus targets via Ansible."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import copy
import fcntl
import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import shutil
import stat
import sys
import tempfile
import uuid
import warnings

try:
    import yaml
except ImportError:
    yaml = None  # The backup service also imports the stdlib-only lock helpers.

import controller_manager as local
import inventory_ui as ui

ROOT = Path(__file__).resolve().parents[1]
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,62}')
GROUP = re.compile(r'[A-Za-z_][A-Za-z0-9_]{0,62}')
KEY_NAME = re.compile(r'[a-z][a-z0-9_-]{0,62}')
AUTH_MODES = ('shared_password', 'custom_password', 'ssh_key')
HOST_KEY_TYPES = ('ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'ssh-rsa')
NAMED_KEY_PREFIX = '{{ inventory_dir }}/.manager/named_keys/'
LEGACY_GROUP = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}')
SENSITIVE = re.compile(r'(password|passwd|(?:^|_)pass(?:$|_)|secret|token|api.?key|private.?key|vault_pass)', re.I)
BECOME = "{{ (vault_host_credentials | default({})).get(server_id, {}).get('become_password', vault_ansible_become_pass | default('')) }}"
TRUST = {'ansible_host_key_checking': True, 'ansible_ssh_host_key_checking': True,
         'ansible_ssh_args': '-C -o ControlMaster=no -o ControlPath=none',
         'ansible_ssh_common_args': '-o StrictHostKeyChecking=yes -o UserKnownHostsFile={{ (inventory_dir + "/.manager/known_hosts") | quote }} -o GlobalKnownHostsFile=/dev/null -o UpdateHostKeys=no -o CheckHostIP=no'}
META = {'server_id', 'server_provider', 'server_country', 'server_location', 'server_kind', 'server_environment',
        'server_pool', 'server_maintenance_group', 'server_hardware', 'deployment_profile', 'performance_profile',
        'controller_host_key', 'controller_trust_mode', 'controller_key_id', 'controller_login_private_key',
        'controller_key_name', 'controller_auth_mode'}
DESTINATION = 'controller_monitoring_destination'
MONITORING_CATALOG = 'controller_monitoring_only_hosts'
MONITORING_MODE = 'monitoring_only'
MONITORING_GROUP = 'monitoring'
AUTO_TRUST = {**TRUST, 'ansible_ssh_common_args':
              '-o StrictHostKeyChecking=accept-new -o HostKeyAlias=controller-{{ server_id }} '
              '-o UserKnownHostsFile={{ (inventory_dir + "/.manager/auto_known_hosts/" + server_id) | quote }} '
              '-o GlobalKnownHostsFile=/dev/null -o UpdateHostKeys=no -o CheckHostIP=no'}
MONITORING_FIELDS = {k for k in META if k.startswith('server_') or k in ('deployment_profile', 'performance_profile')} | {
    'server_management', 'ansible_host', 'ansible_port'}
META.add('server_management')
AUTO_PREFIX = 'meta_'
PROVIDERS = {'custom': ['root', 'ubuntu'], 'hetzner': ['root', 'ubuntu'], 'ovh': ['ubuntu', 'root'],
             'aws': ['ubuntu', 'root'], 'reycloud': ['root', 'ubuntu'], 'idhosting': ['root', 'ubuntu']}
DEPLOYMENTS = {'custom': [], 'general_linux': ['common'], 'pasarguard_node': ['common', 'pasarguard_nodes', 'abuse_protected'],
               'port_forward': ['common', 'port_forward_nodes'], 'iran_tunnel': ['common'], 'haproxy': ['common'],
               'monitoring': ['common']}
PERFORMANCE = ['custom', 'balanced', 'high_throughput', 'tcp_endpoint', 'forwarding', 'tunnel']
MAINTENANCE = ['default', 'batch_1', 'batch_2', 'manual']
ENVIRONMENTS = ['production', 'development', 'staging', 'test']
# ISO 3166-1 alpha-2 assignments (249 entries from the iso-codes dataset).
# Embedded to avoid dependencies or network lookups on the controller.
COUNTRY_CODES = frozenset("""
AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT
BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH
ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT
HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS
LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI
NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG
SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG
UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW
""".split())


def require(condition, message):
    if not condition:
        raise local.BackupError(message)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def endpoint(address, port):
    require(isinstance(address, str) and address, 'Missing host address.')
    try:
        ipaddress.ip_address(address)
    except ValueError:
        require(bool(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?', address)), 'Invalid IP or DNS address.')
    require(type(port) is int and 1 <= port <= 65535, 'Invalid SSH port.')
    return address if port == 22 else f'[{address}]:{port}'


def field_input(terminal, prompt, parser):
    """Retry only the rejected field. EOF/Ctrl-C still cancel the unsaved operation."""
    while True:
        value = input(terminal.paint(prompt, 'cyan')).strip()
        try:
            return parser(value)
        except local.BackupError as exc:
            terminal.note(str(exc), 'red')


def confirm(terminal, prompt):
    return field_input(terminal, prompt + ' [y/N]: ',
                       lambda value: form_choice(value.lower() or 'n', ('y', 'yes', 'n', 'no'),
                                                 'Choose y or n.')) in ('y', 'yes')


def monitoring_only(variables):
    return variables.get('server_management') == MONITORING_MODE


def verified_host_identity(variables):
    return bool(variables.get('controller_host_key') and variables.get('controller_trust_mode') == 'pinned')


def managed_hosts(data):
    return {name: v for name, v in data['hosts'].items() if not monitoring_only(v)}


def monitoring_catalog(data):
    return {name: v for name, v in data['hosts'].items() if monitoring_only(v)}


def form_name(value, data):
    require(NAME.fullmatch(value) and value.lower() not in ('localhost', 'all', 'ungrouped', MONITORING_GROUP)
            and not value.lower().startswith(AUTO_PREFIX), 'Invalid or reserved server name.')
    require(value.lower() not in {n.lower() for n in data['hosts']}, 'Server name already exists (case-insensitive).')
    require(value.lower() not in {g.lower() for g in data['groups']}, 'Server name conflicts with an inventory group.')
    return value


def form_address(value):
    # A dotted all-numeric value that failed IP parsing is not a DNS hostname.
    require(isinstance(value, str), 'Expected a text IP or DNS address.')
    require(bool(value) and value.isprintable() and not any(c.isspace() for c in value), 'Invalid IP or DNS address.')
    try:
        ipaddress.ip_address(value)
    except ValueError:
        require(0 < len(value) <= 253 and not re.fullmatch(r'[0-9.]+', value)
                and all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label)
                        for label in value.split('.')), 'Invalid IP or DNS address. Example: 192.0.2.10 or node.example.com.')
    return value


def normalized_address(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return value.lower()


def form_port(value):
    require(bool(re.fullmatch(r'[0-9]{1,5}', str(value))), 'SSH port must be a whole number from 1 to 65535.')
    port = int(value)
    require(1 <= port <= 65535, 'SSH port must be between 1 and 65535.')
    return port


def form_country(value):
    require(isinstance(value, str), 'Invalid country. Expected a two-letter code.')
    country = value.upper()
    require(not value or (bool(re.fullmatch(r'[A-Za-z]{2}', value)) and country in COUNTRY_CODES),
            'Invalid country. Use a valid ISO 3166-1 alpha-2 code (DE, FR, IR, GB, US), not a telephone code.')
    return country


def form_user(value):
    require(not value or NAME.fullmatch(value), 'Invalid SSH username. Enter a username or leave blank to inherit.')
    return value


def form_text(value):
    require(all(c.isprintable() for c in value), 'Use printable text only.')
    return value


def form_group(value, data):
    require(bool(value) and (value in data['groups'] or GROUP.fullmatch(value))
            and value not in ('all', 'ungrouped') and not value.startswith(AUTO_PREFIX),
            'Invalid functional group or reserved metadata group.')
    require(value.lower() not in {n.lower() for n in data['hosts']}, 'Group name conflicts with a server.')
    return value


def form_groups(value, data, default=()):
    names = [g.strip() for g in value.split(',') if g.strip()] if value else list(default)
    return [form_group(g, data) for g in names]


def form_choice(value, choices, message):
    require(value in choices, message)
    return value


def validate_form_endpoint(address, port, data, current_name):
    wanted = normalized_address(address), port
    for name, variables in data['hosts'].items():
        if name != current_name:
            existing = normalized_address(variables.get('ansible_host', name)), int(variables.get('ansible_port', 22))
            require(wanted != existing, 'SSH endpoint already belongs to another server. Change the port or enter :back to change the address.')
    return port


def private_read(path):
    local.require_regular(path)
    require(path.stat().st_uid == os.geteuid() and not path.stat().st_mode & 0o077, 'Private file permissions must be 0600.')
    return path.read_bytes()


@contextmanager
def inventory_lock(directory, shared=False):
    state = Path(directory) / '.manager'
    local.ensure_private_dir(state)
    fd = os.open(state / 'lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def parse_inventory(path):
    """Use Ansible's own static parser. No vars plugins, no executable inventory."""
    from ansible.parsing.dataloader import DataLoader
    from ansible.inventory.manager import InventoryManager
    from ansible import constants as C
    from ansible.errors import AnsibleError
    enabled = C.INVENTORY_ENABLED
    try:
        C.INVENTORY_ENABLED = ['ini', 'yaml']
        inv = InventoryManager(loader=DataLoader(), sources=[str(path)])
    except AnsibleError:
        raise local.BackupError('Ansible did not parse the inventory.') from None
    finally:
        C.INVENTORY_ENABLED = enabled
    require(inv._inventory.processed_sources, 'Ansible did not parse the inventory.')
    hosts = {name: {k: v for k, v in host.vars.items() if k not in ('inventory_file', 'inventory_dir')}
             for name, host in inv.hosts.items()}
    groups = {name: {'hosts': sorted(h.name for h in group.hosts), 'children': sorted(g.name for g in group.child_groups),
                     'vars': dict(group.vars)} for name, group in inv.groups.items() if name not in ('all', 'ungrouped')}
    # Ansible 2.19+ attaches source tags to string/scalar subclasses. Strip
    # Python-specific tags without rendering any templates. Reject unsupported values.
    data = json.loads(json.dumps({'hosts': hosts, 'groups': groups, 'all_vars': dict(inv.groups['all'].vars),
            'ungrouped_vars': dict(inv.groups['ungrouped'].vars)}))
    # Detached monitoring records are not Ansible hosts. Rehydrate only for
    # the local inventory manager, without reintroducing execution targets.
    require(not any(monitoring_only(v) for v in data['hosts'].values()),
            'Monitoring-only server cannot be stored as an Ansible execution host.')
    if MONITORING_CATALOG in data['all_vars']:
        require(Path(path).suffix in ('.yml', '.yaml'), 'Reserved monitoring catalog in classic inventory.')
        catalog = data['all_vars'].pop(MONITORING_CATALOG)
        require(isinstance(catalog, dict) and all(isinstance(v, dict) and monitoring_only(v)
                for v in catalog.values()), 'Invalid monitoring-only catalog.')
        require(not set(catalog).intersection(data['hosts']), 'Monitoring-only server is also an Ansible execution target.')
        data['hosts'].update(catalog)
    return data


PROFILE_FIELDS = {'server_provider': 'provider', 'deployment_profile': 'deployment',
                  'performance_profile': 'performance', 'server_maintenance_group': 'maintenance',
                  'server_environment': 'environment'}


def validate_metadata(variables, profiles, previous):
    form_country(variables.get('server_country', ''))
    for field in ('server_pool', 'server_kind', 'server_location', 'server_hardware'):
        require(isinstance(variables.get(field, ''), str), f'Invalid {field}.')
        form_text(variables.get(field, ''))
    for field, kind in PROFILE_FIELDS.items():
        value = variables.get(field, '')
        require(isinstance(value, str) and value == value.strip() and value.isprintable(),
                f'Invalid {kind} profile.')
        # Older managed inventories can contain free-form labels. Never
        # silently replace them, but require registered choices for new ones.
        changed = previous is not None and value != previous.get(field)
        if value and profiles is not None and (field == 'server_provider' or changed):
            require(value in profiles[kind], f'Unknown {kind} profile.')


def targets_directory(value):
    require(isinstance(value, str) and re.fullmatch(r'(/[A-Za-z0-9_][A-Za-z0-9_.-]*)+', value),
            'Enter an absolute targets directory, for example /opt/monitoring/targets.')
    return value


def publisher_host(value):
    require('%' not in str(value) and str(value).lower() not in ('localhost', 'localhost.localdomain'),
            'Use a remote SSH address or alias. For this controller choose Same server.')
    host = form_address(value)
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host
    require(not address.is_loopback and not address.is_unspecified, 'Use a remote SSH address.')
    return host


def validate_destination(config):
    require(isinstance(config, dict) and config.get('mode') in ('local', 'remote', 'off'),
            'Invalid monitoring destination.')
    keys = {'mode'}
    if config['mode'] != 'off':
        targets_directory(config.get('directory'))
        keys.add('directory')
    if config['mode'] == 'remote':
        keys.update(('host', 'user', 'port'))
        publisher_host(config.get('host'))
        require(isinstance(config.get('user'), str) and NAME.fullmatch(config['user']), 'Invalid SSH username.')
        require(type(config.get('port')) is int, 'Invalid SSH port.')
        form_port(config['port'])
    require(set(config) == keys, 'Unexpected monitoring settings.')


def validate(data, profiles=None, previous_hosts=None):
    names = data['hosts']
    require(len({x.lower() for x in names}) == len(names), 'Duplicate case-insensitive server names.')
    require(not any(MONITORING_CATALOG in v for v in [data['all_vars'], data['ungrouped_vars'],
                *(g['vars'] for g in data['groups'].values()), *names.values()]),
            'Reserved monitoring catalog variable cannot be overridden.')
    if DESTINATION in data['all_vars']:
        validate_destination(data['all_vars'][DESTINATION])
    require(not any(DESTINATION in v for v in [data['ungrouped_vars'],
                *(g['vars'] for g in data['groups'].values()), *names.values()]),
            'Monitoring destination must be inventory-wide.')
    ids, addresses = set(), set()
    for name, variables in names.items():
        require(NAME.fullmatch(name) and name not in ('localhost', 'all', 'ungrouped'), 'Invalid or reserved server name.')
        require('server_management' not in variables or monitoring_only(variables), 'Invalid server management mode.')
        sid = variables.get('server_id')
        require(isinstance(sid, str) and re.fullmatch(r'[0-9a-f]{32}', sid) and sid not in ids, 'Invalid or duplicate server ID.')
        ids.add(sid)
        validate_metadata(variables, profiles, previous_hosts.get(sid, {}) if previous_hosts is not None else None)
        if monitoring_only(variables):
            require(set(variables) <= MONITORING_FIELDS and 'ansible_host' in variables,
                    'Monitoring-only records may contain only non-secret host metadata.')
            require(all(isinstance(value, str) for key, value in variables.items() if key != 'ansible_port'),
                    'Invalid monitoring-only metadata.')
            require(not execution_memberships(data, name), 'Monitoring-only servers cannot belong to Ansible execution groups.')
        for key in variables:
            if key not in ('ansible_ssh_private_key_file', 'controller_login_private_key') and SENSITIVE.search(key):
                value = variables[key]
                require((key == 'ansible_become_password' and value == BECOME) or (isinstance(value, str) and re.fullmatch(r'\{\{\s*vault_[\w.]+\s*\}\}', value)), 'Move inline credentials to Vault before import.')
        address = form_address(variables.get('ansible_host', name))
        port = form_port(variables.get('ansible_port', 22))
        ep = (normalized_address(address), port)
        require(ep not in addresses, 'Duplicate SSH endpoint; review aliases before migration.')
        addresses.add(ep)
        if variables.get('controller_key_id'):
            require(variables['controller_key_id'] == sid and variables.get('controller_login_private_key') == '{{ inventory_dir }}/.manager/keys/' + sid, 'Managed key reference does not match server ID.')
        if 'controller_auth_mode' in variables:
            require(variables['controller_auth_mode'] in AUTH_MODES, 'Unknown authentication selection.')
        if 'controller_key_name' in variables:
            label = variables['controller_key_name']
            require(isinstance(label, str) and KEY_NAME.fullmatch(label) and not variables.get('controller_key_id'),
                    'Invalid named SSH key reference.')
            expected = NAMED_KEY_PREFIX + label
            require(variables.get('controller_auth_mode') == 'ssh_key'
                    and variables.get('controller_login_private_key') == expected
                    and variables.get('ansible_ssh_private_key_file') == expected,
                    'Named SSH key reference does not match selected key.')
    for group, spec in data['groups'].items():
        require(LEGACY_GROUP.fullmatch(group) and group not in ('all', 'ungrouped') and group not in names, 'Invalid group name or host/group collision.')
        require(set(spec['hosts']) <= set(names) and set(spec['children']) <= set(data['groups']), 'Dangling inventory membership.')
        require(group not in spec['children'], 'Group cannot contain itself.')
    def visit(name, trail):
        require(name not in trail, 'Cyclic inventory groups.')
        for child in data['groups'][name]['children']:
            visit(child, trail | {name})
    for group in data['groups']:
        visit(group, set())
    def check_vars(obj):
        if isinstance(obj, dict):
            for k, v in obj.items():
                require(isinstance(k, str), 'Non-string variable key.')
                if SENSITIVE.search(k) and k not in ('ansible_ssh_private_key_file', 'controller_login_private_key'):
                    require((k == 'ansible_become_password' and v == BECOME) or (isinstance(v, str) and re.fullmatch(r'\{\{\s*vault_[\w.]+\s*\}\}', v)), 'Inline credentials are forbidden.')
                else:
                    check_vars(v)
        elif isinstance(obj, list):
            for element in obj:
                check_vars(element)
    check_vars(data['all_vars']); check_vars(data['ungrouped_vars'])
    for spec in data['groups'].values():
        check_vars(spec['vars'])
    for variables in names.values():
        check_vars(variables)


def yaml_inventory(data):
    seen = set()
    def render(name):
        if name in seen:
            return {}
        seen.add(name)
        group = data['groups'][name]
        return {'hosts': {host: {} for host in sorted(group['hosts'])},
                'children': {child: render(child) for child in sorted(group['children'])}, 'vars': group['vars']}
    children = {child for g in data['groups'].values() for child in g['children']}
    all_groups = {name: render(name) for name in sorted(set(data['groups']) - children)}
    if data['ungrouped_vars']:
        all_groups['ungrouped'] = {'vars': data['ungrouped_vars']}
    catalog = monitoring_catalog(data)
    all_vars = dict(data['all_vars'])
    if catalog:
        all_vars[MONITORING_CATALOG] = catalog
    return yaml.safe_dump({'all': {'hosts': managed_hosts(data), 'children': all_groups, 'vars': all_vars}},
                          sort_keys=True, allow_unicode=True).encode()


def execution_memberships(data, name):
    return sorted(g for g, spec in data['groups'].items() if name in spec['hosts'])


def memberships(data, name):
    if monitoring_only(data['hosts'].get(name, {})):
        return [MONITORING_GROUP]
    return execution_memberships(data, name)


def check_functional_groups(data, groups):
    if MONITORING_GROUP in groups:
        require(MONITORING_GROUP not in data['groups'],
                'Existing execution group monitoring conflicts with the reserved monitoring-only group; rename it first.')
        require(set(groups) == {MONITORING_GROUP},
                'Monitoring-only group must be selected alone (no Ansible execution groups).')
    return groups


def group(data, name):
    require((name in data['groups'] or GROUP.fullmatch(name)) and name not in ('all', 'ungrouped'), 'Invalid group name.')
    return data['groups'].setdefault(name, {'hosts': [], 'children': [], 'vars': {}})


def set_groups(data, name, groups):
    if name in data['hosts'] and monitoring_only(data['hosts'][name]):
        require(not groups or set(groups) == {MONITORING_GROUP},
                'Monitoring-only servers cannot join execution groups.')
        groups = []
    for spec in data['groups'].values():
        if name in spec['hosts']:
            spec['hosts'].remove(name)
    for g in sorted(set(groups)):
        group(data, g)['hosts'].append(name)


def metadata_groups(data):
    # Only reserved, previously generated metadata groups are regenerated.
    for key in [g for g in data['groups'] if g.startswith(AUTO_PREFIX)]:
        require(not data['groups'][key]['vars'] and not data['groups'][key]['children'] and
                not any(key in g['children'] for g in data['groups'].values()), 'Reserved metadata group has manual configuration.')
        del data['groups'][key]
    for name, variables in managed_hosts(data).items():
        for key, prefix in [('server_provider', 'provider'), ('server_country', 'country'), ('server_environment', 'env'),
                            ('deployment_profile', 'deployment'), ('performance_profile', 'performance'), ('server_pool', 'pool'),
                            ('server_kind', 'kind'), ('server_location', 'location'), ('server_maintenance_group', 'maintenance')]:
            val = variables.get(key)
            if val and val != 'custom':
                slug = re.sub(r'[^a-z0-9_]', '_', val.lower())
                name_group = f'{AUTO_PREFIX}{prefix}_{slug}'
                if len(name_group) > 63:
                    name_group = name_group[:50] + '_' + digest(val.encode())[:10]
                group(data, name_group)['hosts'].append(name)


def parity(original, candidate):
    """Compare direct data and inherited-group topology; original group vars stay adjacent."""
    for key in ('all_vars', 'ungrouped_vars', 'groups'):
        require(original[key] == candidate[key], 'Migration changed group topology or variables.')
    require(set(original['hosts']) == set(candidate['hosts']), 'Migration changed host names.')
    for name in original['hosts']:
        require(original['hosts'][name] == {k: v for k, v in candidate['hosts'][name].items() if k != 'server_id'},
                'Migration changed host variables.')


def effective_inventory(path, vault_file=None, *, host=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith('ANSIBLE_')}
    env['ANSIBLE_CONFIG'] = str(ROOT / 'ansible.cfg')
    argv = ['ansible-inventory', '-i', str(path), *(['--host', host] if host else ['--list'])]
    if vault_file and vault_file.is_file():
        argv.extend(['--vault-password-file', str(vault_file)])
    result = subprocess.run(argv, env=env, capture_output=True, timeout=60)
    require(result.returncode == 0, 'Unable to resolve effective inventory; verify Vault and group/host overrides.')
    return json.loads(result.stdout)


def effective_parity(original, candidate):
    a, b = copy.deepcopy(original), copy.deepcopy(candidate)
    for result in (a, b):
        for key, group_data in result.items():
            if key != '_meta':
                for field in ('hosts', 'children'):
                    if field in group_data:
                        group_data[field].sort()
        for v in result.get('_meta', {}).get('hostvars', {}).values():
            v.pop('server_id', None)
            v.pop('inventory_file', None)
            v.pop('inventory_dir', None)
    require(a == b, 'Effective inventory differs after import (groups, variables or precedence).')


def verify_pinned_effective(data, effective):
    hv = effective.get('_meta', {}).get('hostvars', {})
    require(set(managed_hosts(data)) <= set(hv), 'Effective inventory does not include every managed host.')
    for name, v in managed_hosts(data).items():
        actual = hv[name]
        if v.get('controller_key_name'):
            expected = v['controller_login_private_key']
            require(actual.get('controller_login_private_key') == expected
                    and actual.get('ansible_ssh_private_key_file') == expected
                    and actual.get('ansible_private_key_file', expected) == expected
                    and actual.get('controller_auth_mode') == 'ssh_key',
                    'Effective inventory overrides the selected named SSH key.')
        mode = v.get('controller_trust_mode')
        if not v.get('controller_host_key') and mode != 'automatic':
            continue
        policy = TRUST if v.get('controller_host_key') else AUTO_TRUST
        require(all(actual.get(k) == val for k, val in policy.items()), 'Inherited SSH settings override the verified trust policy.')
        require(actual.get('controller_trust_mode') == ('pinned' if policy is TRUST else 'automatic')
                and actual.get('server_id') == v['server_id']
                and actual.get('ansible_connection', 'ssh') in ('ssh','ansible.builtin.ssh'), 'Managed trust requires OpenSSH.')
        require(not actual.get('ansible_ssh_extra_args') and not actual.get('ansible_ssh_executable'), 'Review custom SSH arguments/executable before activating managed inventory.')
        require(actual.get('ansible_host', name) == v.get('ansible_host', name) and int(actual.get('ansible_port', 22)) == int(v.get('ansible_port', 22)), 'Inherited address/port differs from verified endpoint.')


def verify_monitoring_effective(data, effective, path, vault_file=None):
    catalog = monitoring_catalog(data)
    hv = effective.get('_meta', {}).get('hostvars', {})
    require(not set(catalog).intersection(hv), 'Monitoring-only server is an effective execution target.')
    require(all(v.get(MONITORING_CATALOG, {}) == catalog for v in hv.values()),
            'Effective variables override the monitoring-only catalog.')
    destination = data['all_vars'].get(DESTINATION)
    require(all(v.get(DESTINATION) == destination for v in hv.values()),
            'Effective variables override the monitoring destination.')
    if catalog or destination:
        local_vars = effective_inventory(path, vault_file, host='localhost')
        require(local_vars.get(DESTINATION) == destination, 'Controller variables override the monitoring destination.')
        require(local_vars.get(MONITORING_CATALOG, {}) == catalog,
                'Controller-local variables override the monitoring-only catalog.')


def require_managed_trust(data):
    for v in managed_hosts(data).values():
        mode = v.get('controller_trust_mode')
        policy = TRUST if mode == 'pinned' else AUTO_TRUST
        require(mode in ('pinned', 'automatic') and bool(v.get('controller_host_key')) == (mode == 'pinned')
                and all(v.get(k) == val for k, val in policy.items()),
                'Active managed server needs pinned or automatic SSH trust.')


def bind_auto_trust(v):
    require(not v.get('controller_host_key') and not v.get('controller_trust_mode'),
            'Existing SSH identity needs review.')
    for k, value in AUTO_TRUST.items():
        require(k not in v or v[k] == value, 'Conflicting SSH options. Review inherited/host overrides first.')
    v.update(AUTO_TRUST, controller_trust_mode='automatic', ansible_become_password=BECOME)
    v.setdefault('ansible_ssh_private_key_file', '~/.ssh/ansible_ssh_key')


def enable_automatic_trust(data):
    for v in managed_hosts(data).values():
        if not v.get('controller_trust_mode') and not v.get('controller_host_key'):
            bind_auto_trust(v)
    require_managed_trust(data)


def fingerprint(key):
    parts = key.split()
    require(len(parts) == 2 and parts[0] in HOST_KEY_TYPES
            and re.fullmatch(r'[A-Za-z0-9+/]+={0,2}', parts[1]), 'Enter public host key type and base64 only.')
    r = subprocess.run(['ssh-keygen', '-E', 'sha256', '-lf', '-'], input=key + '\n', capture_output=True, text=True, timeout=5)
    require(r.returncode == 0 and len(r.stdout.split()) >= 2, 'Invalid public host key.')
    return r.stdout.split()[1]


def host_key_record(line):
    """Parse only the public fields of one known_hosts record."""
    fields = line.split()
    marker = fields.pop(0) if fields and fields[0].startswith('@') else ''
    require(marker in ('', '@revoked', '@cert-authority') and len(fields) >= 3
            and re.fullmatch(r'[A-Za-z0-9@_.+-]+', fields[1])
            and re.fullmatch(r'[A-Za-z0-9+/]+={0,2}', fields[2]),
            'Invalid known_hosts record. Use a public host-key file, not a login key.')
    return marker, fields[0], fields[1] + ' ' + fields[2]


def verified_host_source(path):
    """Read an explicitly selected public source once; never trust it implicitly."""
    # Open a stable descriptor: reject symlinks, non-regular files (including
    # FIFOs), hard links and writable-by-others sources before reading.
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        raise local.BackupError('Unable to open a regular verified public host-key file.') from None
    with os.fdopen(fd, 'rb') as stream:
        st = os.fstat(stream.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size <= local.MAX_FILE,
                'Verified source must be a regular, bounded, non-hard-linked file.')
        require(st.st_uid in (0, os.geteuid()) and not st.st_mode & 0o022,
                'Verified source must be operator/root-owned and not group/world writable.')
        blob = stream.read(local.MAX_FILE + 1)
    try:
        content = blob.decode('utf-8')
    except UnicodeError:
        raise local.BackupError('Expected a UTF-8 OpenSSH known_hosts file.') from None
    require(len(blob) <= local.MAX_FILE and '\x00' not in content,
            'Invalid or oversized public host-key file.')
    records = [host_key_record(line) for line in content.splitlines()
               if line.strip() and not line.lstrip().startswith('#')]
    require(records, 'No public host-key records found.')
    revoked = {key for marker, _, key in records if marker == '@revoked'}
    return blob, revoked


def source_host_keys(snapshot, target, revoked):
    """Use OpenSSH's local lookup for exact and hashed endpoints, never scan the network."""
    try:
        result = subprocess.run(['ssh-keygen', '-F', target, '-f', str(snapshot)],
                                capture_output=True, text=True, timeout=10)
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        raise local.BackupError('Local known_hosts lookup failed.') from None
    require(result.returncode in (0, 1) and not result.stderr,
            'OpenSSH could not reliably read the verified source.')
    keys = set()
    for line in result.stdout.splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        marker, hosts, key = host_key_record(line)
        require(marker != '@revoked' and key not in revoked,
                'Revoked key matches this endpoint.')
        require(not marker, 'Certificate-authority records require manual review.')
        require(not any(c in hosts for c in '*?!'), 'Wildcard/negated host pattern requires manual review.')
        require(hosts.startswith('|1|') or target.casefold() in
                {host.casefold() for host in hosts.split(',')},
                'Source record does not bind the exact endpoint.')
        require(key.split()[0] in HOST_KEY_TYPES, 'Unsupported public host key type.')
        fingerprint(key)
        keys.add(key)
    require(len({key.split()[0] for key in keys}) == len(keys),
            'Conflicting keys of the same type; verify the current key independently.')
    return sorted(keys, key=lambda key: HOST_KEY_TYPES.index(key.split()[0]))


def bind_verified_pin(variables, name, resolved, key, *, check_effective=False):
    """Prepare a pinned host only after its public identity was independently verified."""
    v = copy.deepcopy(variables)
    effective_address = resolved.get('ansible_host', name)
    effective_port = form_port(str(resolved.get('ansible_port', 22)))
    # An interactive single pin may target a newly added or readdressed
    # candidate that has not been committed yet. A bulk import always uses
    # the current effective endpoint and must reject precedence conflicts.
    address = v.get('ansible_host', effective_address)
    port = form_port(str(v.get('ansible_port', effective_port)))
    endpoint(address, port)
    if check_effective:
        require(address == effective_address and port == effective_port,
                'Effective endpoint differs from inventory. Review host overrides.')
    v.setdefault('ansible_host', address)
    v.setdefault('ansible_port', port)
    for k, val in TRUST.items():
        require(k not in v or v[k] == val or (v.get('controller_trust_mode') == 'automatic' and v[k] == AUTO_TRUST[k]), 'Conflicting SSH options. Review inherited/host overrides first.')
    v.update(TRUST, controller_host_key=key, controller_trust_mode='pinned', ansible_become_password=BECOME)
    v.setdefault('ansible_ssh_private_key_file', '~/.ssh/ansible_ssh_key')
    return v


def pins(data):
    lines = []
    for name, v in sorted(managed_hosts(data).items()):
        if v.get('controller_host_key'):
            fingerprint(v['controller_host_key'])
            lines.append(endpoint(v.get('ansible_host', name), int(v.get('ansible_port', 22))) + ' ' + v['controller_host_key'])
    return ('\n'.join(lines) + '\n').encode()


def staged_parse(directory, blob, *, original=None, check_pins=False, vault_file=None):
    with tempfile.NamedTemporaryFile(dir=directory, suffix='.yml', delete=False) as handle:
        path = Path(handle.name)
        handle.write(blob)
    try:
        parsed = parse_inventory(path)
        if original is not None:
            effective_parity(effective_inventory(original, vault_file), effective_inventory(path, vault_file))
        if check_pins:
            effective = effective_inventory(path, vault_file)
            verify_pinned_effective(parsed, effective)
            verify_monitoring_effective(parsed, effective, path, vault_file)
        # Also invoke the supported inventory CLI, without vars plugins or secrets.
        config = directory / '.manager' / 'validate.cfg'
        local.atomic_bytes(config, b'[defaults]\nvars_plugins_enabled =\n[inventory]\nenable_plugins = yaml, ini\n', 0o600)
        env = {k: v for k, v in os.environ.items() if not k.startswith('ANSIBLE_')}
        env['ANSIBLE_CONFIG'] = str(config)
        result = subprocess.run(['ansible-inventory', '-i', str(path), '--graph'], env=env, capture_output=True, timeout=30)
        require(result.returncode == 0 and b'@all:' in result.stdout, 'ansible-inventory validation failed.')
        return parsed
    finally:
        path.unlink(missing_ok=True)


class Manager:
    def __init__(self, directory, vault_file=None):
        self.directory = Path(directory).resolve()
        self.vault_file = Path(vault_file) if vault_file else Path.home() / '.ansible/vault_pass'
        self.state = self.directory / '.manager'
        self.legacy = self.directory / 'hosts.ini'
        self.managed = self.directory / 'hosts.managed.yml'
        self.source = self.state / 'source.sha256'
        self.active = self.state / 'active'
        self.pending = self.state / 'monitoring.pending'
        self.selector = self.state / 'default-selector.json'
        self.selector_config = self.directory / 'controller_inventory.yml'
        self.known = self.state / 'known_hosts'
        self.auto_known = self.state / 'auto_known_hosts'
        self.credentials = self.directory / 'group_vars/all/host_credentials.yml'
        self.custom = self.state / 'profiles.yml'
        self.keyring = self.state / 'named_keys'

    def custom_profiles(self):
        defaults = {'provider': {}, 'deployment': {}, 'performance': [], 'maintenance': [], 'environment': []}
        if not self.custom.exists() and not self.custom.is_symlink():
            return defaults
        extra = yaml.safe_load(private_read(self.custom))
        require(isinstance(extra, dict) and {'provider', 'deployment', 'performance'} <= set(extra)
                and set(extra) <= set(defaults), 'Invalid custom profiles.')
        extra = {**defaults, **extra}
        require(isinstance(extra['provider'], dict) and isinstance(extra['deployment'], dict)
                and all(isinstance(extra[k], list) for k in ('performance', 'maintenance', 'environment')),
                'Invalid custom profiles.')
        for name, users in extra['provider'].items():
            require(isinstance(name, str) and GROUP.fullmatch(name) and isinstance(users, list)
                    and all(isinstance(u, str) and NAME.fullmatch(u) for u in users), 'Invalid provider profile.')
        for name, groups in extra['deployment'].items():
            require(isinstance(name, str) and GROUP.fullmatch(name) and isinstance(groups, list)
                    and all(isinstance(g, str) and GROUP.fullmatch(g) and g not in ('all', 'ungrouped')
                            and not g.startswith(AUTO_PREFIX) for g in groups), 'Invalid deployment profile.')
        for kind in ('performance', 'maintenance', 'environment'):
            require(all(isinstance(value, str) and GROUP.fullmatch(value) for value in extra[kind]),
                    'Invalid custom profile name.')
        return extra

    def profiles(self):
        extra = self.custom_profiles()
        return {'provider': {**PROVIDERS, **extra['provider']}, 'deployment': {**DEPLOYMENTS, **extra['deployment']},
                'performance': list(dict.fromkeys(PERFORMANCE + extra['performance'])),
                'maintenance': list(dict.fromkeys(MAINTENANCE + extra['maintenance'])),
                'environment': list(dict.fromkeys(ENVIRONMENTS + extra['environment']))}

    def named_keys(self):
        if not self.keyring.exists() and not self.keyring.is_symlink():
            return []
        require(not self.keyring.is_symlink() and self.keyring.is_dir()
                and self.keyring.stat().st_uid == os.geteuid()
                and not self.keyring.stat().st_mode & 0o077, 'Named SSH key directory must be private.')
        names = []
        for path in sorted(self.keyring.iterdir()):
            require(KEY_NAME.fullmatch(path.name), 'Unexpected named SSH key filename.')
            private_read(path)
            names.append(path.name)
        return names

    @staticmethod
    def read_login_key(path):
        """Validate a private key locally; return only bytes and a safe type label."""
        blob = private_read(path)
        try:
            result = subprocess.run(['ssh-keygen', '-y', '-P', '', '-f', str(path)],
                                    capture_output=True, timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            raise local.BackupError('Unable to verify private key with ssh-keygen.') from None
        require(result.returncode == 0 and result.stdout.split(),
                'Select an existing private SSH key usable without a passphrase.')
        require(private_read(path) == blob, 'Private key changed while reading; retry.')
        key_type = result.stdout.split()[0].decode('ascii', errors='replace')
        if key_type.startswith('ecdsa-'):
            kind = 'ECDSA'
        else:
            kind = {'ssh-ed25519': 'ED25519', 'ssh-rsa': 'RSA', 'ssh-dss': 'DSA'}.get(key_type, 'Other')
        return blob, kind

    @staticmethod
    def assigned_key_users(data, label):
        return sorted(name for name, v in data['hosts'].items()
                      if v.get('controller_key_name') == label)

    def show_named_keys(self, data, terminal):
        names = self.named_keys()
        rows = []
        for i, label in enumerate(names, 1):
            try:
                _, kind = self.read_login_key(self.keyring / label)
            except local.BackupError:
                kind = 'Needs review'
            rows.append((i, label, kind, len(self.assigned_key_users(data, label))))
        terminal.table(('#', 'Key name', 'Type', 'Assigned servers'), rows)
        terminal.note('Shared controller key remains available through the existing SSH configuration. '
                      'Counts reflect named-key assignments in the inventory.', 'dim')

    def key_label_input(self, terminal, prompt, names):
        def key_name(value):
            if not value:
                return None
            name = value.lower()
            require(KEY_NAME.fullmatch(name) and name not in names,
                    'Invalid or duplicate key name; use letters, numbers, _ or -.')
            return name
        return field_input(terminal, prompt, key_name)

    def register_named_key(self, terminal):
        names = self.named_keys()
        terminal.note('Shared controller key (existing SSH configuration) is always available.')
        name = self.key_label_input(terminal, 'Import key name (blank = back): ', names)
        if name is None:
            return
        blob, _ = field_input(terminal, 'Existing private SSH key file path: ',
                              lambda value: self.read_login_key(Path(value).expanduser()))
        if not confirm(terminal, 'Store private copy under this name?'):
            terminal.note('Key not registered.', 'yellow')
            return
        dest = self.keyring / name
        require(not dest.exists() and not dest.is_symlink(), 'Named key already exists.')
        local.atomic_bytes(dest, blob, 0o600)
        terminal.note(f'Registered key: {name}. The original file is unchanged.', 'green')

    def check_named_key_dependencies(self, data, label, assigned):
        """Reject inventory references we cannot safely rewrite or remove.

        Inspect both inventory selections, including effective host/group overrides.
        Only the three canonical fields of a managed named-key assignment may be
        rewritten by Rename. Never edit private overrides or Classic inventory.
        """
        path_pattern = re.compile(r'\.manager/named_keys/' + re.escape(label) + r'(?![a-zA-Z0-9_-])')
        expected = NAMED_KEY_PREFIX + label

        def references(obj):
            if isinstance(obj, dict):
                return obj.get('controller_key_name') == label or any(references(v) for v in obj.values())
            if isinstance(obj, list):
                return any(references(v) for v in obj)
            return isinstance(obj, str) and bool(path_pattern.search(obj))

        def inspect_hosts(hosts, allowed):
            for name, v in hosts.items():
                inspected = dict(v)
                if name in allowed:
                    for k, expected_value in (('controller_key_name', label),
                                              ('controller_login_private_key', expected),
                                              ('ansible_ssh_private_key_file', expected)):
                        require(inspected.get(k) == expected_value,
                                'Named key has an effective override; review private inventory before maintenance.')
                        inspected.pop(k)
                require(not references(inspected),
                        'Named key has references outside managed assignments; review Classic or private overrides first.')

        inspect_hosts(data['hosts'], set(assigned))
        require(not references(data['all_vars']) and not references(data['ungrouped_vars'])
                and not references({g: v['vars'] for g, v in data['groups'].items()}),
                'Named key is referenced by inventory group variables; review them first.')
        if self.managed.exists():
            actual = effective_inventory(self.managed, self.vault_file).get('_meta', {}).get('hostvars', {})
            require(set(assigned) <= set(actual), 'Unable to resolve named-key assignments.')
            inspect_hosts(actual, set(assigned))
        classic = parse_inventory(self.legacy)
        require(not references(classic), 'Named key is referenced by Classic inventory; review it first.')
        actual = effective_inventory(self.legacy, self.vault_file).get('_meta', {}).get('hostvars', {})
        inspect_hosts(actual, set())

    def maintain_named_key(self, option, terminal):
        data = self.browse_snapshot()
        revision = digest(private_read(self.managed)) if self.managed.exists() else None
        names = self.named_keys()
        self.show_named_keys(data, terminal)
        if not names:
            return

        def select(value):
            if value == '0' or not value:
                return None
            if value in names:
                return value
            require(value.isascii() and value.isdigit() and len(value) < 10
                    and 1 <= int(value) <= len(names), 'Choose a listed key number or name.')
            return names[int(value) - 1]

        label = field_input(terminal, 'Select key (number/name, 0 = back): ', select)
        if label is None:
            return
        assigned = self.assigned_key_users(data, label)
        terminal.note('Assigned servers: ' + (', '.join(assigned) or 'none'), 'white')
        path = self.keyring / label
        if option == 'remove_named_key':
            require(not assigned, 'Key is assigned to servers. Select another login key in Edit server first.')
        self.check_named_key_dependencies(data, label, assigned)

        def recheck():
            require((digest(private_read(self.managed)) if self.managed.exists() else None) == revision,
                    'Inventory revision changed. Reload and retry.')
            if revision is not None:
                self.check_source()
            self.check_named_key_dependencies(data, label, assigned)

        if option == 'rename_named_key':
            new = self.key_label_input(terminal, 'New key name (blank = back): ', names)
            if new is None or not confirm(terminal, f'Rename {label} to {new} and update {len(assigned)} assignments?'):
                terminal.note('Key unchanged.', 'yellow')
                return
            recheck()
            dest = self.keyring / new
            require(not dest.exists() and not dest.is_symlink(), 'Named key already exists.')
            # Copy first: old inventory stays valid until the new inventory commits.
            local.atomic_bytes(dest, private_read(path), 0o600)
            try:
                if assigned:
                    for name in assigned:
                        v = data['hosts'][name]
                        v.update(controller_key_name=new, controller_login_private_key=NAMED_KEY_PREFIX + new,
                                 ansible_ssh_private_key_file=NAMED_KEY_PREFIX + new)
                    self.commit(data, revision)
            except BaseException:
                dest.unlink(missing_ok=True)
                raise
            # At this point any failure removing the old copy is safe: both
            # labels still exist and the committed references use the new one.
            try:
                path.unlink()
            except OSError:
                terminal.note('New label saved; old copy could not be removed. Review it before removal.', 'yellow')
                return
            terminal.note(f'Renamed key to {new}; updated {len(assigned)} assignments.', 'green')
        elif option == 'replace_named_key':
            blob, kind = field_input(terminal, 'Replacement private SSH key file path: ',
                                     lambda value: self.read_login_key(Path(value).expanduser()))
            if blob == private_read(path):
                terminal.note('Replacement is identical; key unchanged.', 'yellow')
                return
            terminal.note(f'The {kind} replacement affects all {len(assigned)} assigned servers. '
                          'Authorize its public key on those servers first and keep a secure backup of the old key. '
                          'This changes only the local copy, not remote authorized_keys.', 'yellow')
            if confirm(terminal, f'Replace local key {label}?'):
                recheck()
                local.atomic_bytes(path, blob, 0o600)
                terminal.note('Key replaced. Inventory assignments are unchanged.', 'green')
            else:
                terminal.note('Key unchanged.', 'yellow')
        else:
            require(option == 'remove_named_key', 'Unknown key operation.')
            if confirm(terminal, f'Remove unused local key {label}?'):
                recheck()
                path.unlink()
                terminal.note('Unused local key removed. External source files are unchanged.', 'green')
            else:
                terminal.note('Key unchanged.', 'yellow')

    def check_source(self):
        local.require_regular(self.legacy)
        require(private_read(self.source).decode().strip() == digest(self.legacy.read_bytes()),
                'Legacy INI changed after import. Reconcile manually before proceeding.')

    def load(self):
        self.check_source()
        private_read(self.managed)
        data = parse_inventory(self.managed)
        validate(data, self.profiles())
        require(private_read(self.known) == pins(data), 'Trust file differs from inventory. Review before continuing.')
        registered = set(self.named_keys())
        for v in data['hosts'].values():
            if v.get('controller_trust_mode') == 'automatic':
                require(self.auto_known.is_dir() and not self.auto_known.is_symlink()
                        and self.auto_known.stat().st_uid == os.geteuid()
                        and not self.auto_known.stat().st_mode & 0o077, 'Unsafe automatic trust directory.')
                private_read(self.auto_known / v['server_id'])
            if v.get('controller_key_id'):
                private_read(self.state / 'keys' / v['controller_key_id'])
            if v.get('controller_key_name'):
                require(v['controller_key_name'] in registered, 'Selected named SSH key is missing.')
        return data

    def commit(self, data, revision):
        require(digest(private_read(self.managed)) == revision, 'Inventory revision changed. Reload and retry.')
        for v in managed_hosts(data).values():
            if str(v.get('server_country', '')).upper() == 'IR' or v.get('deployment_profile') == 'iran_tunnel':
                v['iran_ip_block_enabled'] = False
        previous = {v['server_id']: v for v in parse_inventory(self.managed)['hosts'].values()}
        validate(data, self.profiles(), previous)
        metadata_groups(data)
        # Match the canonical ordering of Ansible's static parser. Rename/add
        # and bulk membership append entries; their insertion order is not state.
        for spec in data['groups'].values():
            spec['hosts'].sort()
            spec['children'].sort()
        validate(data)
        if self.active.exists():
            require_managed_trust(data)
        registered = set(self.named_keys())
        require(all(not v.get('controller_key_name') or v['controller_key_name'] in registered
                    for v in data['hosts'].values()), 'Selected named SSH key is missing.')
        blob = yaml_inventory(data)
        require(staged_parse(self.directory, blob, check_pins=True, vault_file=self.vault_file) == data, 'Generated inventory did not round-trip.')
        old_pins = private_read(self.known)
        created = []
        try:
            for v in managed_hosts(data).values():
                if v.get('controller_trust_mode') == 'automatic':
                    local.ensure_private_dir(self.auto_known)
                    cache = self.auto_known / v['server_id']
                    if cache.exists() or cache.is_symlink():
                        private_read(cache)
                    else:
                        local.atomic_bytes(cache, b'', 0o600)
                        created.append(cache)
            local.atomic_bytes(self.known, pins(data), 0o600)
            local.atomic_bytes(self.managed, blob, 0o600)
        except BaseException:
            local.atomic_bytes(self.known, old_pins, 0o600)
            for cache in created:
                cache.unlink(missing_ok=True)
            raise

    def import_ini(self):
        require(not self.managed.exists() and not self.managed.is_symlink() and not self.active.exists(), 'Managed inventory already exists.')
        local.require_regular(self.legacy)
        source = self.legacy.read_bytes()
        data = parse_inventory(self.legacy)
        require(DESTINATION not in data['all_vars'], 'Configure monitoring in Inventory Tools after migration.')
        original = copy.deepcopy(data)
        require(not any(g.startswith(AUTO_PREFIX) for g in data['groups']), 'Reserved metadata groups collide with existing inventory.')
        for variables in data['hosts'].values():
            require(not (set(variables) & META), 'Existing metadata needs explicit migration review.')
            variables['server_id'] = uuid.uuid4().hex
        validate(data)
        blob = yaml_inventory(data)
        parity(original, staged_parse(self.directory, blob, original=self.legacy, vault_file=self.vault_file))
        require(self.legacy.read_bytes() == source, 'Legacy inventory changed during import.')
        local.atomic_bytes(self.source, (digest(source) + '\n').encode(), 0o600)
        local.atomic_bytes(self.known, pins(data), 0o600)
        local.atomic_bytes(self.managed, blob, 0o600)
        print(f'Imported {len(data["hosts"])} hosts. Legacy inventory remains active.')

    def default_selection(self):
        if not self.selector.exists() and not self.selector.is_symlink():
            return None
        try:
            settings = json.loads(private_read(self.selector))
        except ValueError:
            raise local.BackupError('Invalid automatic inventory selector.') from None
        require(isinstance(settings, dict) and set(settings) == {'mode', 'vault_password_file'}
                and settings['mode'] == 'automatic', 'Invalid automatic inventory selector.')
        vault = settings['vault_password_file']
        require(vault is None or (isinstance(vault, str) and Path(vault).is_absolute()
                and not any(ord(c) < 32 for c in vault)), 'Invalid selector Vault password file path.')
        return {'mode': 'automatic', 'vault_password_file': Path(vault) if vault else self.vault_file}

    def selector_status(self):
        try:
            mode = 'Enabled — follows selected mode' if self.default_selection() else 'Disabled — Classic default'
        except (local.BackupError, OSError, ValueError, TypeError):
            mode = 'Invalid — review Inventory Tools'
        return [('Automatic selector', mode)] + (
            [('Environment override', 'ANSIBLE_INVENTORY is set; unset to use selector')]
            if os.environ.get('ANSIBLE_INVENTORY') else [])

    def manage_default_selection(self, terminal):
        local.require_regular(self.selector_config)
        if self.selector.exists() or self.selector.is_symlink():
            terminal.note('Disabling returns normal Ansible commands to Classic INI. '
                          'Managed changes and monitoring-only exclusions will not apply.', 'yellow')
            if confirm(terminal, 'Disable automatic inventory selection?'):
                self.selector.unlink()
                terminal.note('Automatic inventory selection disabled.', 'green')
            return
        terminal.note('Normal Ansible commands will follow Classic/Managed YAML selection '
                      'in this checkout, including in new login sessions.')
        terminal.note('Explicit -i and ANSIBLE_INVENTORY still override the default.')
        selected = self.active_path()
        require(selected.is_file(), 'Selected inventory is missing.')
        if confirm(terminal, f'Enable automatic inventory selection ({selected.name})?'):
            default_vault = Path.home() / '.ansible/vault_pass'
            settings = {'mode': 'automatic', 'vault_password_file':
                        None if self.vault_file.absolute() == default_vault else str(self.vault_file.absolute())}
            local.atomic_bytes(self.selector, (json.dumps(settings) + '\n').encode(), 0o600)
            terminal.note('Automatic inventory selection enabled. No recurring export required.', 'green')
            if os.environ.get('ANSIBLE_INVENTORY'):
                terminal.note('In your shell, run unset ANSIBLE_INVENTORY once to remove the override.', 'yellow')

    def report_selection_change(self, terminal, message):
        try:
            settings = self.default_selection()
        except (local.BackupError, OSError, ValueError, TypeError):
            terminal.note(message + ' Automatic selector needs review in Inventory Tools.', 'yellow')
            return
        if settings:
            terminal.note(message + ' Automatic Inventory Selection follows this selection.', 'green')
        else:
            terminal.note(message + ' Enable Automatic Inventory Selection in Inventory Tools, '
                          'or set ANSIBLE_INVENTORY as described in README.md (Inventory Manager).', 'green')

    def active_path(self, vault_file=None):
        if self.active.exists() or self.active.is_symlink():
            require(private_read(self.active) == b'managed\n', 'Invalid managed selection marker.')
            data = self.load()
            require_managed_trust(data)
            effective = effective_inventory(self.managed, vault_file or self.vault_file)
            verify_pinned_effective(data, effective)
            verify_monitoring_effective(data, effective, self.managed, vault_file or self.vault_file)
            return self.managed
        return self.legacy

    def credential_update(self, plan):
        """Prepare encrypted changes only. None means no file update; None fields inherit."""
        if plan is None:
            return None
        sid, overrides = plan
        require(bool(re.fullmatch(r'[0-9a-f]{32}', sid)), 'Invalid credential entry ID.')
        require(not self.credentials.parent.is_symlink() and not self.credentials.parent.parent.is_symlink(),
                'Unsafe credentials directory.')
        old_blob = None
        values = {}
        existed = self.credentials.exists() or self.credentials.is_symlink()
        if existed:
            old_blob = private_read(self.credentials)
            require(old_blob.startswith(b'$ANSIBLE_VAULT;'), 'Per-server credentials must be encrypted.')
            private_read(self.vault_file)
            result = subprocess.run(['ansible-vault', 'view', '--vault-password-file', str(self.vault_file),
                                     str(self.credentials)], capture_output=True, timeout=30)
            require(result.returncode == 0, 'Unable to decrypt per-host credentials.')
            try:
                decoded = yaml.safe_load(result.stdout)
            except yaml.YAMLError:
                raise local.BackupError('Invalid encrypted credential data.') from None
            require(isinstance(decoded, dict) and set(decoded) == {'vault_host_credentials'} and isinstance(decoded.get('vault_host_credentials'), dict),
                    'Invalid encrypted credential data.')
            values = decoded['vault_host_credentials']
        previous = values.get(sid, {})
        require(isinstance(previous, dict), 'Invalid server credential entry.')
        entry = dict(previous)
        for key, value in overrides.items():
            if value is None:
                entry.pop(key, None)
            else:
                entry[key] = value
        if entry == previous:
            return None
        if entry:
            values[sid] = entry
        else:
            values.pop(sid, None)
        private_read(self.vault_file)
        cli = ['ansible-vault', 'encrypt', '--vault-password-file', str(self.vault_file), '--output', '-', '-']
        env = {k: val for k, val in os.environ.items() if not k.startswith('ANSIBLE_')}
        result = subprocess.run(cli, input=yaml.safe_dump({'vault_host_credentials': values}).encode(),
                                capture_output=True, env=env, timeout=30)
        require(result.returncode == 0 and result.stdout.startswith(b'$ANSIBLE_VAULT;'), 'Vault encryption failed.')
        return old_blob, result.stdout

    def hidden_password(self, terminal, prompt):
        while True:
            # Never fall back to echoed input when no interactive TTY is available.
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter('error', getpass.GetPassWarning)
                    value = getpass.getpass(prompt)
            except getpass.GetPassWarning:
                raise local.BackupError('A terminal with hidden input is required for credentials.') from None
            if '\x00' not in value and '\n' not in value and '\r' not in value:
                return value
            terminal.note('Invalid password input. Try again.', 'red')

    def clear_login_key(self, v):
        for key in ('controller_key_id', 'controller_key_name', 'controller_login_private_key', 'ansible_ssh_private_key_file'):
            v.pop(key, None)
        if v.get('controller_trust_mode') in ('pinned', 'automatic') or v.get('controller_host_key'):
            # Preserve the established official-key fallback in pinned mode.
            v['ansible_ssh_private_key_file'] = '~/.ssh/ansible_ssh_key'

    def authentication(self, data, name, terminal, *, new=False):
        v = data['hosts'][name]
        require(not monitoring_only(v), 'Monitoring-only server does not use SSH authentication.')
        terminal.heading('SSH authentication')
        terminal.note(' [1] Password (Enter for shared Vault default)', 'white')
        terminal.note(' [2] SSH key (shared controller key or registered named key)', 'white')
        if not new:
            terminal.note(' [0] Keep existing authentication and credentials', 'white')
        default = '1' if new else '0'
        selection = field_input(terminal, f'Authentication method [{default}]: ',
                                lambda value: form_choice(value or default, ('1', '2') if new else ('0', '1', '2'),
                                                          'Choose a listed authentication method.'))
        if selection == '0':
            return None
        if selection == '1':
            password = self.hidden_password(terminal, 'SSH password (Enter = shared Vault default): ')
            self.clear_login_key(v)
            v['controller_auth_mode'] = 'custom_password' if password else 'shared_password'
            overrides = {'password': password or None}
        else:
            labels = self.named_keys()
            terminal.note(' [1] Shared controller key (existing configuration)', 'white')
            for i, label in enumerate(labels, 2):
                terminal.note(f' [{i}] {label}', 'white')
            if not labels:
                terminal.note('Register additional keys under SSH & credentials > SSH Key Management.', 'dim')
            def key_choice(value):
                value = value.strip()
                if value in labels:
                    return value
                if value == '1' or not value:
                    return None
                if value.isascii() and value.isdigit() and len(value) < 10 and 2 <= int(value) <= len(labels) + 1:
                    return labels[int(value) - 2]
                raise local.BackupError('Choose a listed SSH key number or name.')
            label = field_input(terminal, 'SSH login key [1]: ', key_choice)
            self.clear_login_key(v)
            if label:
                private_read(self.keyring / label)
                v['controller_key_name'] = label
                v['controller_login_private_key'] = NAMED_KEY_PREFIX + label
                v['ansible_ssh_private_key_file'] = v['controller_login_private_key']
            v['controller_auth_mode'] = 'ssh_key'
            overrides = {'password': ''}  # Existing Bootstrap contract: no password fallback.
        if v.get('ansible_user') != 'root':
            sudo_mode = field_input(terminal, 'Sudo credential [1=shared, 2=custom, 3=passwordless]: ',
                                    lambda value: form_choice(value or '1', ('1', '2', '3'), 'Choose 1, 2 or 3.'))
            if sudo_mode == '2':
                while True:
                    sudo = self.hidden_password(terminal, 'Sudo password: ')
                    if sudo:
                        break
                    terminal.note('Enter a non-empty sudo password or cancel with Ctrl-C.', 'red')
                overrides['become_password'] = sudo
            else:
                overrides['become_password'] = None if sudo_mode == '1' else ''
        return v['server_id'], overrides

    def import_login_key(self, data, name):
        v = data['hosts'][name]
        require(not monitoring_only(v), 'Monitoring-only server does not use SSH login keys.')
        key_file = Path(input('Existing private SSH key path: ').strip()).expanduser()
        blob = private_read(key_file)
        # Unattended operation requires a usable key. Never print the derived public key.
        result = subprocess.run(['ssh-keygen', '-y', '-P', '', '-f', str(key_file)], capture_output=True, timeout=5)
        require(result.returncode == 0, 'Private key must be valid and usable without a passphrase; otherwise use the controller SSH agent manually.')
        key_id = v['server_id']
        dest = self.state / 'keys' / key_id
        require(not dest.exists() and not dest.is_symlink(), 'Key already imported for this server. Use a replacement server ID or explicit key maintenance.')
        v.pop('controller_key_name', None)
        v.pop('controller_auth_mode', None)
        v['controller_key_id'] = key_id
        v['controller_login_private_key'] = '{{ inventory_dir }}/.manager/keys/' + key_id
        v['ansible_ssh_private_key_file'] = v['controller_login_private_key']
        return dest, blob

    def pin(self, data, name):
        v = data['hosts'][name]
        require(not monitoring_only(v), 'Monitoring-only server does not need a host-key pin.')
        resolved = effective_inventory(self.managed, self.vault_file).get('_meta', {}).get('hostvars', {}).get(name, {})
        print('Host key = server identity, NOT your Ansible SSH login key.')
        print('Run these read-only commands in the trusted provider console of this server:')
        print("  awk '{print $1, $2}' /etc/ssh/ssh_host_ed25519_key.pub")
        print('  ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub')
        print('Paste the first output here and the SHA256 fingerprint at the next prompt.')
        key = input('Verified server public host key (type and base64): ').strip()
        actual = fingerprint(key)
        print('Calculated fingerprint:', actual)
        require(input('Fingerprint from independent provider console: ').strip() == actual, 'Fingerprint did not match; unchanged.')
        data['hosts'][name] = bind_verified_pin(v, name, resolved, key)

    def trust_summary(self, data, terminal):
        counts = {label: 0 for label in ('AUTOMATIC', 'VERIFIED', 'PENDING', 'MONITORING')}
        for v in data['hosts'].values():
            counts[ui.trust_label(v)] += 1
        terminal.panel([('Default trust policy (managed YAML)', 'AUTOMATIC'),
                        ('Automatic', counts['AUTOMATIC']), ('Verified', counts['VERIFIED']),
                        ('Pending', counts['PENDING']), ('Monitoring', counts['MONITORING'])])
        terminal.note('Manual verification is optional. Existing verified identities remain unchanged.')

    def pin_status(self, data, terminal):
        self.trust_summary(data, terminal)
        rows = []
        for i, (name, v) in enumerate(sorted(data['hosts'].items()), 1):
            trust = ui.trust_label(v)
            rows.append((i, name, v.get('ansible_host', name), v.get('ansible_port', 22),
                         trust, fingerprint(v['controller_host_key']) if trust == 'VERIFIED' else '—'))
        terminal.table(('#', 'Server', 'Address', 'Port', 'Trust', 'SHA256 fingerprint'),
                       rows, width=terminal.table_width)
        terminal.note('Automatic trust records the first observed SSH host key and rejects changes. '
                      'The first connection is not independently verified. Existing verified identities are '
                      'never reset here; monitoring servers do not use SSH.', 'white')

    def bulk_pin(self, data, revision, terminal):
        terminal.heading('Import Verified Host Keys')
        terminal.note('Use only a public OpenSSH known_hosts file whose entries you independently verified '
                      'against provider consoles or another trusted provisioning source.', 'yellow')
        terminal.note('Legacy Ansible disables host-key checking. An old known_hosts file or an '
                      'unauthenticated ssh-keyscan is NOT sufficient proof of trust.', 'yellow')
        choice = input('Verified known_hosts file path (blank = back): ').strip()
        if not choice:
            return
        source = Path(choice).expanduser()
        blob, revoked = verified_host_source(source)
        resolved = effective_inventory(self.managed, self.vault_file).get('_meta', {}).get('hostvars', {})
        require(set(managed_hosts(data)) <= set(resolved), 'Unable to resolve every managed server endpoint.')
        targets = {}
        # Resolve all endpoints first. Never pin two logical servers with an ambiguous effective address.
        for name in managed_hosts(data):
            actual = resolved[name]
            address = actual.get('ansible_host', name)
            port = form_port(str(actual.get('ansible_port', 22)))
            targets[name] = (address, port, endpoint(address, port))
        counts = {}
        for address, port, _ in targets.values():
            identity = (normalized_address(address), port)
            counts[identity] = counts.get(identity, 0) + 1
        pending = {}
        rows = []
        pinned_conflict = False
        with tempfile.TemporaryDirectory(prefix='verified-host-keys-') as tmp:
            snapshot = Path(tmp) / 'known_hosts'
            local.atomic_bytes(snapshot, blob, 0o600)
            for i, (name, v) in enumerate(sorted(data['hosts'].items()), 1):
                if monitoring_only(v):
                    rows.append((i, name, v['ansible_host'], v.get('ansible_port', 22),
                                 'MONITORING', '—', 'No SSH verification required'))
                    continue
                address, port, target = targets[name]
                status, detail, fp = 'MISSING', 'No exact verified record', '—'
                prior_key = v.get('controller_host_key')
                prior_pinned = verified_host_identity(v)
                try:
                    require(counts[(normalized_address(address), port)] == 1,
                            'Multiple servers resolve to the same endpoint.')
                    if prior_pinned:
                        verify_pinned_effective({'hosts': {name: v}},
                                                {'_meta': {'hostvars': {name: resolved[name]}}})
                    keys = source_host_keys(snapshot, target, revoked)
                    if prior_pinned:
                        require(not keys or prior_key in keys,
                                'Verified source differs from existing pin; never replace automatically.')
                        require(prior_key not in revoked, 'Existing pinned key is marked revoked in the source.')
                        status, detail, fp = 'VERIFIED', 'Existing verification unchanged', fingerprint(prior_key)
                    elif prior_key:
                        raise local.BackupError('Existing unverified host-key record requires manual review.')
                    elif keys:
                        key = keys[0]  # Prefer Ed25519, then supported ECDSA/RSA; same-type conflicts are rejected.
                        pending[name] = bind_verified_pin(v, name, resolved[name], key, check_effective=True)
                        status, detail, fp = 'READY', key.split()[0], fingerprint(key)
                except local.BackupError as exc:
                    pending.pop(name, None)
                    status, detail = 'REVIEW', str(exc)
                    if prior_pinned:
                        pinned_conflict = True
                rows.append((i, name, address, port, status, fp, detail))
        terminal.heading('Review bulk host-key import',
                         f'{len(pending)} ready / {sum(r[4] == "VERIFIED" for r in rows)} already verified / '
                         f'{sum(r[4] in ("MISSING", "REVIEW") for r in rows)} missing or need review')
        terminal.table(('#', 'Server', 'Address', 'Port', 'Status', 'SHA256 fingerprint', 'Reason'),
                       rows, width=terminal.table_width)
        require(not pinned_conflict, 'Existing verified identity conflict: no changes saved. Independently review the affected server first.')
        if not pending:
            terminal.note('No new verified host keys to import.', 'yellow')
            return
        terminal.note('Only READY servers will change. Confirm that ALL proposed keys were independently '
                      'verified; the manager cannot establish that provenance for you.', 'yellow')
        if not confirm(terminal, 'Commit independently verified host keys?'):
            terminal.note('Bulk import cancelled; inventory unchanged.', 'yellow')
            return
        data['hosts'].update(pending)
        if self.active.exists():
            require_managed_trust(data)
        self.check_source()
        self.commit(data, revision)
        pinned = sum(verified_host_identity(v) for v in data['hosts'].values())
        terminal.note(f'Imported {len(pending)} verified host keys; {pinned}/{len(managed_hosts(data))} verified. '
                      'Inventory selection unchanged.', 'green')

    def set_monitoring_only(self, data, name, resolved=None):
        v = data['hosts'][name]
        resolved = resolved or v
        record = {k: val for k, val in v.items() if k in MONITORING_FIELDS}
        record.update(server_management=MONITORING_MODE,
                      ansible_host=form_address(resolved.get('ansible_host', v.get('ansible_host', name))),
                      ansible_port=form_port(resolved.get('ansible_port', v.get('ansible_port', 22))))
        set_groups(data, name, [])
        data['hosts'][name] = record

    def edit(self, data, name, new=False, terminal=None, replacing=False):
        terminal = terminal or ui.Terminal()
        v = data['hosts'][name]
        was_monitoring = monitoring_only(v)

        def ask(key, prompt, default='', parser=form_text, persist_default=False):
            current = v.get(key, default)
            def parse(value):
                return value, parser(value or current)
            entered, result = field_input(terminal, f'{prompt} [{ui.safe(current)}]: ', parse)
            if entered or key in v or (persist_default and result):
                v[key] = result
            return result

        if not new and not was_monitoring and ('ansible_host' not in v or 'ansible_port' not in v):
            resolved = effective_inventory(self.managed, self.vault_file).get('_meta', {}).get('hostvars', {}).get(name, {})
            v.setdefault('ansible_host', resolved.get('ansible_host', name))
            v.setdefault('ansible_port', form_port(resolved.get('ansible_port', 22)))
        terminal.heading('Server address', name)
        address = ask('ansible_host', 'IP or DNS', name, form_address, persist_default=True)
        profiles = self.profiles()
        choice = ui.pick_profile(terminal, 'Provider', profiles['provider'], v.get('server_provider', 'custom'))
        if choice is not None:
            v['server_provider'] = choice
        terminal.heading('Server location')
        country = ask('server_country', 'Country ISO code (DE/FR/IR)', 'DE' if new else '',
                      parser=form_country, persist_default=new)
        ask('server_location', 'Location', 'Germany' if new and country == 'DE' else '', persist_default=new)
        ask('server_kind', 'VPS/Dedicated (or custom label)', 'VPS' if new else '', persist_default=new)
        environment = v.get('server_environment', '')
        environments = list(dict.fromkeys(['', *profiles['environment'], environment]))
        choice = ui.pick_profile(terminal, 'Environment', environments, environment)
        if choice is not None:
            if choice:
                v['server_environment'] = choice
            else:
                v.pop('server_environment', None)

        # Keep existing labels even if they were entered before the profile library existed.
        defaults = {'deployment': v.get('deployment_profile', 'custom'),
                    'performance': v.get('performance_profile', 'custom'),
                    'maintenance': v.get('server_maintenance_group', 'default' if new else '')}
        choices = {'deployment': dict(profiles['deployment']),
                   'performance': list(profiles['performance']),
                   'maintenance': ['', *profiles['maintenance']]}
        choices['deployment'].setdefault(defaults['deployment'], [])
        for kind in ('performance', 'maintenance'):
            if defaults[kind] not in choices[kind]:
                choices[kind].append(defaults[kind])
        terminal.heading('Deployment / performance / maintenance')
        selections = ui.pick_profiles(terminal, choices, defaults)
        for key, kind in (('deployment_profile', 'deployment'), ('performance_profile', 'performance'),
                          ('server_maintenance_group', 'maintenance')):
            if selections[kind]:
                # Avoid adding an implicit custom/default field to an unchanged existing host.
                if new or key in v or selections[kind] != defaults[kind]:
                    v[key] = selections[kind]
            else:
                v.pop(key, None)
        selected = selections['deployment']
        current = [g for g in memberships(data, name) if not g.startswith(AUTO_PREFIX)]
        recommended = choices['deployment'][selected]
        # Never silently change an existing server's functional memberships.
        suggested = sorted(set(recommended) if new and not replacing else set(current))
        available = sorted(set(g for g in data['groups'] if not g.startswith(AUTO_PREFIX)) | set(recommended) | set(current) | {MONITORING_GROUP})
        terminal.heading('Functional groups')
        terminal.note('Deployment suggestions are advisory. Enter keeps the displayed defaults. Select monitoring alone for monitoring without SSH.', 'dim')
        for i, g in enumerate(available, 1):
            flags = (' (selected)' if g in suggested else '') + (' (profile suggestion)' if g in recommended else '')
            terminal.note(f' [{i}] {g}{flags}', 'green' if g in suggested else 'white')
        defaults_text = ','.join(str(available.index(g) + 1) for g in suggested) or 'none'
        def select_groups(value):
            if value == ':none':
                return []
            if not value:
                return check_functional_groups(data, form_groups('', data, suggested))
            names = []
            for token in value.split(','):
                token = token.strip()
                require(bool(token), 'Enter comma-separated group numbers or names.')
                if token.isascii() and token.isdigit():
                    require(len(token) < 10 and 1 <= int(token) <= len(available), 'Unknown group number.')
                    token = available[int(token) - 1]
                names.append(form_group(token, data))
            return check_functional_groups(data, sorted(set(names)))
        groups = field_input(terminal, f'Groups (numbers/names, :none = no groups) [{defaults_text}]: ', select_groups)
        if MONITORING_GROUP in groups:
            terminal.note('Monitoring only: no SSH, authentication or Ansible execution.', 'green')
            if not was_monitoring and not new:
                terminal.note('Execution memberships and SSH settings will be removed; local recovery credentials are retained.', 'yellow')
        else:
            v.pop('server_management', None)
            set_groups(data, name, groups)
        if confirm(terminal, 'Advanced metadata (hardware, pool)?'):
            ask('server_hardware', 'Hardware description')
            ask('server_pool', 'Pool')
        if MONITORING_GROUP in groups:
            while True:
                try:
                    validate_form_endpoint(address, int(v.get('ansible_port', 22)), data, name)
                    break
                except local.BackupError as exc:
                    terminal.note(str(exc), 'red')
                    address = ask('ansible_host', 'IP or DNS', name, form_address, persist_default=True)
            self.set_monitoring_only(data, name)
            return None
        terminal.heading('SSH connection')
        while True:
            current_port = v.get('ansible_port', 22)
            port = field_input(terminal, f'SSH port [{ui.safe(current_port)}] (:back = IP): ',
                               lambda value: None if value == ':back' else
                               validate_form_endpoint(address, form_port(value or current_port), data, name))
            if port is not None:
                v['ansible_port'] = port
                break
            address = ask('ansible_host', 'IP or DNS', name, form_address, persist_default=True)
        hints = profiles['provider'][v.get('server_provider', 'custom')]
        terminal.note('Suggested SSH users: ' + (', '.join(hints) or 'none'), 'white')
        ask('ansible_user', 'SSH login user (blank preserves inheritance)', '', form_user)
        if v.get('ansible_user'):
            v['ansible_become'] = v['ansible_user'] != 'root'
        plan = self.authentication(data, name, terminal, new=new or was_monitoring)
        if country == 'IR' or selected == 'iran_tunnel':
            v['iran_ip_block_enabled'] = False
        if new and 'ansible_host' not in v:
            v['ansible_host'] = name
        return plan

    def configure_monitoring(self, terminal):
        require(self.migration_state() == 'active', 'Activate managed YAML first. Standalone Grafana needs no Ansible setup.')
        data = self.load()
        revision = digest(private_read(self.managed))
        current = data['all_vars'].get(DESTINATION, {})
        terminal.note('Current destination: ' + self.monitoring_status(data))
        mode = terminal.choice([
            ('1', 'Same server', 'Update the local Prometheus targets directory', 'green', 'local'),
            ('2', 'Separate server', 'Publish to the Prometheus machine over SSH', 'cyan', 'remote'),
            ('3', 'Standalone / Off', 'Leave monitoring independent of this inventory', 'yellow', 'off'),
        ])
        if not mode:
            return
        config = {'mode': mode}
        if mode == 'remote':
            terminal.note('Use a trusted SSH key and a verified known_hosts entry. No sudo or password prompts.')
            config['host'] = field_input(terminal, 'Prometheus SSH host or alias: ', publisher_host)
            config['user'] = field_input(terminal, 'SSH user [monitoring]: ', lambda x: form_user(x or 'monitoring'))
            config['port'] = field_input(terminal, 'SSH port [22]: ', lambda x: form_port(x or '22'))
        if mode != 'off':
            default = current.get('directory', '/opt/monitoring/targets')
            config['directory'] = field_input(terminal, f'Targets directory [{default}]: ', lambda x: targets_directory(x or default))
            target = f"{config['directory']}/targets.json"
            if mode == 'remote':
                target = f"{config['user']}@{config['host']} (port {config['port']}) " + target
            terminal.note(f'Replace {target} with the full inventory now and after saves. Stop any other writer first.', 'yellow')
        else:
            terminal.note('Stop publishing. Existing target files will be left in place.')
        if not confirm(terminal, 'Save monitoring destination?'):
            terminal.note('Destination unchanged.')
            return
        data['all_vars'][DESTINATION] = config
        self.commit(data, revision)
        terminal.note('Monitoring destination saved.', 'green')
        self.sync_monitoring(data, terminal)

    def monitoring_status(self, data):
        config = data['all_vars'].get(DESTINATION)
        if not config:
            return 'Playbook settings (no sync on save)'
        if config['mode'] == 'off':
            return 'Standalone / Off'
        destination = config.get('host', 'Same server')
        return destination + (' (pending retry)' if self.pending.exists() else ' (sync on save)')

    def publish_monitoring(self, config):
        # The caller holds the inventory lock. Read the validated YAML directly
        # so the default inventory selector never waits for the same lock.
        cmd = ['ansible-playbook', '-i', str(self.managed), 'playbooks/operations/monitoring-targets.yml',
               '--extra-vars', json.dumps({DESTINATION: config})]
        if self.vault_file.is_file():
            cmd.extend(['--vault-password-file', str(self.vault_file.resolve())])
        env = {k: v for k, v in os.environ.items() if not k.startswith('ANSIBLE_')}
        env.update(ANSIBLE_CONFIG=str(ROOT / 'ansible.cfg'), ANSIBLE_STDOUT_CALLBACK='default')
        result = subprocess.run(cmd, cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=45)
        return result.returncode == 0 and b'MANAGED_TARGETS_PUBLISHED' in result.stdout

    def sync_monitoring(self, data, terminal):
        # Post-commit only. Publication failure must never revert credentials,
        # host changes or the selected destination.
        config = data['all_vars'].get(DESTINATION)
        if not config or not self.active.exists():
            return
        try:
            if config['mode'] == 'off':
                self.pending.unlink(missing_ok=True)
                return
            local.atomic_bytes(self.pending, b'pending\n', 0o600)
            require(private_read(self.active) == b'managed\n', 'Invalid managed selection.')
            if self.publish_monitoring(config):
                self.pending.unlink()
                terminal.note('Prometheus targets updated. Exporter health is checked by Prometheus.', 'green')
                return
        except (OSError, local.BackupError, subprocess.SubprocessError, KeyboardInterrupt):
            pass
        terminal.note('Inventory saved. Monitoring sync pending. Check the directory, labels and SSH access. '
                      'Retry on the next save or manager launch.', 'yellow')

    def menu(self):
        terminal = ui.Terminal()
        version = ui.project_version(ROOT)
        if self.pending.exists() and self.active.exists():
            try:
                with inventory_lock(self.directory):
                    if self.pending.exists() and self.active.exists():
                        self.active_path()
                        self.sync_monitoring(self.load(), terminal)
            except (OSError, local.BackupError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
                terminal.note('Monitoring pending. Validate the managed inventory first.', 'yellow')
        page = None
        while True:
            try:
                if page is None:
                    terminal.page('Main menu', version)
                    terminal.panel(ui.controller_info() + self.menu_status())
                    options = ui.HOME
                    action = terminal.choice(options, 'Exit')
                    if action is None:
                        return
                    if action in ui.PAGES:
                        page = action
                        continue
                else:
                    terminal.page(page, version)
                    if page in ('SSH Key Management', 'SSH Trust Management'):
                        with inventory_lock(self.directory, shared=True):
                            data = self.browse_snapshot()
                            if page == 'SSH Key Management':
                                self.show_named_keys(data, terminal)
                            else:
                                self.trust_summary(data, terminal)
                    options = ui.PAGES[page]
                    if page in ('Inventory Tools', 'Migration & Compatibility'):
                        state = self.migration_state()
                        terminal.panel(self.inventory_selection(state))
                        if page == 'Migration & Compatibility':
                            options = ui.MIGRATION_OPTIONS[state]
                    action = terminal.choice(options)
                    if action is None:
                        page = ui.PARENTS.get(page)
                        continue
                    if action in ui.PAGES:
                        page = action
                        continue
                if not action:
                    continue
                item = next(item for item in options if item[4] == action)
                terminal.page(item[1], version, item[2])
                if action == '1':
                    self.browse_servers(terminal, version)
                    continue
                elif action == 'groups':
                    with inventory_lock(self.directory, shared=True):
                        data = self.browse_snapshot()
                    ui.show_groups(terminal, data)
                else:
                    with inventory_lock(self.directory):
                        self.run_action(action, terminal)
                terminal.pause()
            except EOFError:
                return
            except KeyboardInterrupt:
                terminal.note('Cancelled. Returning to menu.', 'yellow')
                page = None
            except (local.BackupError, OSError, ValueError, TypeError, KeyError) as exc:
                # Avoid printing raw parser/command errors which may include private data.
                terminal.note(str(exc) if isinstance(exc, local.BackupError) else
                              'Operation failed; check input and private inventory.', 'red')
                try:
                    terminal.pause()
                except EOFError:
                    return
                except KeyboardInterrupt:
                    page = None

    def migration_state(self):
        if self.active.exists() or self.active.is_symlink():
            return 'active'
        if self.managed.exists() or self.managed.is_symlink():
            return 'staged'
        return 'not_imported'

    def inventory_selection(self, state):
        return [('Selection', 'Managed YAML (marker set)' if state == 'active' else 'Classic INI'),
                ('Managed YAML', {'active': 'Selected', 'staged': 'Staged; not selected',
                                  'not_imported': 'Not imported'}[state])] + self.selector_status()

    def menu_status(self):
        rows = [('Inventory', self.directory)]
        managed = self.managed.exists() or self.managed.is_symlink()
        active = self.active.exists() or self.active.is_symlink()
        rows.append(('Selection', 'Managed YAML (marker set)' if active else 'Classic INI'))
        rows += self.selector_status()
        try:
            if managed or active:
                with inventory_lock(self.directory, shared=True):
                    data = self.load()
                rows.append(('YAML state', 'Local records loaded; run Validate for effective trust' if active else 'Staged; not selected'))
            elif self.legacy.exists():
                local.require_regular(self.legacy)
                data = parse_inventory(self.legacy)
                rows.append(('YAML state', 'Not imported'))
            else:
                return rows + [('Inventory status', 'No classic or managed inventory found')]
            if active:
                rows.append(('Monitoring', self.monitoring_status(data)))
            pinned = sum(verified_host_identity(v) for v in data['hosts'].values())
            rows += [('Servers', len(data['hosts'])),
                     ('Groups', f"{sum(not g.startswith(AUTO_PREFIX) for g in data['groups'])} functional / "
                                f"{sum(g.startswith(AUTO_PREFIX) for g in data['groups'])} metadata"),
                      ('SSH trust', f"{pinned} verified / {sum(v.get('controller_trust_mode') == 'automatic' for v in managed_hosts(data).values())} automatic"),
                     ('Monitoring-only', len(monitoring_catalog(data)))]
        except (local.BackupError, OSError, ValueError, TypeError, KeyError):
            rows.append(('Inventory status', 'Needs review; open Inventory Tools'))
        return rows

    def browse_snapshot(self):
        if self.managed.exists() or self.managed.is_symlink() or self.active.exists():
            return self.load()
        local.require_regular(self.legacy)
        return parse_inventory(self.legacy)

    def browse_servers(self, terminal, version):
        # Snapshot the inventory, then release the lock before waiting for input.
        with inventory_lock(self.directory, shared=True):
            data = self.browse_snapshot()
        term = ''
        while True:
            terminal.page('List / search servers', version)
            names = ui.matching_hosts(data, term)
            terminal.note(f'{len(names)} of {len(data["hosts"])} servers' + (f' | Filter: {term}' if term else ''), 'cyan')
            ui.host_table(terminal, data, names)
            answer = input('\nServer number/name for details, / to search, 0 to back: ').strip()
            if answer == '0':
                return
            if answer == '/':
                term = input('Filter by name, address, provider, metadata or group (blank = all): ').strip()
                continue
            if answer not in names and answer.isascii() and answer.isdigit() and len(answer) < 10:
                index = int(answer)
                if 1 <= index <= len(names):
                    answer = names[index - 1]
            if answer in names:
                terminal.page('Server details', version)
                terminal.panel(ui.host_details(data, answer))
                terminal.pause()
            else:
                terminal.note('Unknown server. Select a displayed number or name.', 'red')
                terminal.pause()

    def validate_managed(self, data):
        require(staged_parse(self.directory, private_read(self.managed), check_pins=True,
                             vault_file=self.vault_file) == data, 'Inventory validation failed.')
        self.active_path()

    def activate_managed(self, terminal, *, review=False):
        # Unpinned hosts are valid candidates. Preserve verified host keys and
        # fill in automatic first-use trust at activation; never require a pin.
        data = self.load()
        revision = digest(private_read(self.managed))
        self.validate_managed(data)
        managed = managed_hosts(data)
        verified = sum(verified_host_identity(v) for v in managed.values())
        if review:
            terminal.heading('Review managed YAML', f'{len(data["hosts"])} servers / {len(data["groups"])} groups')
            ui.host_table(terminal, data, sorted(data['hosts']))
            terminal.note('Validation passed. Review group membership before activating. '
                          'For independent monitoring targets, decline activation, then use Edit server / IP '
                          'to select the monitoring group alone. Resume here when ready.')
        terminal.note(f'{len(managed)} managed servers / {len(monitoring_catalog(data))} monitoring-only (no SSH).')
        terminal.note(f'{verified} manually verified / {len(managed) - verified} automatic on activation.')
        terminal.note('Manual SSH host key verification is optional.')
        if confirm(terminal, 'Use managed inventory (automatic SSH trust where no manual pin exists)?'):
            enable_automatic_trust(data)
            self.commit(data, revision)
            local.atomic_bytes(self.active, b'managed\n', 0o600)
            self.report_selection_change(terminal, 'Managed YAML selected.')
            self.sync_monitoring(data, terminal)
        else:
            terminal.note('Selection unchanged.', 'yellow')
            if review:
                terminal.note('YAML remains staged. Review or edit it and resume migration later.')

    def migration_wizard(self, terminal):
        # The menu state is informational; recheck it under the exclusive lock.
        state = self.migration_state()
        require(state != 'active', 'Managed YAML is already selected.')
        if state == 'not_imported':
            if not confirm(terminal, 'Import Classic INI into staged YAML (original INI remains unchanged)?'):
                terminal.note('Migration cancelled; no YAML created.', 'yellow')
                return
            self.import_ini()
        else:
            terminal.note('Using existing staged YAML; no re-import.')
        self.activate_managed(terminal, review=True)

    def run_action(self, option, terminal):
        # Called under the existing exclusive inventory lock. Keep all existing
        # validation, confirmation and rollback semantics in the backend.
        if option == 'validate':
            require(self.migration_state() != 'not_imported', 'No managed YAML. Open Migration & Compatibility first.')
            data = self.load()
            self.validate_managed(data)
            terminal.note(f'Validated managed YAML inventory; hosts: {len(data["hosts"])}', 'green')
            return
        if option == 'monitoring_destination':
            self.configure_monitoring(terminal)
            return
        if option == 'default_selector':
            self.manage_default_selection(terminal)
            return
        if option == 'migration':
            self.migration_wizard(terminal)
            return
        if option == '9':
            self.activate_managed(terminal)
            return
        if option == '2':
            self.import_ini()
            terminal.note('YAML staged successfully. Classic INI remains selected.', 'green')
            return
        if option == '10':
            if confirm(terminal, 'Switch selection to legacy INI? Managed changes are not synced to INI; monitoring-only exclusions will not apply.'):
                self.active.unlink(missing_ok=True)
                self.report_selection_change(terminal, 'Classic INI selected.')
            else:
                terminal.note('Selection unchanged.', 'yellow')
            return
        if option == 'named_keys':
            self.register_named_key(terminal)
            return
        if option in ('rename_named_key', 'replace_named_key', 'remove_named_key'):
            self.maintain_named_key(option, terminal)
            return
        if option == 'pin_status':
            self.pin_status(self.browse_snapshot(), terminal)
            return
        if option == '11':
            ui.show_profiles(terminal, self.profiles())
            terminal.note(f'Custom profile file: {self.custom}')
            kind = field_input(terminal, 'Create profile or edit deployment (provider/deployment/performance/maintenance/environment; blank = back): ',
                               lambda value: form_choice(value, ('', 'provider', 'deployment', 'performance', 'maintenance', 'environment'),
                                                         'Choose a listed profile type.'))
            if kind:
                def profile_name(value):
                    require(GROUP.fullmatch(value) and (kind == 'deployment' or value not in self.profiles()[kind]),
                            'Invalid or duplicate profile name.')
                    return value
                name = field_input(terminal, 'Profile name: ', profile_name)
                extra = self.custom_profiles()
                if kind in ('performance', 'maintenance', 'environment'):
                    extra[kind].append(name)
                else:
                    def profile_members(value):
                        members = [x.strip() for x in value.split(',') if x.strip()]
                        if kind == 'provider':
                            return [form_user(member) for member in members]
                        require(all(GROUP.fullmatch(member) and member not in ('all', 'ungrouped')
                                    and not member.startswith(AUTO_PREFIX) for member in members), 'Invalid or reserved profile group.')
                        return sorted(set(members))
                    if kind == 'deployment' and name in self.profiles()[kind]:
                        terminal.note('Current suggestions: ' + ', '.join(self.profiles()[kind][name]), 'white')
                    extra[kind][name] = field_input(terminal, 'Comma-separated SSH usernames / functional groups: ', profile_members)
                if not confirm(terminal, 'Save profile changes?'):
                    terminal.note('Profile unchanged.', 'yellow')
                    return
                local.atomic_bytes(self.custom, yaml.safe_dump(extra).encode(), 0o600)
                terminal.note('Custom profile saved. Existing server memberships are unchanged.', 'green')
            return
        data = self.load()
        original = copy.deepcopy(data)
        override_moves = []
        new_key = None
        credential_plan = None
        revision = digest(private_read(self.managed))
        if option == 'bulk_pin':
            self.bulk_pin(data, revision, terminal)
            return
        if option == '12':
            # Bulk CSV is deliberately limited to non-secret metadata.
            import csv
            source = Path(input('CSV file (name,ip,port,provider,country,groups): ').strip())
            local.require_regular(source)
            with source.open(newline='') as stream:
                reader = csv.DictReader(stream)
                columns = {'name', 'ip', 'port', 'provider', 'country', 'groups'}
                require(reader.fieldnames and len(reader.fieldnames) == len(columns)
                        and set(reader.fieldnames) == columns, 'Unexpected CSV columns.')
                profiles = self.profiles()
                for row in reader:
                    try:
                        require(set(row) == columns and all(isinstance(value, str) for value in row.values()),
                                'Missing or unexpected CSV fields.')
                        n = form_name(row['name'].strip(), data)
                        address = form_address(row['ip'].strip())
                        port = validate_form_endpoint(address, form_port(row['port'].strip() or '22'), data, n)
                        provider = form_choice(row['provider'].strip(), profiles['provider'], 'Unknown provider.')
                        country = form_country(row['country'].strip())
                        data['hosts'][n] = {'server_id': uuid.uuid4().hex, 'ansible_host': address, 'ansible_port': port,
                                            'server_provider': provider, 'server_country': country}
                        groups = check_functional_groups(data, [form_group(g.strip(), data) for g in row['groups'].split(';') if g.strip()])
                        if MONITORING_GROUP in groups:
                            self.set_monitoring_only(data, n)
                        else:
                            set_groups(data, n, groups)
                        if country == 'IR' and not monitoring_only(data['hosts'][n]):
                            data['hosts'][n]['iran_ip_block_enabled'] = False
                    except local.BackupError as exc:
                        raise local.BackupError(f'CSV line {reader.line_num}: {exc}') from None
            print('Candidate host count:', len(data['hosts']))
        elif option == '13':
            names = ui.select_host(terminal, data, multiple=True)
            if names is None:
                return
            require(all(n in data['hosts'] for n in names), 'Unknown server.')
            terminal.heading('Bulk group membership', ', '.join(names))
            terminal.note(' [1] Add group memberships', 'green')
            terminal.note(' [2] Remove group memberships', 'yellow')
            terminal.note(' [0] Back')
            action = field_input(terminal, 'Action [0]: ',
                                 lambda value: form_choice(value or '0', ('0', '1', '2'), 'Choose 0, 1 or 2.'))
            if action == '0':
                return
            available = sorted({g for g in data['groups'] if not g.startswith(AUTO_PREFIX)} | {MONITORING_GROUP})
            for i, g in enumerate(available, 1):
                count = sum(g in memberships(data, n) for n in names)
                terminal.note(f' [{i}] {g} ({count}/{len(names)} selected servers are members)',
                              'green' if count == len(names) else 'white')
            def choose_groups(value):
                if not value or value == '0':
                    return []
                result = []
                for item in value.split(','):
                    token = item.strip()
                    require(token.isascii() and token.isdigit() and len(token) < 10
                            and 1 <= int(token) <= len(available), 'Choose listed group numbers separated by commas.')
                    result.append(available[int(token) - 1])
                return check_functional_groups(data, sorted(set(result)))
            selected_groups = field_input(terminal, 'Group numbers (comma separated, 0 = back): ', choose_groups)
            if not selected_groups:
                return
            if MONITORING_GROUP in selected_groups:
                require(action == '1', 'Use Edit server to change monitoring-only to managed and review SSH credentials.')
                terminal.note('Selecting monitoring removes all execution memberships and SSH settings. No remote changes.', 'yellow')
                resolved = effective_inventory(self.managed, self.vault_file).get('_meta', {}).get('hostvars', {})
                for n in names:
                    if not monitoring_only(data['hosts'][n]):
                        require(n in resolved, 'Cannot resolve existing server endpoint.')
                        self.set_monitoring_only(data, n, resolved[n])
            else:
                for n in names:
                    present = set(memberships(data, n))
                    require(not (monitoring_only(data['hosts'][n]) and action == '1'),
                            'Monitoring-only servers cannot join execution groups; use Edit server to review SSH access.')
                    present = present | set(selected_groups) if action == '1' else present - set(selected_groups)
                    set_groups(data, n, sorted(present))
        elif option in ('3','4','5','6','7','8','14','15'):
            name = field_input(terminal, 'New server name (0 = back): ',
                               lambda value: value if value == '0' else form_name(value, data)) if option == '3' else ui.select_host(terminal, data)
            if name is None or (option == '3' and name == '0'):
                return
            require(NAME.fullmatch(name), 'Invalid server name.')
            if option == '3':
                require(name not in data['hosts'], 'Server already exists.')
                data['hosts'][name] = {'server_id': uuid.uuid4().hex}
                credential_plan = self.edit(data, name, new=True, terminal=terminal)
            else:
                require(name in data['hosts'], 'Unknown server.')
                if option == '4':
                    credential_plan = self.edit(data, name, terminal=terminal)
                elif option in ('5','6'):
                    overrides = self.directory / 'host_vars'
                    require(not overrides.is_symlink(), 'Unsafe host_vars directory.')
                    sources = [(overrides / (name + suffix), suffix) for suffix in ('', '.yml', '.yaml', '.json')
                               if (overrides / (name + suffix)).exists() or (overrides / (name + suffix)).is_symlink()]
                    require(all(not src.is_symlink() and (src.is_file() or src.is_dir()) for src, _ in sources), 'Unsafe host override.')
                    groups = memberships(data, name)
                    v = data['hosts'].pop(name)
                    set_groups(data, name, [])
                    if option == '5':
                        new = field_input(terminal, 'New name: ', lambda value: form_name(value, data))
                        v.setdefault('ansible_host', name)
                        data['hosts'][new] = v
                        set_groups(data, new, groups)
                        for src, suffix in sources:
                            override_moves.append((src, overrides / (new + suffix)))
                    else:
                        for src, suffix in sources:
                            override_moves.append((src, self.state / 'retired' / v['server_id'] / ('host_vars' + suffix)))
                        print('Only inventory membership removed. Provider server and encrypted recovery credentials are retained.')
                elif option == '7':
                    self.pin(data, name)
                elif option == '8':
                    credential_plan = self.authentication(data, name, terminal)
                    if credential_plan is None:
                        return
                elif option == '14':
                    new_key = self.import_login_key(data, name)
                elif option == '15':
                    require(confirm(terminal, 'Replacement creates a new logical server ID. Continue?'), 'Replacement cancelled.')
                    v = data['hosts'][name]
                    v['server_id'] = uuid.uuid4().hex
                    if v.get('controller_trust_mode') in ('pinned', 'automatic'):
                        for key in TRUST:
                            v.pop(key, None)
                    for key in ('controller_trust_mode', 'controller_host_key', 'controller_key_id', 'controller_key_name', 'controller_auth_mode', 'controller_login_private_key', 'ansible_ssh_private_key_file'):
                        v.pop(key, None)
                    credential_plan = self.edit(data, name, new=True, terminal=terminal, replacing=True)
        else:
            print('Unknown choice'); return
        if self.active.exists():
            enable_automatic_trust(data)
        terminal.heading('Review candidate', f"{len(data['hosts'])} hosts / {len(data['groups'])} groups")
        # Show changed entries and full direct memberships, including removals.
        changed = sorted(n for n, v in data['hosts'].items()
                         if v != original['hosts'].get(n) or memberships(data, n) != memberships(original, n)
                         or (credential_plan and v['server_id'] == credential_plan[0]))
        removed = sorted(set(original['hosts']) - set(data['hosts']))
        ui.host_table(terminal, data, changed)
        for n in changed:
            if len(changed) <= 5:
                terminal.panel(ui.host_details(data, n))
            else:
                terminal.note(f"{n} groups: {', '.join(memberships(data, n)) or 'none'}", 'white')
        for n in removed:
            terminal.note(f'Removed: {n}', 'red')
        if not changed and not removed:
            terminal.note('No host changes.', 'yellow')
        if confirm(terminal, 'Commit inventory change?'):
            if self.active.exists():
                require_managed_trust(data)
            # Encryption is prepared before any inventory writes. Only ciphertext
            # is staged and restored if the inventory transaction fails.
            credential_change = self.credential_update(credential_plan)
            wrote_credentials = False
            moved = []
            try:
                for src, dest in override_moves:
                    require(not dest.exists() and not dest.is_symlink(), 'Host override destination exists.')
                    local.ensure_private_dir(dest.parent)
                    src.rename(dest)
                    moved.append((src, dest))
                if new_key:
                    local.atomic_bytes(new_key[0], new_key[1], 0o600)
                if credential_change is not None:
                    local.atomic_bytes(self.credentials, credential_change[1], 0o600)
                    wrote_credentials = True
                self.commit(data, revision)
            except BaseException:
                if wrote_credentials:
                    if credential_change[0] is None:
                        self.credentials.unlink(missing_ok=True)
                    else:
                        local.atomic_bytes(self.credentials, credential_change[0], 0o600)
                if new_key:
                    new_key[0].unlink(missing_ok=True)
                for src, dest in reversed(moved):
                    dest.rename(src)
                raise
            terminal.note('Inventory change saved and validated.', 'green')
            self.sync_monitoring(data, terminal)
        else:
            terminal.note('Inventory unchanged.', 'yellow')


def main():
    # Production installs Ansible in a dedicated venv; system python is also
    # a supported entry point for the interactive tool.
    try:
        import ansible  # noqa: F401
    except ImportError:
        program = shutil.which('ansible-inventory')
        interpreter = Path(program).resolve().parent / 'python' if program else None
        if interpreter and interpreter.is_file() and Path(sys.executable).absolute() != interpreter.absolute():
            os.execv(str(interpreter), [str(interpreter), __file__, *sys.argv[1:]])
        raise SystemExit('Run with the installed Ansible controller virtual environment.')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inventory-dir', type=Path, default=ROOT / 'inventory')
    parser.add_argument('--vault-password-file', type=Path, default=None)
    parser.add_argument('command', choices=['menu', 'path', 'import', 'validate'], nargs='?', default='menu')
    args = parser.parse_args()
    m = Manager(args.inventory_dir, args.vault_password_file)
    try:
        if args.command == 'menu':
            m.menu(); return
        with inventory_lock(m.directory):
            if args.command == 'path':
                print(m.active_path())
            elif args.command == 'import':
                m.import_ini()
            else:
                data = m.load(); require(staged_parse(m.directory, private_read(m.managed), check_pins=True, vault_file=m.vault_file) == data, 'Inventory validation failed.')
                m.active_path()
                print('Validated managed YAML inventory; hosts:', len(data['hosts']))
    except (local.BackupError, OSError, ValueError, TypeError, KeyError, EOFError) as exc:
        print(str(exc) if isinstance(exc, local.BackupError) else 'Inventory operation failed.', file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
