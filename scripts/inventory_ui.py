"""Terminal presentation for local inventory management (no remote operations)."""
from __future__ import annotations

import os
from pathlib import Path
import platform
import re
import shutil
import shlex
import sys
import textwrap
import unicodedata

COLORS = {'cyan': '36', 'green': '32', 'yellow': '33', 'red': '31',
          'magenta': '35', 'blue': '34', 'dim': '2', 'bold': '1', 'white': '37'}


def safe(value):
    """Keep local metadata from injecting terminal escape/control sequences."""
    return ''.join(c if not unicodedata.category(c).startswith('C') else ' '
                   for c in str(value))


def project_version(root):
    """Report the newest source version, not a claim about a published release."""
    try:
        match = re.search(r'^## \[(\d+\.\d+\.\d+(?:[-+][\w.-]+)?)\]', (root / 'CHANGELOG.md').read_text(), re.M)
        return 'v' + match[1] if match else 'unknown'
    except OSError:
        return 'unknown'


def controller_info():
    from ansible import __version__
    try:
        os_name = platform.freedesktop_os_release().get('PRETTY_NAME', platform.system())
    except OSError:
        os_name = platform.system()
    try:
        mem = next(line for line in Path('/proc/meminfo').read_text().splitlines() if line.startswith('MemTotal:'))
        memory = f'{int(mem.split()[1]) / 1048576:.1f} GiB'
    except (OSError, StopIteration, ValueError, IndexError):
        memory = 'unknown RAM'
    try:
        seconds = int(float(Path('/proc/uptime').read_text().split()[0]))
        uptime = f'{seconds // 86400}d {seconds % 86400 // 3600}h {seconds % 3600 // 60}m'
    except (OSError, ValueError, IndexError):
        uptime = 'unknown'
    return [('Controller', platform.node() or 'unknown'), ('OS', os_name),
            ('Kernel', platform.release()), ('Resources', f'{os.cpu_count() or "?"} logical CPUs / {memory}'),
            ('Uptime', uptime), ('Ansible core', __version__)]


# The action identifiers are internal: navigation is independent of the existing
# transactional inventory operations.
PAGES = {
    'Servers': [
        ('1', 'Add server', 'Create an inventory entry', 'green', '3'),
        ('2', 'Edit server / IP', 'Change address, metadata or groups', 'yellow', '4'),
        ('3', 'Rename server', 'Keep its logical identity', 'yellow', '5'),
        ('4', 'Remove server', 'Remove inventory membership only', 'red', '6'),
        ('5', 'Replace server', 'New identity for a replacement machine', 'red', '15'),
    ],
    'Groups & profiles': [
        ('1', 'Browse groups', 'Direct members, child groups and metadata groups', 'cyan', 'groups'),
        ('2', 'Manage profiles', 'Provider, deployment, performance, maintenance and environment', 'green', '11'),
        ('3', 'Bulk group membership', 'Select servers and groups to add or remove', 'yellow', '13'),
    ],
    'SSH & credentials': [
        ('1', 'SSH Key Management', 'Manage reusable SSH login keys', 'green', 'SSH Key Management'),
        ('2', 'SSH Trust Management', 'Automatic or manual server identity verification', 'cyan', 'SSH Trust Management'),
    ],
    'SSH Key Management': [
        ('1', 'Import SSH Key', 'Register an existing private login key', 'green', 'named_keys'),
        ('2', 'Rename SSH Key', 'Update the label and assigned servers', 'yellow', 'rename_named_key'),
        ('3', 'Replace SSH Key', 'Replace the local login key after authorizing the new one', 'yellow', 'replace_named_key'),
        ('4', 'Remove SSH Key', 'Remove an unused registered key', 'red', 'remove_named_key'),
    ],
    'SSH Trust Management': [
        ('1', 'Automatic Trust (Default)', 'View the default policy and current server identities', 'green', 'pin_status'),
        ('2', 'Manual Verification (Advanced)', 'Optional verification against a trusted source', 'yellow', 'Manual Verification'),
    ],
    'Manual Verification': [
        ('1', 'Verify Single Server', 'Verify identity against the provider console', 'green', '7'),
        ('2', 'Import Verified Host Keys', 'Verify multiple servers from a trusted file', 'green', 'bulk_pin'),
    ],
    'Import & migration': [
        ('1', 'Import classic INI', 'Create a staged YAML inventory', 'green', '2'),
        ('2', 'Bulk CSV import', 'Add servers from non-secret CSV metadata', 'green', '12'),
        ('3', 'Validate managed YAML', 'Verify local inventory and effective SSH trust', 'cyan', 'validate'),
        ('4', 'Activate managed YAML', 'Automatic SSH trust; manual verification optional', 'magenta', '9'),
        ('5', 'Switch to Classic', 'Select original INI; no files are deleted', 'yellow', '10'),
    ],
}
PARENTS = {
    'SSH Key Management': 'SSH & credentials',
    'SSH Trust Management': 'SSH & credentials',
    'Manual Verification': 'SSH Trust Management',
}

HOME = [
    ('1', 'List / search servers', 'Browse inventory and server details', 'cyan', '1'),
    ('2', 'Manage servers', 'Add, edit, rename, remove or replace', 'green', 'Servers'),
    ('3', 'Groups & profiles', 'Browse and organize server groups', 'magenta', 'Groups & profiles'),
    ('4', 'SSH & credentials', 'Host trust, Vault and login keys', 'yellow', 'SSH & credentials'),
    ('5', 'Import & migration', 'INI, YAML, CSV and inventory selection', 'blue', 'Import & migration'),
    ('6', 'Help & commands', 'Workflow, examples and safety notes', 'cyan', 'help'),
]


class Terminal:
    """A small, dependency-free renderer inspired by Port Forward Manager."""
    @property
    def interactive(self):
        return sys.stdin.isatty() and sys.stdout.isatty()

    @property
    def screen_enabled(self):
        return self.interactive and os.environ.get('TERM', '') not in ('', 'dumb')

    @property
    def width(self):
        return max(28, min(110, shutil.get_terminal_size((86, 24)).columns - 2))

    @property
    def table_width(self):
        # Keep menus compact but use the full screen for operational tables.
        return max(self.width, shutil.get_terminal_size((self.width + 2, 24)).columns - 2) if self.interactive else self.width

    def paint(self, value, color):
        value = safe(value)
        if self.screen_enabled and 'NO_COLOR' not in os.environ:
            return f'\033[{COLORS[color]}m{value}\033[0m'
        return value

    def clear(self):
        if self.screen_enabled:
            print('\033[2J\033[H', end='', flush=True)
        else:
            print()

    def heading(self, title, description=''):
        print(self.paint(title, 'cyan'))
        if description:
            self.note(description)
        print(self.paint('─' * self.width, 'dim'))

    def note(self, message, color='dim', *, width=None):
        for line in textwrap.wrap(safe(message), width or self.width) or ['']:
            print(self.paint(line, color))

    def page(self, title, version, description=''):
        self.clear()
        print(self.paint('Ansible Inventory Manager', 'cyan') + '  |  ' + self.paint(version, 'yellow'))
        self.note('Infrastructure Automation / ' + title)
        if description:
            self.note(description)
        print(self.paint('─' * self.width, 'dim'))

    def panel(self, rows):
        width = self.width - 4
        print(self.paint('┌' + '─' * (width + 2) + '┐', 'cyan'))
        for label, value in rows:
            prefix = safe(label) + ': '
            # Long values (inventory paths, hostnames) wrap rather than disappear.
            available = max(8, width - len(prefix))
            for i, part in enumerate(textwrap.wrap(safe(value), available, break_on_hyphens=False) or ['']):
                left = prefix if i == 0 else ' ' * len(prefix)
                padding = ' ' * max(0, width - len(left) - len(part))
                print(self.paint('│', 'cyan') + ' ' + self.paint(left, 'yellow') +
                      part + padding + ' ' + self.paint('│', 'cyan'))
        print(self.paint('└' + '─' * (width + 2) + '┘', 'cyan'))

    def options(self, options, back='Back'):
        print()
        for key, label, description, color, _ in options:
            label_width = max(len(option[1]) for option in options)
            prefix = f' [{key}] '
            if len(prefix) + label_width + 3 + len(description) <= self.width:
                print(self.paint(prefix, 'bold') + self.paint(label.ljust(label_width), color) +
                      '   ' + self.paint(description, 'dim'))
            else:
                print(self.paint(prefix, 'bold') + self.paint(label, color))
                self.note('     ' + description)
        print(self.paint(' [0] ', 'bold') + self.paint(back, 'white'))

    def choice(self, options, back='Back'):
        self.options(options, back)
        value = input('\n' + self.paint('Select an option: ', 'cyan')).strip()
        if value == '0':
            return None
        for key, _, _, _, action in options:
            if key == value:
                return action
        self.note('Invalid option. Choose one of the displayed numbers.', 'red')
        self.pause()
        return ''

    def pause(self):
        if self.interactive:
            input('\n' + self.paint('Press Enter to continue...', 'dim'))

    def table(self, headers, rows, *, width=None, row_notes=None):
        """Use aligned columns when possible; stack on narrow terminals."""
        width = width or self.width
        rows = [tuple(safe(cell) for cell in row) for row in rows]
        if not rows:
            self.note('No matching entries.', 'yellow')
            return
        widths = column_widths(headers, rows)
        aligned = table_size(widths) <= width
        if aligned:
            line = '  '.join(label.ljust(widths[i]) for i, label in enumerate(headers))
            print(self.paint(line, 'yellow'))
            print(self.paint('─' * len(line), 'dim'))
        def detail(message):
            for line in textwrap.wrap(safe(message), width, initial_indent='    ',
                                      subsequent_indent='    ', break_on_hyphens=False):
                print(self.paint(line, 'white'))

        for index, row in enumerate(rows):
            if aligned:
                print('  '.join(value.ljust(widths[i]) for i, value in enumerate(row)).rstrip())
            else:
                self.note(f'{row[0]}  {row[1]}', 'cyan', width=width)
                for label, value in zip(headers[2:], row[2:]):
                    detail(f'{label}: {value}')
            if row_notes is not None:
                for note in row_notes[index]:
                    detail(note)
            if not aligned or row_notes is not None:
                print()


def column_widths(headers, rows):
    return [max(len(label), *(len(safe(row[i])) for row in rows)) for i, label in enumerate(headers)]


def table_size(widths):
    return sum(widths) + 2 * (len(widths) - 1)


# Only explicitly selected non-secret inventory metadata can appear in the UI.
FIELDS = (
    ('Provider', 'server_provider'), ('Country', 'server_country'), ('Location', 'server_location'),
    ('Kind', 'server_kind'), ('Hardware', 'server_hardware'), ('Environment', 'server_environment'),
    ('Pool', 'server_pool'), ('Maintenance', 'server_maintenance_group'),
    ('Deployment', 'deployment_profile'), ('Performance', 'performance_profile'),
)


def direct_groups(data, name):
    if data['hosts'].get(name, {}).get('server_management') == 'monitoring_only':
        return ['monitoring']
    return sorted(g for g, spec in data['groups'].items() if name in spec['hosts'])


def trust_label(variables):
    if variables.get('server_management') == 'monitoring_only':
        return 'MONITORING'
    if variables.get('controller_trust_mode') == 'automatic':
        return 'AUTOMATIC'
    return 'VERIFIED' if variables.get('controller_host_key') and variables.get('controller_trust_mode') == 'pinned' else 'PENDING'


def auth_label(v):
    if v.get('server_management') == 'monitoring_only':
        return 'Not used (monitoring only)'
    mode = v.get('controller_auth_mode')
    if mode == 'ssh_key':
        return 'SSH key: ' + v.get('controller_key_name', 'shared controller key')
    if mode == 'shared_password':
        return 'Password: shared Vault default'
    if mode == 'custom_password':
        return 'Password: encrypted server override'
    if v.get('controller_key_id'):
        return 'Existing per-server SSH key'
    return 'Existing / inherited'


def host_details(data, name):
    v = data['hosts'][name]
    return [('Server', name), ('Address', v.get('ansible_host', name)), ('SSH port', v.get('ansible_port', 22)),
            ('SSH user', 'Not used' if v.get('server_management') == 'monitoring_only' else v.get('ansible_user', 'inherited / default')),
            ('Authentication', auth_label(v)),
            ('Trust', trust_label(v)), ('Server ID', v.get('server_id', 'not assigned')),
            *[(label, v.get(key, 'not set')) for label, key in FIELDS],
            ('Direct groups', ', '.join(direct_groups(data, name)) or 'none')]


def matching_hosts(data, term=''):
    return [name for name in sorted(data['hosts']) if term.casefold() in
            (' '.join(safe(value) for _, value in host_details(data, name)) + ' ' +
             ' '.join(functional_groups(data, name))).casefold()]


def functional_groups(data, name):
    """Include parent memberships because they also target hosts in playbooks."""
    members = set(direct_groups(data, name))
    while True:
        parents = {g for g, spec in data['groups'].items()
                   if members.intersection(spec['children'])}
        if parents <= members:
            return sorted(g for g in members if not g.startswith('meta_'))
        members.update(parents)


def host_table(ui, data, names):
    headers = ('#', 'Server', 'Address', 'Port', 'Provider', 'CC', 'Kind',
               'Deployment', 'Performance', 'Maintenance', 'Groups', 'Hardware',
               'Environment', 'Location', 'Pool', 'Trust')
    rows = []
    for i, name in enumerate(names, 1):
        v = data['hosts'][name]

        def metadata(key):
            return v.get(key) or '—'

        rows.append((i, name, v.get('ansible_host', name), v.get('ansible_port', 22),
                     metadata('server_provider'), metadata('server_country'), metadata('server_kind'),
                     metadata('deployment_profile'), metadata('performance_profile'),
                     metadata('server_maintenance_group'), ', '.join(functional_groups(data, name)) or '—',
                     metadata('server_hardware'), metadata('server_environment'), metadata('server_location'),
                     metadata('server_pool'), trust_label(v)))

    width = ui.table_width
    if not rows or table_size(column_widths(headers, rows)) <= width:
        ui.table(headers, rows, width=width)
        return

    # A narrow screen must not silently hide the most useful metadata. Keep
    # address and port in separate compact columns and show remaining values
    # beneath the same server number; the table stacks only if even that is
    # too wide. No value is elided or truncated, including IPv6 addresses.
    core = (0, 1, 2, 3, 4, 5, 6, 15)
    metadata_lines = ((7, 8, 9), (10,), (11, 12, 13, 14))
    notes = [[' | '.join(f'{headers[i]}: {safe(row[i])}' for i in line)
              for line in metadata_lines] for row in rows]
    ui.table(tuple(headers[i] for i in core),
             [tuple(row[i] for i in core) for row in rows], width=width, row_notes=notes)


def select_host(ui, data, *, multiple=False):
    names = matching_hosts(data)
    host_table(ui, data, names)
    if not names:
        ui.note('No servers to select.', 'yellow')
        return None
    while True:
        answer = input('Server numbers or names, comma separated (0 = back): ' if multiple
                       else 'Server number or name (0 = back): ').strip()
        if answer == '0':
            return None
        selected = []
        for token in answer.split(',') if multiple else [answer]:
            token = token.strip()
            if token not in names and token.isascii() and token.isdigit() and len(token) < 10:
                number = int(token)
                if 1 <= number <= len(names):
                    token = names[number - 1]
            selected.append(token)
        if all(token in names for token in selected):
            return list(dict.fromkeys(selected)) if multiple else selected[0]
        ui.note('Unknown server selection. Choose a displayed number or name (0 = back).', 'red')



def show_profiles(ui, profiles):
    for kind in ('provider', 'deployment', 'performance', 'maintenance', 'environment'):
        ui.heading(kind.capitalize() + ' profiles')
        values = profiles[kind]
        if kind in ('performance', 'maintenance', 'environment'):
            for value in values:
                print('  ' + safe(value))
        else:
            for name, members in sorted(values.items()):
                ui.note(f'  {name}: {", ".join(members) or "none"}', 'white')
        print()


def show_groups(ui, data):
    rows = [(name, len(spec['hosts']), ', '.join(spec['children']) or '—',
             ', '.join(spec['hosts']) or '—') for name, spec in sorted(data['groups'].items())]
    monitors = sorted(n for n,v in data['hosts'].items() if v.get('server_management') == 'monitoring_only')
    if monitors or 'monitoring' not in data['groups']:
        rows.append(('monitoring (catalog only)', len(monitors), '—', ', '.join(monitors) or '—'))
    ui.table(('Group', 'Direct hosts', 'Child groups', 'Members'), rows)


def pick_profile(ui, label, choices, default):
    names = list(choices)
    for i, name in enumerate(names, 1):
        extra = ', '.join(choices[name]) if isinstance(choices, dict) else ''
        print(ui.paint(f' [{i}] ', 'bold') + ui.paint(name or '(not set)', 'cyan') +
              (('  ' + ui.paint(extra, 'dim')) if extra else ''))
    while True:
        answer = input(f'{label} [{safe(default or "not set")}] (number or name): ').strip()
        if not answer and default in names:
            return None
        if answer in names:
            return answer
        if answer.isascii() and answer.isdigit() and len(answer) < 10 and 1 <= int(answer) <= len(names):
            return names[int(answer) - 1]
        ui.note(f'Invalid {label.lower()}. Choose a listed number or name.', 'red')



def pick_profiles(ui, choices, defaults):
    """Select one of each profile type using unique numbers in a single view."""
    entries = {}
    position = 1
    default_numbers = []
    for kind in ('deployment', 'performance', 'maintenance'):
        ui.heading(kind.capitalize() + ' profiles')
        values = choices[kind]
        for name in values:
            extra = ', '.join(values[name]) if isinstance(values, dict) else ''
            marked = name == defaults[kind]
            print(ui.paint(f' [{position}] ', 'bold') + ui.paint(name or '(not assigned)', 'green' if marked else 'cyan') +
                  (ui.paint('  ' + extra, 'dim') if extra else '') + (ui.paint('  (default)', 'dim') if marked else ''))
            entries[str(position)] = (kind, name)
            if marked:
                default_numbers.append(str(position))
            position += 1
    while True:
        answer = input('Select profiles, comma-separated [' + ','.join(default_numbers) + ']: ').strip()
        if not answer:
            return dict(defaults)
        tokens = [part.strip() for part in answer.split(',')]
        if any(token not in entries for token in tokens):
            ui.note('Invalid profile number. Choose one displayed number per category.', 'red')
            continue
        selected = {}
        conflict = False
        for token in tokens:
            kind, name = entries[token]
            if kind in selected:
                conflict = True
                break
            selected[kind] = name
        if conflict:
            ui.note('Choose at most one profile from each category; omitted categories keep their defaults.', 'red')
            continue
        return {**defaults, **selected}


def help_page(ui, directory, vault_file):
    command = ('python3 scripts/inventory_manager.py --inventory-dir ' + shlex.quote(str(directory)) +
               ' --vault-password-file ' + shlex.quote(str(vault_file)))
    ui.heading('First-time migration')
    ui.note('1. Import classic INI (or use your existing staged YAML). 2. Review servers and groups. '
            '3. Select monitoring alone in Add/Edit server for monitoring-only; manual verification is optional. 4. Validate and activate explicitly.', 'white')
    ui.heading('Commands from the repository root')
    for example in (command + ' menu', command + ' validate', command + ' path',
                    'export ANSIBLE_INVENTORY="$(' + command + ' path)"',
                    'ansible-inventory --graph'):
        # Shell wraps naturally; avoid introducing literal newlines into commands.
        print(ui.paint(example, 'green'))
    ui.heading('Safety')
    ui.note('This manager operates on local inventory only; it never connects to managed servers. '
            'Activation changes the selection marker, not your shell environment. Use the export command '
            'in the correct inventory context before running playbooks. Classic is still supported. '
            'Credentials stay in Vault; no provider servers are deleted. Monitoring-only records are not Ansible hosts; '
            'run playbooks/operations/monitoring-targets.yml to update Prometheus targets on the controller.', 'white')
    ui.note('Full guide: docs/infrastructure-foundation.md')
