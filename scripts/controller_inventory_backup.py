"""Version-3 optional inventory state for encrypted controller archives."""
from pathlib import Path, PurePosixPath
import os
import re

import controller_manager as old
import inventory_manager as manager

FIXED = {'inventory/hosts.managed.yml', 'inventory/.manager/source.sha256', 'inventory/.manager/known_hosts',
         'inventory/.manager/active', 'inventory/.manager/default-selector.json', 'inventory/.manager/profiles.yml',
         'inventory/group_vars/all/host_credentials.yml'}
BASE = {'inventory/hosts.managed.yml', 'inventory/.manager/source.sha256', 'inventory/.manager/known_hosts'}
PUBLIC = {'inventory/group_vars/all/vars.yml', 'inventory/group_vars/all/vault.yml.example',
          'inventory/group_vars/ssh_ubuntu.yml', 'inventory/group_vars/all/vault.yml'}


def allowed(name):
    p = PurePosixPath(name)
    if str(p) != name or p.is_absolute() or '..' in p.parts or name in PUBLIC:
        return False
    if name in FIXED:
        return True
    if re.fullmatch(r'inventory/\.manager/named_keys/[a-z][a-z0-9_-]{0,62}', name):
        return True
    if re.fullmatch(r'inventory/\.manager/(?:keys|auto_known_hosts)/[0-9a-f]{32}', name) or re.fullmatch(r'inventory/\.manager/retired/[0-9a-f]{32}/host_vars(?:\.(?:yml|yaml|json)|/[A-Za-z0-9_][A-Za-z0-9_.-]*)?', name):
        return True
    return bool(re.fullmatch(r'inventory/(?:host_vars|group_vars)/[A-Za-z0-9_][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.-]*)?', name))


def path_for(paths, name):
    if not allowed(name):
        raise old.BackupError('Unsupported inventory archive path.')
    path = paths.repository / name
    for p in (path, *path.parents):
        if p == paths.repository:
            break
        if p.is_symlink():
            raise old.BackupError('Symlink in inventory archive path.')
    return path


def collect(paths):
    root = paths.repository
    candidates = {name for name in FIXED if (root / name).exists() or (root / name).is_symlink()}
    for sub in ('inventory/host_vars', 'inventory/group_vars', 'inventory/.manager/keys', 'inventory/.manager/auto_known_hosts', 'inventory/.manager/named_keys', 'inventory/.manager/retired'):
        directory = root / sub
        if directory.is_symlink():
            raise old.BackupError('Symlinked inventory directory.')
        if directory.exists():
            for path in directory.rglob('*'):
                if path.is_symlink():
                    raise old.BackupError('Symlink in inventory directory.')
                if path.is_file():
                    name = path.relative_to(root).as_posix()
                    if name not in PUBLIC:
                        if not allowed(name):
                            raise old.BackupError('Unsupported inventory override filename.')
                        candidates.add(name)
    check_names(candidates)
    return candidates


def check_names(names):
    if len(names) > 1024 or any(not allowed(n) for n in names):
        raise old.BackupError('Invalid optional inventory archive entries.')
    if (names & BASE or 'inventory/.manager/active' in names or any('/.manager/keys/' in n or '/.manager/auto_known_hosts/' in n for n in names)) and not BASE <= names:
        raise old.BackupError('Incomplete managed inventory archive.')


def read_extra(paths, name):
    path = path_for(paths, name)
    old.require_regular(path)
    if path.stat().st_uid != os.geteuid():
        raise old.BackupError('Inventory file is not owned by the operator.')
    if name in FIXED or '/.manager/keys/' in name or '/.manager/named_keys/' in name or '/.manager/auto_known_hosts/' in name:
        return manager.private_read(path)
    return path.read_bytes()


def validate_stage(stage, extras):
    if 'inventory/.manager/default-selector.json' in extras:
        manager.Manager(stage.repository / 'inventory').default_selection()
    if BASE <= extras:
        import sys
        # Execute with the same pinned Ansible environment as the CLI. This
        # also works when the backup service itself uses system Python.
        command = [sys.executable, str(Path(__file__).with_name('inventory_manager.py')),
                   '--inventory-dir', str(stage.repository / 'inventory'),
                   '--vault-password-file', str(stage.target('credentials/vault_pass')), 'validate']
        old.run_checked(command)
    for name in extras:
        if '/.manager/keys/' in name or '/.manager/named_keys/' in name:
            key_file = path_for(stage, name)
            manager.private_read(key_file)
            old.run_checked(['ssh-keygen', '-y', '-P', '', '-f', str(key_file)])
    if 'inventory/group_vars/all/host_credentials.yml' in extras:
        path = path_for(stage, 'inventory/group_vars/all/host_credentials.yml')
        if not path.read_bytes().startswith(b'$ANSIBLE_VAULT;'):
            raise old.BackupError('Per-host credentials are not encrypted.')
        old.run_vault(stage, old.executable('ansible-vault'), 'view', str(path))
