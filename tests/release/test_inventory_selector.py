"""Persistent default selection tests using only synthetic local inventory."""
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
import inventory_manager as im
import controller_inventory_backup as bundle
import controller_manager as local
import inventory_ui as ui


class SelectorTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.directory = self.root / 'inventory'
        self.directory.mkdir()
        shutil.copy(ROOT / 'ansible.cfg', self.root / 'ansible.cfg')
        for name in ('hosts.example.ini', 'controller_inventory.yml'):
            shutil.copy(ROOT / 'inventory' / name, self.directory / ('hosts.ini' if name.endswith('.ini') else name))
        (self.directory / 'group_vars').mkdir()
        shutil.copy(ROOT / 'inventory/group_vars/ssh_ubuntu.yml', self.directory / 'group_vars/ssh_ubuntu.yml')
        self.m = im.Manager(self.directory, self.root / 'unused-vault-pass')
        self.env = {k: v for k, v in os.environ.items() if not k.startswith('ANSIBLE_')}
        self.env.update(ANSIBLE_CONFIG=str(self.root / 'ansible.cfg'),
                        ANSIBLE_INVENTORY_PLUGINS=str(ROOT / 'inventory_plugins'),
                        HOME=str(self.root))
        self.terminal = ui.Terminal()

    def cli(self, *args, executable='ansible-inventory', ok=True, env=None):
        completed = subprocess.run([executable, *args], env=env or self.env, cwd=self.root,
                                   text=True, capture_output=True, timeout=90)
        if ok:
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        else:
            self.assertNotEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        return completed

    def inventory(self, *args, env=None):
        return json.loads(self.cli(*args, '--list', env=env).stdout)

    def toggle(self, answer='y'):
        with mock.patch('builtins.input', return_value=answer), redirect_stdout(io.StringIO()):
            with im.inventory_lock(self.directory):
                self.m.run_action('default_selector', self.terminal)

    def activate(self):
        self.m.import_ini()
        data = self.m.load()
        self.m.set_monitoring_only(data, 'node-04')
        data['hosts']['node-01']['server_provider'] = 'hetzner'
        self.m.commit(data, im.digest(self.m.managed.read_bytes()))
        with mock.patch('builtins.input', return_value='y'), redirect_stdout(io.StringIO()):
            self.m.activate_managed(self.terminal)

    def test_native_selection_opt_in_lifecycle_and_overrides(self):
        classic = self.inventory('-i', str(self.m.legacy))
        self.assertEqual(self.inventory(), classic)
        self.activate()
        self.assertEqual(self.inventory(), classic)  # opt-in remains explicit
        self.toggle('')
        self.assertFalse(self.m.selector.exists())
        self.toggle()
        self.assertEqual(self.m.selector.stat().st_mode & 0o777, 0o600)
        managed = self.inventory('-i', str(self.m.managed))
        self.assertEqual(self.inventory(), managed)
        self.assertIn('meta_provider_hetzner', managed)
        self.assertNotIn('node-04', managed['_meta']['hostvars'])
        self.assertIn('node-04', classic['_meta']['hostvars'])
        # Explicit -i and the usual environment override remain native Ansible.
        self.assertEqual(self.inventory('-i', str(self.m.legacy)), classic)
        self.assertEqual(self.inventory(env={**self.env, 'ANSIBLE_INVENTORY': str(self.m.legacy)}), classic)
        self.assertIn('localhost', self.cli('-i', 'localhost,', '--graph').stdout)
        # A normal playbook invocation targets only the managed execution hosts.
        playbook = self.root / 'preview.yml'
        playbook.write_text('- hosts: all\n  gather_facts: false\n  tasks: []\n')
        output = self.cli(str(playbook), '--list-hosts', executable='ansible-playbook').stdout
        self.assertIn('node-01', output)
        self.assertNotIn('node-04', output)
        # Switching the manager's selection takes effect in another process.
        with mock.patch('builtins.input', return_value='y'), redirect_stdout(io.StringIO()):
            self.m.run_action('10', self.terminal)
        self.assertEqual(self.inventory(), classic)
        with mock.patch('builtins.input', return_value='y'), redirect_stdout(io.StringIO()):
            self.m.activate_managed(self.terminal)
        self.assertEqual(self.inventory(), managed)
        self.toggle()
        self.assertFalse(self.m.selector.exists())
        self.assertEqual(self.inventory(), classic)

    def test_vault_credentials_and_custom_validation_path(self):
        # No production credentials: create a disposable encrypted fixture.
        vault = self.m.vault_file
        local.atomic_bytes(vault, b'fixture-vault-pass\n', 0o600)
        variables = self.directory / 'group_vars/all'
        variables.mkdir()
        secret = variables / 'fixture.yml'
        secret.write_text('fixture_encrypted_value: fixture-only\n')
        self.cli('encrypt', '--vault-password-file', str(vault), str(secret), executable='ansible-vault')
        self.activate()
        self.toggle()
        argv = ('--vault-password-file', str(vault))
        self.assertEqual(self.inventory(*argv), self.inventory('-i', str(self.m.managed), *argv))
        vault.unlink()
        self.cli('--graph', ok=False)

    def test_invalid_managed_state_stops_an_ordinary_command(self):
        self.activate()
        self.toggle()
        old = self.m.managed.read_bytes()
        local.atomic_bytes(self.m.managed, b'not valid: [', 0o600)
        result = self.cli('--graph', ok=False)
        self.assertIn('Controller inventory selection failed', result.stderr)
        self.assertNotIn('node-04', result.stdout)
        # Explicit local/recovery/Classic invocations still work.
        self.assertIn('node-04', self.cli('-i', str(self.m.legacy), '--graph').stdout)
        local.atomic_bytes(self.m.managed, old, 0o600)
        local.atomic_bytes(self.m.active, b'invalid\n', 0o600)
        self.cli('--graph', ok=False)
        self.m.active.unlink()
        local.atomic_bytes(self.m.selector, b'{}\n', 0o600)
        self.cli('--graph', ok=False)

    def test_classic_symlink_and_fresh_checkout(self):
        source = self.root / 'classic.ini'
        self.m.legacy.rename(source)
        self.m.legacy.symlink_to(source)
        self.assertIn('node-01', self.cli('--graph').stdout)
        self.toggle()
        self.assertIn('node-01', self.cli('--graph').stdout)
        self.m.legacy.unlink()
        self.cli('--graph', ok=False)
        self.toggle()
        self.assertNotIn('node-01', self.cli('--graph').stdout)

    def test_selector_is_an_allowed_private_backup_entry(self):
        self.toggle()
        name = 'inventory/.manager/default-selector.json'
        paths = mock.Mock(repository=self.root)
        self.assertIn(name, bundle.collect(paths))
        self.assertEqual(bundle.read_extra(paths, name), self.m.selector.read_bytes())
        bundle.validate_stage(paths, {name})
        local.atomic_bytes(self.m.selector, b'{}\n', 0o600)
        with self.assertRaises(local.BackupError):
            bundle.validate_stage(paths, {name})

    def test_toggle_is_discoverable_in_existing_menu(self):
        output = io.StringIO()
        with mock.patch('builtins.input', side_effect=['5', '3', 'y', '0', '0']), \
             mock.patch.object(ui.Terminal, 'interactive', new=False), redirect_stdout(output):
            self.m.menu()
        self.assertIn('Automatic Inventory Selection', output.getvalue())
        self.assertTrue(self.m.selector.exists())


if __name__ == '__main__':
    unittest.main()
