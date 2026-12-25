"""Synthetic tests for the Audit, inventory trust and v3 backup contracts."""
import copy
from contextlib import redirect_stdout
import io
import os
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
import controller_manager as old
import controller_inventory_backup as bundle
import inventory_manager as im
import inventory_ui as ui

spec = importlib.util.spec_from_file_location('linux_audit', ROOT / 'roles/infrastructure_audit/library/linux_audit.py')
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class AuditTests(unittest.TestCase):
    def test_counter_reset_and_missing_are_unknown(self):
        self.assertIsNone(audit.delta(200, 1))
        self.assertIsNone(audit.delta(None, 1))
        self.assertEqual(audit.delta(18, 18), 0)
        self.assertEqual(audit.rate(10, 20, 2, 8), 40)
        self.assertIsNone(audit.cpu_usage([1]*8, [0]*8))
        result = audit.cpu_usage([10]*8, [20,10,10,20,10,10,20,10])
        self.assertAlmostEqual(result['busy_pct'], 66.67)
        self.assertAlmostEqual(result['softirq_pct'], 33.33)

    def test_real_read_only_local_sample_contains_no_env_or_config(self):
        with mock.patch.object(audit, 'collector_coverage', return_value=None):
            value = audit.collect(0.01)
        self.assertIn(value['status'], ('OK', 'WARNING', 'CRITICAL', 'UNKNOWN'))
        self.assertIn('cpu', value)
        self.assertIsNone(value['local_exporter_coverage'])
        self.assertNotIn('environment', value)
        json.dumps(value, allow_nan=False)


class InventoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.directory = self.root / 'inventory'
        self.directory.mkdir()
        shutil.copy(ROOT / 'inventory/hosts.example.ini', self.directory / 'hosts.ini')
        (self.directory / 'group_vars').mkdir()
        shutil.copy(ROOT / 'inventory/group_vars/ssh_ubuntu.yml', self.directory / 'group_vars/ssh_ubuntu.yml')
        self.manager = im.Manager(self.directory)
        self.manager.import_ini()
        self.candidate = self.manager.load()

    def test_import_preserves_users_groups_and_legacy_source(self):
        data = self.candidate
        self.assertEqual(len(data['hosts']), 4)
        self.assertEqual(data['groups']['common']['children'], ['pasarguard_nodes'])
        self.assertEqual(self.manager.active_path(), self.manager.legacy)
        self.assertEqual(im.effective_inventory(self.manager.managed)['_meta']['hostvars']['node-02']['ansible_user'], 'ubuntu')
        self.assertEqual(self.manager.managed.stat().st_mode & 0o777, 0o600)
        self.assertEqual(len({h['server_id'] for h in data['hosts'].values()}), 4)

    def test_stable_id_and_metadata_group_regeneration(self):
        data = self.candidate
        v = data['hosts']['node-01']
        sid = v['server_id']
        v['server_provider'] = 'hetzner'
        v['server_country'] = 'DE'
        before = im.digest(self.manager.managed.read_bytes())
        self.manager.commit(data, before)
        result = self.manager.load()
        self.assertEqual(result['hosts']['node-01']['server_id'], sid)
        self.assertEqual(result['groups']['meta_provider_hetzner']['hosts'], ['node-01'])
        with self.assertRaisesRegex(old.BackupError, 'revision'):
            self.manager.commit(data, 'stale')
        self.manager.legacy.write_text('[all]\nchanged\n')
        with self.assertRaisesRegex(old.BackupError, 'Legacy INI changed'):
            self.manager.load()

    def test_reject_inline_password_duplicate_endpoint_and_cycles(self):
        for edit in (lambda d: d['hosts']['node-01'].update(ansible_ssh_pass='fixture-not-a-real-password'),
                     lambda d: d['hosts']['node-01'].update(ansible_host=d['hosts']['node-02']['ansible_host']),
                     lambda d: d['groups']['pasarguard_nodes']['children'].append('common')):
            data = copy.deepcopy(self.candidate)
            edit(data)
            with self.assertRaises(old.BackupError):
                im.validate(data)

    def test_trust_rejects_mismatch_and_keeps_unrelated_known_hosts(self):
        key = self.root / 'fixture-key'
        subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',str(key)], check=True)
        public = ' '.join(key.with_suffix('.pub').read_text().split()[:2])
        fp = im.fingerprint(public)
        data = self.candidate
        old_pins = self.manager.known.read_bytes()
        with mock.patch('builtins.input', side_effect=[public, 'SHA256:incorrect']):
            with self.assertRaises(old.BackupError):
                self.manager.pin(data, 'node-01')
        self.assertEqual(self.manager.known.read_bytes(), old_pins)
        with mock.patch('builtins.input', side_effect=[public, fp]):
            self.manager.pin(data, 'node-01')
        self.manager.commit(data, im.digest(self.manager.managed.read_bytes()))
        self.assertIn('192.0.2.10 ssh-ed25519 ', self.manager.known.read_text())
        self.assertTrue(self.manager.load()['hosts']['node-01']['ansible_host_key_checking'])
        old.atomic_bytes(self.manager.active, b'managed\n', 0o600)
        with self.assertRaisesRegex(old.BackupError, 'verified pins'):
            self.manager.active_path()

    def test_encrypted_credentials_no_plaintext_in_inventory(self):
        password_file = self.root / 'vault-pass'
        old.atomic_bytes(password_file, b'fixture-vault-pass\n', 0o600)
        self.manager.vault_file = password_file
        with mock.patch.object(im.getpass, 'getpass', side_effect=['fixture-ssh', 'fixture-sudo']), \
             mock.patch('builtins.input', return_value='YES'):
            self.manager.credential(self.candidate, 'node-01')
        encrypted = self.manager.credentials.read_bytes()
        self.assertTrue(encrypted.startswith(b'$ANSIBLE_VAULT;'))
        self.assertNotIn(b'fixture-ssh', encrypted)
        self.assertNotIn(b'fixture-ssh', self.manager.managed.read_bytes())
        value = subprocess.check_output(['ansible-vault','view','--vault-password-file',str(password_file),str(self.manager.credentials)])
        self.assertIn(b'fixture-ssh', value)

    def test_menu_navigation_search_details_and_safe_exit(self):
        before = self.manager.managed.read_bytes()
        out = io.StringIO()
        with mock.patch('builtins.input', side_effect=['1', '/', 'node-02', '1', '0',
                                                        '3', '1', '0', '6', '0']), \
             mock.patch.object(ui.Terminal, 'interactive', new=False), redirect_stdout(out):
            self.manager.menu()
        value = out.getvalue()
        for label in ('Ansible Inventory Manager', ui.project_version(ROOT), 'Ansible core',
                      'Staged; not selected', '1 of 4 servers', 'Server details',
                      'Direct groups', 'Browse groups', 'Help & commands',
                      str(self.directory)):
            self.assertIn(label, value)
        self.assertNotIn('\x1b[', value)
        self.assertEqual(self.manager.managed.read_bytes(), before)
        self.assertFalse(self.manager.active.exists())

    def test_menu_numbered_hosts_and_cancelled_change(self):
        before = self.manager.managed.read_bytes()
        # Manage servers -> Rename -> choose first host -> decline commit -> back.
        with mock.patch('builtins.input', side_effect=['2', '3', '1', 'new-node', 'NO', '0', '0']), \
             mock.patch.object(ui.Terminal, 'interactive', new=False), redirect_stdout(io.StringIO()):
            self.manager.menu()
        self.assertEqual(self.manager.managed.read_bytes(), before)
        # Now explicitly commit the rename; ID and address are preserved.
        with mock.patch('builtins.input', side_effect=['2', '3', '1', 'new-node', 'YES', '0', '0']), \
             mock.patch.object(ui.Terminal, 'interactive', new=False), redirect_stdout(io.StringIO()):
            self.manager.menu()
        result = self.manager.load()
        self.assertNotIn('node-01', result['hosts'])
        self.assertEqual(result['hosts']['new-node']['server_id'], self.candidate['hosts']['node-01']['server_id'])
        self.assertEqual(result['hosts']['new-node']['ansible_host'], self.candidate['hosts']['node-01']['ansible_host'])

    def test_menu_activation_error_is_visible_and_back_works(self):
        out = io.StringIO()
        with mock.patch('builtins.input', side_effect=['5', '4', '0', '0']), \
             mock.patch.object(ui.Terminal, 'interactive', new=False), redirect_stdout(out):
            self.manager.menu()
        self.assertIn('Pin every host before activation', out.getvalue())
        self.assertFalse(self.manager.active.exists())

    def test_menu_status_detects_legacy_drift_without_mutation(self):
        self.manager.legacy.write_text('[all]\nchanged\n')
        before = self.manager.managed.read_bytes()
        status = dict(self.manager.menu_status())
        self.assertIn('Needs review', status['Inventory status'])
        self.assertEqual(self.manager.managed.read_bytes(), before)

    def test_terminal_width_color_and_allowlisted_metadata(self):
        data = copy.deepcopy(self.candidate)
        v = data['hosts']['node-01']
        v.update(ansible_password='fixture-hidden-password', controller_host_key='fixture-hidden-key',
                 controller_login_private_key='fixture-hidden-path', server_location='Frankfurt\x1b[2J')
        self.assertEqual(ui.matching_hosts(data, 'fixture-hidden'), [])
        self.assertEqual(ui.matching_hosts(data, 'Frankfurt'), ['node-01'])
        out = io.StringIO()
        with mock.patch.object(ui.Terminal, 'width', new=38), \
             mock.patch.object(ui.Terminal, 'interactive', new=False), redirect_stdout(out):
            terminal = ui.Terminal()
            ui.host_table(terminal, data, ['node-01'])
            terminal.panel(ui.host_details(data, 'node-01'))
        value = out.getvalue()
        self.assertIn('192.0.2.10', value)
        self.assertNotIn('fixture-hidden', value)
        self.assertNotIn('\x1b', value)
        self.assertTrue(all(len(line) <= 38 for line in value.splitlines()))
        with mock.patch.object(ui.Terminal, 'interactive', new=True), \
             mock.patch.dict(os.environ, {'TERM': 'xterm'}, clear=True):
            terminal = ui.Terminal()
            self.assertIn('\x1b[', terminal.paint('hello', 'cyan'))
            with mock.patch.dict(os.environ, {'NO_COLOR': '1'}):
                self.assertEqual(terminal.paint('hello', 'cyan'), 'hello')
            with mock.patch.dict(os.environ, {'TERM': 'dumb'}):
                self.assertFalse(terminal.screen_enabled)

    def test_backup_manifest_optional_allowlist(self):
        paths = old.Paths(repository=self.root)
        names = bundle.collect(paths)
        self.assertTrue(bundle.BASE <= names)
        self.assertFalse(any(n.endswith('/lock') for n in names))
        self.assertFalse(bundle.allowed('inventory/group_vars/all/../../private'))
        self.assertFalse(bundle.allowed('inventory/.manager/keys/not-an-id'))
        with self.assertRaises(old.BackupError):
            bundle.check_names({'inventory/hosts.managed.yml'})
        (self.directory / 'host_vars').mkdir()
        (self.directory / 'host_vars/node-01.yml').symlink_to(self.manager.legacy)
        with self.assertRaisesRegex(old.BackupError, 'Symlink'):
            bundle.collect(paths)


if __name__ == '__main__':
    unittest.main()
