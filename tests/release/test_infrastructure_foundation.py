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

    def vault_fixture(self):
        password_file = self.root / 'vault-pass'
        old.atomic_bytes(password_file, b'fixture-vault-pass\n', 0o600)
        self.manager.vault_file = password_file
        return password_file

    def change_auth(self, answers, passwords=()):
        with mock.patch('builtins.input', side_effect=answers), \
             mock.patch.object(im.getpass, 'getpass', side_effect=passwords), redirect_stdout(io.StringIO()):
            self.manager.run_action('8', ui.Terminal())

    def read_credentials(self):
        return im.yaml.safe_load(subprocess.check_output(
            ['ansible-vault', 'view', '--vault-password-file', str(self.manager.vault_file),
             str(self.manager.credentials)]))['vault_host_credentials']

    def test_encrypted_credentials_no_plaintext_in_inventory(self):
        self.vault_fixture()
        self.change_auth(['node-01', '1', '2', 'YES'], ['fixture-ssh', 'fixture-sudo'])
        encrypted = self.manager.credentials.read_bytes()
        self.assertTrue(encrypted.startswith(b'$ANSIBLE_VAULT;'))
        self.assertNotIn(b'fixture-ssh', encrypted)
        self.assertNotIn(b'fixture-ssh', self.manager.managed.read_bytes())
        host = self.manager.load()['hosts']['node-01']
        self.assertEqual(host['controller_auth_mode'], 'custom_password')
        self.assertEqual(self.read_credentials()[host['server_id']],
                         {'password': 'fixture-ssh', 'become_password': 'fixture-sudo'})
        self.change_auth(['node-01', '1', '', 'YES'], [''])
        self.assertEqual(self.manager.load()['hosts']['node-01']['controller_auth_mode'], 'shared_password')
        self.assertNotIn(host['server_id'], self.read_credentials())

    def test_credential_rollback_and_cancel(self):
        self.vault_fixture()
        before = self.manager.managed.read_bytes()
        self.change_auth(['node-01', '1', '', 'NO'], ['fixture-ssh'])
        self.assertFalse(self.manager.credentials.exists())
        with mock.patch.object(self.manager, 'commit', side_effect=old.BackupError('Injected failure')):
            with self.assertRaisesRegex(old.BackupError, 'Injected failure'):
                self.change_auth(['node-01', '1', '', 'YES'], ['fixture-ssh'])
        self.assertFalse(self.manager.credentials.exists())
        self.assertEqual(before, self.manager.managed.read_bytes())
        self.change_auth(['node-01', '1', '', 'YES'], ['fixture-ssh'])
        encrypted = self.manager.credentials.read_bytes()
        before = self.manager.managed.read_bytes()
        with mock.patch.object(self.manager, 'commit', side_effect=old.BackupError('Injected failure')):
            with self.assertRaisesRegex(old.BackupError, 'Injected failure'):
                self.change_auth(['node-01', '1', '', 'YES'], ['other-fixture'])
        self.assertEqual(encrypted, self.manager.credentials.read_bytes())
        self.assertEqual(before, self.manager.managed.read_bytes())

    def test_named_keys_reused_and_validated_in_backup(self):
        self.vault_fixture()
        key = self.root / 'fixture-key'
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)], check=True)
        with mock.patch('builtins.input', side_effect=['Amazon', str(key), 'NO']), redirect_stdout(io.StringIO()):
            self.manager.run_action('named_keys', ui.Terminal())
        self.assertEqual(self.manager.named_keys(), [])
        with mock.patch('builtins.input', side_effect=['Amazon', str(key), 'YES']), redirect_stdout(io.StringIO()):
            self.manager.run_action('named_keys', ui.Terminal())
        self.assertEqual(self.manager.named_keys(), ['amazon'])
        saved = self.manager.keyring / 'amazon'
        self.assertEqual(saved.read_bytes(), key.read_bytes())
        self.assertEqual(saved.stat().st_mode & 0o777, 0o600)
        self.assertEqual(saved.parent.stat().st_mode & 0o777, 0o700)
        self.change_auth(['node-01', '2', '99', '2', '3', 'YES'])
        self.change_auth(['node-02', '2', 'amazon', '3', 'YES'])
        data = self.manager.load()
        for name in ('node-01', 'node-02'):
            v = data['hosts'][name]
            self.assertEqual(v['controller_key_name'], 'amazon')
            self.assertEqual(v['controller_auth_mode'], 'ssh_key')
            self.assertEqual(v['ansible_ssh_private_key_file'], im.NAMED_KEY_PREFIX + 'amazon')
            self.assertEqual(self.read_credentials()[v['server_id']]['password'], '')
            self.assertNotIn('controller_host_key', v)
        paths = old.Paths(repository=self.root)
        relative = 'inventory/.manager/named_keys/amazon'
        self.assertIn(relative, bundle.collect(paths))
        self.assertEqual(bundle.read_extra(paths, relative), key.read_bytes())
        self.assertFalse(bundle.allowed('inventory/.manager/named_keys/../amazon'))
        self.assertFalse(bundle.allowed('inventory/.manager/named_keys/Amazon'))
        self.change_auth(['node-01', '1', '', 'YES'], [''])
        self.assertNotIn('controller_key_name', self.manager.load()['hosts']['node-01'])
        self.assertEqual(self.manager.load()['hosts']['node-02']['controller_key_name'], 'amazon')
        saved.unlink()
        with self.assertRaisesRegex(old.BackupError, 'named SSH key is missing'):
            self.manager.load()

    def test_add_using_named_key_and_edit_preserves_auth(self):
        self.vault_fixture()
        key = self.root / 'fixture-key'
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)], check=True)
        with mock.patch('builtins.input', side_effect=['ovh', str(key), 'YES']), redirect_stdout(io.StringIO()):
            self.manager.run_action('named_keys', ui.Terminal())
        # New server with an OVH login key, preset deployment/profiles, no manual
        # secrets, default functional memberships, optional metadata skipped.
        answers = ['new-server', '192.0.2.99', '', '3', 'ubuntu', '2', '2', '3',
                   'DE', 'Frankfurt', 'VPS', '2', '3,11,16', '', '', 'YES']
        with mock.patch('builtins.input', side_effect=answers), \
             mock.patch.object(im.getpass, 'getpass', side_effect=AssertionError('Unexpected password prompt')), \
             redirect_stdout(io.StringIO()):
            self.manager.run_action('3', ui.Terminal())
        data = self.manager.load()
        v = data['hosts']['new-server']
        self.assertEqual(v['controller_key_name'], 'ovh')
        self.assertEqual([g for g in im.memberships(data, 'new-server') if not g.startswith(im.AUTO_PREFIX)], ['abuse_protected', 'common', 'pasarguard_nodes'])
        self.assertEqual(v['performance_profile'], 'tcp_endpoint')
        self.assertEqual(v['server_maintenance_group'], 'batch_1')
        encrypted = self.manager.credentials.read_bytes()
        answers = ['new-server', '', '', '', '', '', '', '', '', '', '', '', '', 'YES']
        with mock.patch('builtins.input', side_effect=answers), \
             mock.patch.object(im.getpass, 'getpass', side_effect=AssertionError('Unexpected password prompt')), \
             redirect_stdout(io.StringIO()):
            self.manager.run_action('4', ui.Terminal())
        self.assertEqual(encrypted, self.manager.credentials.read_bytes())
        self.assertEqual(self.manager.load()['hosts']['new-server']['controller_key_name'], 'ovh')

    def test_named_key_effective_override_rejected(self):
        self.vault_fixture()
        key = self.root / 'fixture-key'
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)], check=True)
        with mock.patch('builtins.input', side_effect=['ovh', str(key), 'YES']), redirect_stdout(io.StringIO()):
            self.manager.run_action('named_keys', ui.Terminal())
        before = self.manager.managed.read_bytes()
        (self.directory / 'host_vars').mkdir()
        (self.directory / 'host_vars/node-01.yml').write_text('ansible_private_key_file: /fixture/wrong-key\n')
        with self.assertRaisesRegex(old.BackupError, 'overrides the selected named SSH key'):
            self.change_auth(['node-01', '2', '2', '', 'YES'])
        self.assertEqual(before, self.manager.managed.read_bytes())
        self.assertFalse(self.manager.credentials.exists())

    def test_profile_library_defaults_and_custom_override(self):
        self.assertIn('abuse_protected', self.manager.profiles()['deployment']['pasarguard_node'])
        self.assertNotIn('abuse_protected', self.manager.profiles()['deployment']['port_forward'])
        old.atomic_bytes(self.manager.custom, b'provider: {}\ndeployment: {}\nperformance: []\n', 0o600)
        self.assertIn('batch_1', self.manager.profiles()['maintenance'])
        before = self.manager.managed.read_bytes()
        with mock.patch('builtins.input', side_effect=['deployment', 'pasarguard_node', 'common,pasarguard_nodes', 'YES']), redirect_stdout(io.StringIO()):
            self.manager.run_action('11', ui.Terminal())
        self.assertEqual(self.manager.profiles()['deployment']['pasarguard_node'], ['common', 'pasarguard_nodes'])
        self.assertEqual(before, self.manager.managed.read_bytes())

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

    def test_add_retries_each_invalid_field_and_preserves_input(self):
        before = self.manager.managed.read_bytes()
        answers = [
            'NODE-01', 'common', 'lab-new',
            '999.999.999.999', 'http://example.test', '192.0.2.10',
            'abc', '65536', '', ':back', '192.0.2.99', '2222',
            '99', '2', 'root user', '',
            '99', '1', '',
            '+49', 'ZZ', 'de', 'Frankfurt\x1b[2J', 'Frankfurt',
            'VPS', '99', '5',
            '99', '3,4', '3,10,16',
            'meta_provider_aws', 'bad group', 'node-01', '2,3',
            'y', '8 cores', 'pool-1', 'YES',
        ]
        out = io.StringIO()
        with mock.patch('builtins.input', side_effect=answers) as prompts, \
             mock.patch.object(im.getpass, 'getpass', return_value=''), \
             mock.patch.object(ui.Terminal, 'interactive', new=False), redirect_stdout(out):
            self.manager.run_action('3', ui.Terminal())
        # Verify the same prompt is repeated immediately, not at form completion.
        asked = [call.args[0] for call in prompts.call_args_list]
        self.assertEqual(len(asked), len(answers))
        for first, last in ((0, 2), (3, 5), (6, 9), (12, 13), (14, 15),
                            (16, 17), (19, 21), (22, 23), (25, 26), (27, 29), (30, 33)):
            self.assertEqual(len(set(asked[first:last + 1])), 1, asked[first:last + 1])
        self.assertIn('Invalid country', out.getvalue())
        self.assertIn('SSH endpoint already belongs', out.getvalue())
        self.assertIn('SSH authentication', out.getvalue())
        self.assertNotEqual(self.manager.managed.read_bytes(), before)
        result = self.manager.load()
        host = result['hosts']['lab-new']
        self.assertEqual(host['ansible_host'], '192.0.2.99')
        self.assertEqual(host['ansible_port'], 2222)
        self.assertEqual(host['server_country'], 'DE')
        self.assertEqual(host['server_location'], 'Frankfurt')
        self.assertEqual(host['server_provider'], 'hetzner')
        self.assertEqual(host['deployment_profile'], 'pasarguard_node')
        self.assertEqual(host['performance_profile'], 'high_throughput')
        self.assertEqual(host['server_environment'], 'test')
        self.assertEqual(host['server_maintenance_group'], 'batch_1')
        self.assertEqual(host['controller_auth_mode'], 'shared_password')
        self.assertNotIn('ansible_user', host)
        self.assertNotIn('ansible_password', host)
        self.assertNotIn('ansible_ssh_private_key_file', host)
        self.assertFalse(self.manager.credentials.exists())
        self.assertEqual(im.memberships(result, 'lab-new')[:1], ['common'])

    def test_cancel_during_retry_does_not_save_partial_entry(self):
        before = self.manager.managed.read_bytes()
        with mock.patch('builtins.input', side_effect=['lab-new', '192.0.2.99', '', '2', '', '1', '', '+49', KeyboardInterrupt]), \
             mock.patch.object(im.getpass, 'getpass', return_value='fixture-secret'), \
             mock.patch.object(ui.Terminal, 'interactive', new=False), redirect_stdout(io.StringIO()):
            with self.assertRaises(KeyboardInterrupt):
                self.manager.run_action('3', ui.Terminal())
        self.assertEqual(self.manager.managed.read_bytes(), before)
        self.assertFalse(self.manager.credentials.exists())

    def test_edit_retry_retains_existing_connection_and_identity(self):
        before = self.manager.load()
        answers = ['9999', 'node-01', 'bad host', '', '65536', '', '99', '', '', '', '+49', 'FR',
                   '', '', '', '', '', '', 'YES']
        with mock.patch('builtins.input', side_effect=answers), \
             mock.patch.object(ui.Terminal, 'interactive', new=False), redirect_stdout(io.StringIO()):
            self.manager.run_action('4', ui.Terminal())
        updated = self.manager.load()['hosts']['node-01']
        self.assertEqual(updated['server_id'], before['hosts']['node-01']['server_id'])
        self.assertEqual(updated['ansible_host'], before['hosts']['node-01']['ansible_host'])
        self.assertEqual(updated['server_country'], 'FR')

    def test_bulk_csv_uses_same_validation_without_partial_save(self):
        before = self.manager.managed.read_bytes()
        source = self.root / 'servers.csv'
        source.write_text('name,ip,port,provider,country,groups\n'
                          'csv-valid,192.0.2.90,22,aws,de,common\n'
                          'csv-invalid,192.0.2.91,22,aws,ZZ,common\n')
        with mock.patch('builtins.input', return_value=str(source)), redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(old.BackupError, 'CSV line 3: Invalid country'):
                self.manager.run_action('12', ui.Terminal())
        self.assertEqual(self.manager.managed.read_bytes(), before)
        source.write_text('name,ip,port,provider,country,groups\n'
                          'csv-valid,192.0.2.90,22,aws,de,common\n')
        with mock.patch('builtins.input', side_effect=[str(source), 'YES']), redirect_stdout(io.StringIO()):
            self.manager.run_action('12', ui.Terminal())
        self.assertEqual(self.manager.load()['hosts']['csv-valid']['server_country'], 'DE')

    def test_country_and_endpoint_validation(self):
        self.assertEqual(im.form_country('de'), 'DE')
        self.assertEqual(im.form_country(''), '')
        self.assertEqual(len(im.COUNTRY_CODES), 249)
        for country in ('+49', 'Germany', 'ZZ', 'UK', 'ß'):
            with self.assertRaisesRegex(old.BackupError, 'Invalid country'):
                im.form_country(country)
        for address in ('192.0.2.5', '2001:db8::1', 'node.example.test'):
            self.assertEqual(im.form_address(address), address)
        for address in ('1.2.3.999', 'node..example.test', '-node', 'https://node.example.test', 'fe80::1%bad scope'):
            with self.assertRaisesRegex(old.BackupError, 'Invalid IP or DNS'):
                im.form_address(address)
        for port in ('0', '-1', '65536', '1.5', 'not-a-port'):
            with self.assertRaisesRegex(old.BackupError, 'SSH port'):
                im.form_port(port)
        data = {'hosts': {'first': {'ansible_host': '2001:0db8::1', 'ansible_port': 22}}}
        with self.assertRaisesRegex(old.BackupError, 'endpoint already belongs'):
            im.validate_form_endpoint('2001:db8::1', 22, data, 'second')
        self.assertEqual(im.validate_form_endpoint('2001:db8::1', 2222, data, 'second'), 2222)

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

    def test_server_table_wide_and_compact_show_all_operational_metadata(self):
        data = copy.deepcopy(self.candidate)
        host = data['hosts']['node-01']
        host.update(ansible_host='2001:db8::10', ansible_port=2222,
                    ansible_user='fixture-not-list-user', server_provider='hetzner',
                    server_country='DE', server_kind='VPS', server_hardware='8 cores / 16 GB',
                    deployment_profile='pasarguard_node', performance_profile='high_throughput',
                    server_maintenance_group='batch_1', server_environment='production',
                    server_location='Frankfurt', server_pool='primary-pool')
        # node-01 inherits common through the existing pasarguard_nodes group.
        self.assertIn('common', ui.functional_groups(data, 'node-01'))
        self.assertIn('node-01', ui.matching_hosts(data, 'common'))
        self.assertNotIn('common', ui.direct_groups(data, 'node-01'))
        expected = ['2001:db8::10', '2222', 'hetzner', 'DE', 'VPS', '8 cores / 16 GB',
                    'pasarguard_node', 'high_throughput', 'batch_1', 'production',
                    'Frankfurt', 'primary-pool', 'common', 'abuse_protected', 'UNPINNED']
        for width in (256, 96, 38):
            with self.subTest(width=width):
                out = io.StringIO()
                with mock.patch.object(ui.Terminal, 'table_width', new=width), \
                     mock.patch.object(ui.Terminal, 'interactive', new=False), redirect_stdout(out):
                    ui.host_table(ui.Terminal(), data, ['node-01'])
                value = out.getvalue()
                # Whitespace wrapping may split labels and multiword values.
                normalized = ' '.join(value.split())
                for field in expected:
                    self.assertIn(field, normalized)
                self.assertNotIn('fixture-not-list-user', normalized)
                self.assertNotIn('[2001:db8::10]:2222', normalized)
                self.assertTrue(all(len(line) <= width for line in value.splitlines()))
                self.assertIn('Address', normalized)
                self.assertIn('Port', normalized)
                if width == 256:
                    self.assertIn('Address', value.splitlines()[0])
                    self.assertIn('Port', value.splitlines()[0])
                    self.assertIn('Hardware', value.splitlines()[0])
                    self.assertRegex(value.splitlines()[2], r'2001:db8::10 +2222 +hetzner')
                else:
                    self.assertIn('Deployment:', value)
                    self.assertIn('Maintenance:', value)

    def test_wide_terminal_list_uses_available_screen_width(self):
        with mock.patch.object(ui.Terminal, 'interactive', new=True), \
             mock.patch.object(ui.shutil, 'get_terminal_size', return_value=os.terminal_size((240, 40))):
            terminal = ui.Terminal()
            self.assertEqual(terminal.width, 110)
            self.assertEqual(terminal.table_width, 238)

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
