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

    def test_validate_rejects_invalid_metadata_before_persistence(self):
        before = self.manager.managed.read_bytes()
        for field, value in [('server_country', '99'), ('server_country', 99), ('server_country', 'ZZ'),
                             ('ansible_port', 22.5), ('ansible_host', '999.9.9.9'),
                             ('ansible_host', 'bad..name'), ('server_pool', ['pool'])]:
            with self.subTest(field=field, value=value), self.assertRaises(old.BackupError):
                data = copy.deepcopy(self.candidate)
                data['hosts']['node-01'][field] = value
                im.validate(data)
        for key in im.PROFILE_FIELDS:
            with self.subTest(key=key), self.assertRaisesRegex(old.BackupError, 'profile'):
                data = copy.deepcopy(self.candidate)
                data['hosts']['node-01'][key] = 'unregistered'
                self.manager.commit(data, im.digest(before))
        self.assertEqual(self.manager.managed.read_bytes(), before)
        self.candidate['hosts']['node-01']['server_country'] = 'de'
        im.validate(self.candidate)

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
        with self.assertRaisesRegex(old.BackupError, 'pinned or automatic SSH trust'):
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

    def public_fixture(self, name, key_type='ed25519'):
        path = self.root / name
        subprocess.run(['ssh-keygen', '-q', '-t', key_type, '-N', '', '-f', str(path)], check=True)
        return ' '.join(path.with_suffix('.pub').read_text().split()[:2])

    def bulk_import(self, source, answer='y'):
        out = io.StringIO()
        with mock.patch('builtins.input', side_effect=[str(source), answer]), redirect_stdout(out):
            self.manager.run_action('bulk_pin', ui.Terminal())
        return out.getvalue()

    def test_manual_pin_still_accepts_new_or_readdressed_unsaved_candidate(self):
        key = self.public_fixture('manual-fixture')
        data = self.manager.load()
        data['hosts']['node-01']['ansible_host'] = '192.0.2.99'
        with mock.patch('builtins.input', side_effect=[key, im.fingerprint(key)]), redirect_stdout(io.StringIO()):
            self.manager.pin(data, 'node-01')
        self.assertEqual(data['hosts']['node-01']['ansible_host'], '192.0.2.99')
        data['hosts']['new-node'] = {'server_id': 'a' * 32, 'ansible_host': '192.0.2.90', 'ansible_port': 2222}
        with mock.patch('builtins.input', side_effect=[key, im.fingerprint(key)]), redirect_stdout(io.StringIO()):
            self.manager.pin(data, 'new-node')
        self.assertEqual(data['hosts']['new-node']['ansible_host'], '192.0.2.90')
        self.assertEqual(data['hosts']['new-node']['ansible_port'], 2222)

    def test_bulk_pin_hashed_and_custom_port_cancel_then_activate(self):
        keys = [self.public_fixture('bulk-key-' + str(i)) for i in range(4)]
        data = self.manager.load()
        data['hosts']['node-02']['ansible_port'] = 2222
        data['hosts']['node-03']['ansible_host'] = '2001:db8::33'
        self.manager.commit(data, im.digest(self.manager.managed.read_bytes()))
        verified = self.root / 'verified-known-hosts'
        verified.write_text(f'192.0.2.10 {keys[0]}\n[192.0.2.11]:2222 {keys[1]}\n'
                            f'2001:db8::33 {keys[2]}\n')
        subprocess.run(['ssh-keygen', '-H', '-f', str(verified)], check=True, capture_output=True)
        before_source = verified.read_bytes()
        self.assertIn(b'|1|', before_source)
        original = self.manager.managed.read_bytes()
        known = self.manager.known.read_bytes()
        legacy = self.manager.legacy.read_bytes()
        output = self.bulk_import(verified, 'n')
        self.assertIn('3 ready', output)
        self.assertIn('1 missing or need review', output)
        self.assertIn('cancelled', output)
        self.assertEqual(original, self.manager.managed.read_bytes())
        self.assertEqual(known, self.manager.known.read_bytes())
        output = self.bulk_import(verified)
        self.assertIn('3/4 verified', output)
        self.assertIn(im.fingerprint(keys[0]), output)
        self.assertNotIn(keys[0].split()[1], output)
        self.assertEqual(before_source, verified.read_bytes())
        self.assertEqual(legacy, self.manager.legacy.read_bytes())
        result = self.manager.load()
        for i in range(3):
            self.assertEqual(result['hosts'][f'node-0{i+1}']['controller_host_key'], keys[i])
        self.assertIn('[192.0.2.11]:2222 ', self.manager.known.read_text())
        self.assertIn('2001:db8::33 ', self.manager.known.read_text())
        self.assertNotIn('controller_host_key', result['hosts']['node-04'])
        self.assertEqual(self.manager.active_path(), self.manager.legacy)
        saved = self.manager.managed.read_bytes()
        saved_pins = self.manager.known.read_bytes()
        with mock.patch('builtins.input', side_effect=[str(verified)]), redirect_stdout(io.StringIO()):
            self.manager.run_action('bulk_pin', ui.Terminal())
        self.assertEqual(saved, self.manager.managed.read_bytes())
        self.assertEqual(saved_pins, self.manager.known.read_bytes())
        with mock.patch('builtins.input', return_value='n'), redirect_stdout(io.StringIO()):
            self.manager.run_action('9', ui.Terminal())
        self.assertFalse(self.manager.active.exists())
        out = io.StringIO()
        with redirect_stdout(out):
            self.manager.run_action('pin_status', ui.Terminal())
        self.assertIn('Verified: 3', out.getvalue())
        self.assertNotIn(keys[0].split()[1], out.getvalue())
        # A second independently verified source completes the fleet without replacing prior pins.
        verified.write_text(f'203.0.113.10 {keys[3]}\n')
        self.assertIn('4/4 verified', self.bulk_import(verified))
        self.assertFalse(self.manager.active.exists())
        with mock.patch('builtins.input', return_value='y'), redirect_stdout(io.StringIO()):
            self.manager.run_action('9', ui.Terminal())
        self.assertEqual(self.manager.active_path(), self.manager.managed)

    def test_activation_automatic_trust_keeps_pins_and_readdress_identity(self):
        data = self.manager.load()
        key = self.public_fixture('optional-pin')
        data['hosts']['node-01'] = im.bind_verified_pin(data['hosts']['node-01'], 'node-01', {}, key)
        self.manager.commit(data, im.digest(self.manager.managed.read_bytes()))
        with mock.patch('builtins.input', return_value='y'), redirect_stdout(io.StringIO()):
            self.manager.run_action('migration', ui.Terminal())
        self.assertEqual(self.manager.active_path(), self.manager.managed)
        data = self.manager.load()
        self.assertEqual(ui.trust_label(data['hosts']['node-01']), 'VERIFIED')
        v = data['hosts']['node-02']
        self.assertEqual(ui.trust_label(v), 'AUTOMATIC')
        sid = v['server_id']
        cache = self.manager.auto_known / sid
        self.assertEqual(cache.read_bytes(), b'')
        observed = ('controller-' + sid + ' ' + self.public_fixture('observed') + '\n').encode()
        cache.write_bytes(observed)
        data['hosts']['node-01']['ansible_host'] = '192.0.2.80'
        v['ansible_host'] = '192.0.2.81'
        self.manager.commit(data, im.digest(self.manager.managed.read_bytes()))
        self.assertEqual(cache.read_bytes(), observed)
        self.assertIn('192.0.2.80 ' + key, self.manager.known.read_text())
        self.assertEqual(self.manager.active_path(), self.manager.managed)
        name = 'inventory/.manager/auto_known_hosts/' + sid
        self.assertTrue(bundle.allowed(name))
        paths = mock.Mock(repository=self.root)
        self.assertIn(name, bundle.collect(paths))
        self.assertEqual(bundle.read_extra(paths, name), observed)
        cache.unlink()
        with self.assertRaises((old.BackupError, OSError)):
            self.manager.active_path()

    def test_confirmed_replace_gives_only_replaced_host_fresh_trust(self):
        with mock.patch('builtins.input', return_value='y'), redirect_stdout(io.StringIO()):
            self.manager.run_action('9', ui.Terminal())
        before = self.manager.load()
        old_id = before['hosts']['node-02']['server_id']
        old_cache = self.manager.auto_known / old_id
        old_cache.write_bytes(b'old observed identity\n')
        other_id = before['hosts']['node-01']['server_id']
        other_cache = self.manager.auto_known / other_id
        other_cache.write_bytes(b'other observed identity\n')
        def answer(prompt):
            if 'Server number' in prompt:
                return 'node-02'
            if 'Replacement creates' in prompt or 'Commit inventory change' in prompt:
                return 'y'
            return ''
        with mock.patch('builtins.input', side_effect=answer), \
             mock.patch.object(im.getpass, 'getpass', return_value=''), redirect_stdout(io.StringIO()):
            self.manager.run_action('15', ui.Terminal())
        after = self.manager.load()
        new_id = after['hosts']['node-02']['server_id']
        self.assertNotEqual(new_id, old_id)
        self.assertEqual((self.manager.auto_known / new_id).read_bytes(), b'')
        self.assertEqual(old_cache.read_bytes(), b'old observed identity\n')
        self.assertEqual(other_cache.read_bytes(), b'other observed identity\n')
        self.assertEqual(after['hosts']['node-01'], before['hosts']['node-01'])
        self.assertEqual(self.manager.active_path(), self.manager.managed)

    def test_bulk_numbered_groups_add_remove_and_monitoring(self):
        data = self.manager.load()
        groups = sorted({g for g in data['groups'] if not g.startswith(im.AUTO_PREFIX)} | {'monitoring'})
        common = str(groups.index('common') + 1)
        ssh = str(groups.index('ssh_ubuntu') + 1)
        monitor = str(groups.index('monitoring') + 1)
        out = io.StringIO()
        with mock.patch('builtins.input', side_effect=['node-01,node-04', '1', '99', common + ',' + ssh, 'y']), redirect_stdout(out):
            self.manager.run_action('13', ui.Terminal())
        data = self.manager.load()
        for name in ('node-01', 'node-04'):
            self.assertTrue({'common', 'ssh_ubuntu'} <= set(im.memberships(data, name)))
        self.assertIn('selected servers are members', out.getvalue())
        with mock.patch('builtins.input', side_effect=['node-01,node-04', '2', ssh, 'y']), redirect_stdout(io.StringIO()):
            self.manager.run_action('13', ui.Terminal())
        self.assertNotIn('ssh_ubuntu', im.memberships(self.manager.load(), 'node-04'))
        with mock.patch('builtins.input', side_effect=['node-04', '1', monitor, 'y']), redirect_stdout(io.StringIO()):
            self.manager.run_action('13', ui.Terminal())
        self.assertEqual(im.memberships(self.manager.load(), 'node-04'), ['monitoring'])
        self.assertNotIn('node-04', im.effective_inventory(self.manager.managed)['_meta']['hostvars'])

    def test_monitoring_only_migration_activation_and_targets(self):
        data = self.manager.load()
        legacy = self.manager.legacy.read_bytes()
        sid = data['hosts']['node-04']['server_id']
        # First pin every other host. The last host would previously block activation.
        keys = [self.public_fixture('managed-' + str(i)) for i in range(3)]
        source = self.root / 'verified-keys'
        source.write_text(''.join(f"{data['hosts'][name]['ansible_host']} {key}\n"
                                  for name, key in zip(sorted(data['hosts'])[:3], keys)))
        self.assertIn('3/4 verified', self.bulk_import(source))
        with mock.patch('builtins.input', return_value='n'), redirect_stdout(io.StringIO()):
            self.manager.run_action('9', ui.Terminal())
        self.assertFalse(self.manager.active.exists())
        # Blank defaults to No. Conversion is a local, transactional change.
        before = self.manager.managed.read_bytes()
        with mock.patch('builtins.input', side_effect=['node-04', '', '', '', '', '', '', '', 'monitoring', '', '']), redirect_stdout(io.StringIO()):
            self.manager.run_action('4', ui.Terminal())
        self.assertEqual(self.manager.managed.read_bytes(), before)
        with mock.patch('builtins.input', side_effect=['node-04', '', '', '', '', '', '', '', 'common,monitoring', 'monitoring', '', 'invalid', 'Y']), redirect_stdout(io.StringIO()):
            self.manager.run_action('4', ui.Terminal())
        data = self.manager.load()
        self.assertEqual(data['hosts']['node-04']['server_id'], sid)
        self.assertEqual(ui.trust_label(data['hosts']['node-04']), 'MONITORING')
        self.assertEqual(im.memberships(data, 'node-04'), ['monitoring'])
        self.assertEqual(self.manager.legacy.read_bytes(), legacy)
        self.assertNotIn('203.0.113.10', self.manager.known.read_text())
        effective = im.effective_inventory(self.manager.managed)
        self.assertNotIn('node-04', effective['_meta']['hostvars'])
        raw = im.yaml.safe_load(self.manager.managed.read_bytes())
        self.assertNotIn('node-04', raw['all']['hosts'])
        self.assertEqual(raw['all']['vars'][im.MONITORING_CATALOG]['node-04']['ansible_host'], '203.0.113.10')
        # No SSH operation may be invoked against the detached record.
        for action in ('7', '8', '14'):
            with mock.patch('builtins.input', return_value='node-04'), redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(old.BackupError, 'Monitoring-only'):
                    self.manager.run_action(action, ui.Terminal())
        with mock.patch('builtins.input', side_effect=['node-04', '1', str(sorted(set(data['groups']) - {g for g in data['groups'] if g.startswith(im.AUTO_PREFIX)} | {'monitoring'}).index('common') + 1)]), redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(old.BackupError, 'Monitoring-only'):
                self.manager.run_action('13', ui.Terminal())
        with mock.patch('builtins.input', return_value='y'), redirect_stdout(io.StringIO()):
            self.manager.run_action('migration', ui.Terminal())
        self.assertEqual(self.manager.active_path(), self.manager.managed)
        # Actual Ansible host selection, including --limit, excludes the record.
        env = {**os.environ, 'ANSIBLE_CONFIG': str(ROOT / 'ansible.cfg')}
        result = subprocess.run(['ansible', '-i', str(self.manager.managed), 'all', '--list-hosts'],
                                env=env, capture_output=True, text=True, check=True)
        self.assertNotIn('node-04', result.stdout)
        self.assertIn('node-01', result.stdout)
        # Resolve the localhost's actual effective vars and render using Ansible's
        # own templating engine; no remote or local task execution required.
        from ansible.template import Templar, trust_as_template
        local_vars = im.effective_inventory(self.manager.managed, host='localhost')
        variables = {**local_vars, 'monitoring_node_exporter_port': 9100,
                     'groups': {'all': list(effective['_meta']['hostvars'])},
                     'hostvars': effective['_meta']['hostvars']}
        source = (ROOT / 'roles/monitoring/templates/targets.json.j2').read_text()
        rendered = Templar(variables=variables).template(trust_as_template(source))
        targets = {record['labels']['instance']: record['targets'] for record in json.loads(rendered)}
        self.assertEqual(targets['node-04'], ['203.0.113.10:9100'])
        self.assertEqual(targets['node-01'], ['192.0.2.10:9100'])
        self.assertEqual(len(targets), 5)
        self.assertTrue(bundle.allowed('inventory/hosts.managed.yml'))

    def action(self, option, *answers):
        with mock.patch('builtins.input', side_effect=answers), redirect_stdout(io.StringIO()) as output:
            self.manager.run_action(option, ui.Terminal())
        return output.getvalue()

    def test_destination_cancel_staged_and_off_are_quiet(self):
        with mock.patch.object(self.manager, 'publish_monitoring') as send:
            with self.assertRaisesRegex(old.BackupError, 'Activate managed'):
                self.action('monitoring_destination')
            self.action('9', 'y')
            self.action('monitoring_destination', '1', '', '')
            self.assertNotIn(im.DESTINATION, self.manager.load()['all_vars'])
            self.action('monitoring_destination', '3', 'y')
            self.action('5', 'node-01', 'renamed', 'y')
            self.assertEqual(self.manager.load()['all_vars'][im.DESTINATION], {'mode': 'off'})
            send.assert_not_called()

    def test_destination_remote_retry_uses_latest_committed_inventory(self):
        self.action('9', 'y')
        with mock.patch.object(self.manager, 'publish_monitoring', side_effect=[True, subprocess.TimeoutExpired('sync', 45)]) as send:
            self.action('monitoring_destination', '2', '127.0.0.1', 'noc.example.test', '', '65536', '2222', '../bad', '', 'y')
            expected = dict(mode='remote', host='noc.example.test', user='monitoring', port=2222,
                            directory='/opt/monitoring/targets')
            send.assert_called_once_with(expected)
            self.action('5', 'node-01', 'ignore', 'n')
            send.assert_called_once()
            output = self.action('5', 'node-01', 'renamed', 'y')
            self.assertIn('Monitoring sync pending', output)
            self.assertTrue(self.manager.pending.exists())
            self.assertIn('renamed', self.manager.load()['hosts'])
            self.assertNotIn('noc.example.test', self.manager.load()['hosts'])
        reopened = im.Manager(self.directory)
        with mock.patch.object(reopened, 'publish_monitoring', return_value=True) as send, \
                mock.patch('builtins.input', return_value='0'), redirect_stdout(io.StringIO()):
            reopened.menu()
            send.assert_called_once_with(expected)
        self.assertFalse(reopened.pending.exists())

    def test_destination_sync_requires_ack_and_selected_yaml(self):
        result = subprocess.CompletedProcess([], 0, stdout=b'skipped')
        with mock.patch.object(im.subprocess, 'run', return_value=result) as run, \
                mock.patch.dict(os.environ, {'ANSIBLE_INVENTORY': 'wrong', 'ANSIBLE_CONFIG': 'wrong'}):
            config = {'mode': 'local', 'directory': str(self.root)}
            self.assertFalse(self.manager.publish_monitoring(config))
            args = run.call_args.args[0]
            self.assertEqual(args[1:4], ['-i', str(self.manager.managed), 'playbooks/operations/monitoring-targets.yml'])
            self.assertNotIn('ANSIBLE_INVENTORY', run.call_args.kwargs['env'])
            self.assertEqual(run.call_args.kwargs['env']['ANSIBLE_CONFIG'], str(ROOT / 'ansible.cfg'))
            self.assertIs(run.call_args.kwargs['stdin'], subprocess.DEVNULL)

    def test_destination_real_local_on_save_and_standalone(self):
        self.action('9', 'y')
        dest = self.root / 'targets' / 'targets.json'
        output = self.action('monitoring_destination', '1', str(dest.parent), 'y')
        self.assertIn('Prometheus targets updated', output)
        old_file = dest.read_bytes()
        self.action('3', 'external', '2001:db8::44', '', '', '', '', '', '', 'monitoring', '', 'y')
        self.assertEqual(dest.with_suffix('.json.previous').read_bytes(), old_file)
        rows = {r['labels']['instance']: r for r in json.loads(dest.read_bytes())}
        self.assertEqual(rows['external']['targets'], ['[2001:db8::44]:9100'])
        self.assertEqual(rows['external']['labels']['role'], 'monitoring')
        self.assertIn('pasarguard', rows)
        self.action('6', 'external', 'y')
        self.assertEqual(dest.read_bytes(), old_file)
        self.action('monitoring_destination', '3', 'y')
        self.action('6', 'node-01', 'y')
        self.assertEqual(dest.read_bytes(), old_file)

    def test_destination_remote_uses_only_strict_ssh_no_local_fallback(self):
        self.action('9', 'y')
        log = self.root / 'arguments'
        ssh = self.root / 'ssh'
        ssh.write_text('#!/bin/sh\necho "$@" >> "$SSH_FIXTURE_LOG"\nexit 255\n')
        ssh.chmod(0o700)
        dest = self.root / 'targets' / 'targets.json'
        with mock.patch.dict(os.environ, PATH=str(self.root) + os.pathsep + os.environ['PATH'], SSH_FIXTURE_LOG=str(log)):
            output = self.action('monitoring_destination', '2', 'noc.example.test', 'publisher', '2222', str(dest.parent), 'y')
        self.assertIn('Monitoring sync pending', output)
        self.assertFalse(dest.exists())
        args = log.read_text()
        for value in ('noc.example.test', 'publisher', '2222', 'StrictHostKeyChecking=yes', 'BatchMode=yes'):
            self.assertIn(value, args)
        self.assertNotIn('192.0.2.10', args)

    def test_monitoring_targets_local_playbook_mixed_and_only(self):
        # End-to-end local playbook (CI's normal runner supports Unix RPC sockets).
        data = self.manager.load()
        self.manager.set_monitoring_only(data, 'node-04')
        data['hosts']['node-04']['ansible_host'] = '2001:db8::44'
        self.manager.commit(data, im.digest(self.manager.managed.read_bytes()))
        dest = self.root / 'prometheus' / 'targets.json'
        env = {**os.environ, 'ANSIBLE_CONFIG': str(ROOT / 'ansible.cfg')}
        for expected_managed in (True, False):
            if not expected_managed:
                data = self.manager.load()
                for name in list(im.managed_hosts(data)):
                    self.manager.set_monitoring_only(data, name)
                self.manager.commit(data, im.digest(self.manager.managed.read_bytes()))
                old.atomic_bytes(self.manager.active, b'managed\n', 0o600)
                self.assertEqual(self.manager.active_path(), self.manager.managed)
            result = subprocess.run(['ansible-playbook', '-i', str(self.manager.managed),
                                     str(ROOT / 'playbooks/operations/monitoring-targets.yml'),
                                     '-e', f'monitoring_targets_path={dest}'],
                                    env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            targets = {record['labels']['instance']: record['targets'] for record in json.loads(dest.read_text())}
            self.assertEqual(targets['node-04'], ['[2001:db8::44]:9100'])
            self.assertEqual(targets['node-01'], ['192.0.2.10:9100'])
            self.assertEqual(len(targets), 5)
            self.assertNotIn('node-01', result.stdout)
            self.assertIn('localhost', result.stdout)

    def test_add_monitoring_only_defaults_and_exclusion_from_pin_import(self):
        with mock.patch('builtins.input', side_effect=['external', '2001:db8::44', '', '', '', '', '', '', 'monitoring', '', 'y']) as prompts, \
             mock.patch.object(im.getpass, 'getpass', side_effect=AssertionError('No SSH credential prompt')), \
             redirect_stdout(io.StringIO()):
            self.manager.run_action('3', ui.Terminal())
        data = self.manager.load()
        v = data['hosts']['external']
        self.assertFalse(any('SSH port' in call.args[0] or 'Authentication method' in call.args[0] for call in prompts.call_args_list))
        self.assertNotIn('add_monitoring', [item[4] for item in ui.PAGES['Servers']])
        self.assertEqual((v['server_country'], v['server_location'], v['server_kind']), ('DE', 'Germany', 'VPS'))
        self.assertEqual(ui.auth_label(v), 'Not used (monitoring only)')
        self.assertNotIn('external', im.effective_inventory(self.manager.managed)['_meta']['hostvars'])
        source = self.root / 'verified-keys'
        source.write_text('2001:db8::44 ' + self.public_fixture('external-key') + '\n')
        output = self.bulk_import(source)
        self.assertIn('MONITORING', output)
        self.assertIn('No new verified host keys', output)
        self.assertNotIn('controller_host_key', self.manager.load()['hosts']['external'])
        # The catalog cannot override trust or executable group membership.
        bad = copy.deepcopy(data)
        bad['hosts']['external']['ansible_connection'] = 'local'
        with self.assertRaises(old.BackupError):
            im.validate(bad)
        bad = copy.deepcopy(data)
        bad['groups']['common']['hosts'].append('external')
        with self.assertRaises(old.BackupError):
            im.validate(bad)

    def test_new_managed_defaults_saved_without_relabeling_existing_hosts(self):
        answers = ['defaults-node', '192.0.2.99', '', '', '', '', '', '', '', '', '', '', '1', '', 'y']
        with mock.patch('builtins.input', side_effect=answers), \
             mock.patch.object(im.getpass, 'getpass', return_value=''), redirect_stdout(io.StringIO()):
            self.manager.run_action('3', ui.Terminal())
        data = self.manager.load()
        v = data['hosts']['defaults-node']
        self.assertEqual((v['server_country'], v['server_location'], v['server_kind']), ('DE', 'Germany', 'VPS'))
        self.assertNotIn('server_country', data['hosts']['node-01'])

    def test_bulk_pin_conflicts_revocation_wildcards_and_algorithm_choice(self):
        key_a = self.public_fixture('fixture-a')
        key_b = self.public_fixture('fixture-b')
        key_c = self.public_fixture('fixture-c')
        revoked = self.public_fixture('fixture-revoked')
        ecdsa = self.public_fixture('fixture-ecdsa', 'ecdsa')
        source = self.root / 'verified-keys'
        source.write_text(f'192.0.2.10 {key_a}\n192.0.2.10 {key_b}\n'
                          f'@revoked 192.0.2.11 {revoked}\n192.0.2.11 {revoked}\n'
                          f'198.51.100.* {key_c}\n'
                          f'203.0.113.10 {ecdsa}\n203.0.113.10 {key_c}\n'
                          f'203.0.113.10 {key_c}\n')
        output = self.bulk_import(source)
        self.assertIn('Conflicting keys of the same type', ' '.join(output.split()))
        self.assertIn('Revoked key matches', ' '.join(output.split()))
        self.assertIn('Wildcard/negated host pattern', ' '.join(output.split()))
        self.assertIn('1/4 verified', output)
        hosts = self.manager.load()['hosts']
        self.assertEqual(hosts['node-04']['controller_host_key'], key_c)
        for name in ('node-01', 'node-02', 'node-03'):
            self.assertNotIn('controller_host_key', hosts[name])
        self.assertFalse(self.manager.active.exists())

    def test_bulk_pin_rejects_ca_and_global_revocation(self):
        key_a = self.public_fixture('fixture-ca')
        key_b = self.public_fixture('fixture-revoked')
        source = self.root / 'verified-keys'
        source.write_text(f'@cert-authority 192.0.2.10 {key_a}\n'
                          f'@revoked 198.51.100.10 {key_b}\n'
                          f'192.0.2.11 {key_b}\n')
        before = self.manager.managed.read_bytes()
        known = self.manager.known.read_bytes()
        out = io.StringIO()
        with mock.patch('builtins.input', side_effect=[str(source)]), redirect_stdout(out):
            self.manager.run_action('bulk_pin', ui.Terminal())
        output = ' '.join(out.getvalue().split())
        self.assertIn('Certificate-authority records require manual review', output)
        self.assertIn('Revoked key matches this endpoint', output)
        self.assertIn('No new verified host keys', output)
        self.assertEqual(before, self.manager.managed.read_bytes())
        self.assertEqual(known, self.manager.known.read_bytes())

    def test_bulk_pin_never_replaces_existing_pin_and_blocks_batch(self):
        key_a = self.public_fixture('fixture-original')
        key_b = self.public_fixture('fixture-replacement')
        key_c = self.public_fixture('fixture-other')
        source = self.root / 'verified-keys'
        source.write_text(f'192.0.2.10 {key_a}\n')
        self.bulk_import(source)
        before = self.manager.managed.read_bytes()
        known = self.manager.known.read_bytes()
        source.write_text(f'192.0.2.10 {key_b}\n192.0.2.11 {key_c}\n')
        with self.assertRaisesRegex(old.BackupError, 'Existing verified identity conflict'):
            self.bulk_import(source)
        self.assertEqual(before, self.manager.managed.read_bytes())
        self.assertEqual(known, self.manager.known.read_bytes())

    def test_bulk_pin_rolls_back_pins_if_inventory_write_fails(self):
        key = self.public_fixture('fixture-public')
        source = self.root / 'verified-keys'
        source.write_text(f'192.0.2.10 {key}\n192.0.2.11 {key}\n')
        before = self.manager.managed.read_bytes()
        known = self.manager.known.read_bytes()
        original_write = old.atomic_bytes

        def write(path, blob, mode):
            if path == self.manager.managed:
                raise OSError('synthetic inventory write failure')
            original_write(path, blob, mode)

        with mock.patch.object(old, 'atomic_bytes', side_effect=write):
            with self.assertRaisesRegex(OSError, 'synthetic inventory write failure'):
                self.bulk_import(source)
        self.assertEqual(before, self.manager.managed.read_bytes())
        self.assertEqual(known, self.manager.known.read_bytes())
        self.assertFalse(self.manager.active.exists())

    def test_bulk_pin_rejects_untrusted_file_and_inherited_endpoint_conflict(self):
        key = self.public_fixture('fixture-public')
        source = self.root / 'verified-keys'
        source.write_text(f'192.0.2.10 {key}\n')
        before = self.manager.managed.read_bytes()
        known = self.manager.known.read_bytes()
        source.chmod(0o666)
        with self.assertRaisesRegex(old.BackupError, 'not group/world writable'):
            self.bulk_import(source)
        source.chmod(0o600)
        link = self.root / 'linked'
        link.symlink_to(source)
        with self.assertRaisesRegex(old.BackupError, 'regular verified'):
            self.bulk_import(link)
        # A login private key must never be treated as a public known_hosts file.
        with self.assertRaisesRegex(old.BackupError, 'Invalid known_hosts record'):
            self.bulk_import(self.root / 'fixture-public')
        source.write_text(f'192.0.2.99 {key}\n')
        (self.directory / 'host_vars').mkdir()
        (self.directory / 'host_vars/node-01.yml').write_text('ansible_host: 192.0.2.99\n')
        out = io.StringIO()
        with mock.patch('builtins.input', side_effect=[str(source)]), redirect_stdout(out):
            self.manager.run_action('bulk_pin', ui.Terminal())
        self.assertIn('Effective endpoint differs', ' '.join(out.getvalue().split()))
        self.assertEqual(before, self.manager.managed.read_bytes())
        self.assertEqual(known, self.manager.known.read_bytes())

    def test_encrypted_credentials_no_plaintext_in_inventory(self):
        self.vault_fixture()
        self.change_auth(['node-01', '1', '2', 'y'], ['fixture-ssh', 'fixture-sudo'])
        encrypted = self.manager.credentials.read_bytes()
        self.assertTrue(encrypted.startswith(b'$ANSIBLE_VAULT;'))
        self.assertNotIn(b'fixture-ssh', encrypted)
        self.assertNotIn(b'fixture-ssh', self.manager.managed.read_bytes())
        host = self.manager.load()['hosts']['node-01']
        self.assertEqual(host['controller_auth_mode'], 'custom_password')
        self.assertEqual(self.read_credentials()[host['server_id']],
                         {'password': 'fixture-ssh', 'become_password': 'fixture-sudo'})
        self.change_auth(['node-01', '1', '', 'y'], [''])
        self.assertEqual(self.manager.load()['hosts']['node-01']['controller_auth_mode'], 'shared_password')
        self.assertNotIn(host['server_id'], self.read_credentials())

    def test_credential_rollback_and_cancel(self):
        self.vault_fixture()
        before = self.manager.managed.read_bytes()
        self.change_auth(['node-01', '1', '', 'n'], ['fixture-ssh'])
        self.assertFalse(self.manager.credentials.exists())
        with mock.patch.object(self.manager, 'commit', side_effect=old.BackupError('Injected failure')):
            with self.assertRaisesRegex(old.BackupError, 'Injected failure'):
                self.change_auth(['node-01', '1', '', 'y'], ['fixture-ssh'])
        self.assertFalse(self.manager.credentials.exists())
        self.assertEqual(before, self.manager.managed.read_bytes())
        self.change_auth(['node-01', '1', '', 'y'], ['fixture-ssh'])
        encrypted = self.manager.credentials.read_bytes()
        before = self.manager.managed.read_bytes()
        with mock.patch.object(self.manager, 'commit', side_effect=old.BackupError('Injected failure')):
            with self.assertRaisesRegex(old.BackupError, 'Injected failure'):
                self.change_auth(['node-01', '1', '', 'y'], ['other-fixture'])
        self.assertEqual(encrypted, self.manager.credentials.read_bytes())
        self.assertEqual(before, self.manager.managed.read_bytes())

    def test_named_keys_reused_and_validated_in_backup(self):
        self.vault_fixture()
        key = self.root / 'fixture-key'
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)], check=True)
        with mock.patch('builtins.input', side_effect=['Amazon', str(key), 'n']), redirect_stdout(io.StringIO()):
            self.manager.run_action('named_keys', ui.Terminal())
        self.assertEqual(self.manager.named_keys(), [])
        with mock.patch('builtins.input', side_effect=['Amazon', str(key), 'y']), redirect_stdout(io.StringIO()):
            self.manager.run_action('named_keys', ui.Terminal())
        self.assertEqual(self.manager.named_keys(), ['amazon'])
        saved = self.manager.keyring / 'amazon'
        self.assertEqual(saved.read_bytes(), key.read_bytes())
        self.assertEqual(saved.stat().st_mode & 0o777, 0o600)
        self.assertEqual(saved.parent.stat().st_mode & 0o777, 0o700)
        self.change_auth(['node-01', '2', '99', '2', '3', 'y'])
        self.change_auth(['node-02', '2', 'amazon', '3', 'y'])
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
        self.change_auth(['node-01', '1', '', 'y'], [''])
        self.assertNotIn('controller_key_name', self.manager.load()['hosts']['node-01'])
        self.assertEqual(self.manager.load()['hosts']['node-02']['controller_key_name'], 'amazon')
        saved.unlink()
        with self.assertRaisesRegex(old.BackupError, 'named SSH key is missing'):
            self.manager.load()

    def test_named_key_management_rename_replace_remove_safely(self):
        self.vault_fixture()
        key = self.root / 'fixture-key-original'
        replacement = self.root / 'fixture-key-replacement'
        for path in (key, replacement):
            subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(path)], check=True)
        with mock.patch('builtins.input', side_effect=['amazon', str(key), 'y']), redirect_stdout(io.StringIO()):
            self.manager.run_action('named_keys', ui.Terminal())
        self.change_auth(['node-01', '2', 'amazon', '3', 'y'])
        self.change_auth(['node-02', '2', 'amazon', '3', 'y'])
        with mock.patch('builtins.input', return_value='y'), redirect_stdout(io.StringIO()):
            self.manager.run_action('9', ui.Terminal())
        before = self.manager.load()
        known = self.manager.known.read_bytes()
        vault = self.manager.credentials.read_bytes()
        raw = self.manager.managed.read_bytes()
        with mock.patch('builtins.input', side_effect=['1']), redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(old.BackupError, 'assigned to servers'):
                self.manager.run_action('remove_named_key', ui.Terminal())
        with mock.patch('builtins.input', side_effect=['1', 'aws', 'n']), redirect_stdout(io.StringIO()):
            self.manager.run_action('rename_named_key', ui.Terminal())
        self.assertEqual(self.manager.named_keys(), ['amazon'])
        self.assertEqual(self.manager.managed.read_bytes(), raw)
        with mock.patch('builtins.input', side_effect=['1', 'aws', 'y']), \
             mock.patch.object(self.manager, 'commit', side_effect=old.BackupError('Injected failure')), redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(old.BackupError, 'Injected failure'):
                self.manager.run_action('rename_named_key', ui.Terminal())
        self.assertEqual(self.manager.named_keys(), ['amazon'])
        self.assertEqual(self.manager.managed.read_bytes(), raw)
        with mock.patch('builtins.input', side_effect=['1', 'aws', 'y']), redirect_stdout(io.StringIO()):
            self.manager.run_action('rename_named_key', ui.Terminal())
        self.assertEqual(self.manager.named_keys(), ['aws'])
        self.assertEqual((self.manager.keyring / 'aws').read_bytes(), key.read_bytes())
        for name in ('node-01', 'node-02'):
            v = self.manager.load()['hosts'][name]
            self.assertEqual(v['controller_key_name'], 'aws')
            self.assertEqual(v['controller_login_private_key'], im.NAMED_KEY_PREFIX + 'aws')
            self.assertEqual(v['ansible_ssh_private_key_file'], im.NAMED_KEY_PREFIX + 'aws')
            self.assertEqual(v['server_id'], before['hosts'][name]['server_id'])
        self.assertEqual(self.manager.active_path(), self.manager.managed)
        raw = self.manager.managed.read_bytes()
        with mock.patch('builtins.input', side_effect=['1', str(replacement), 'n']), redirect_stdout(io.StringIO()):
            self.manager.run_action('replace_named_key', ui.Terminal())
        self.assertEqual((self.manager.keyring / 'aws').read_bytes(), key.read_bytes())
        with mock.patch('builtins.input', side_effect=['1', str(replacement), 'y']), redirect_stdout(io.StringIO()):
            self.manager.run_action('replace_named_key', ui.Terminal())
        self.assertEqual((self.manager.keyring / 'aws').read_bytes(), replacement.read_bytes())
        self.assertEqual(self.manager.managed.read_bytes(), raw)
        self.assertEqual(self.manager.known.read_bytes(), known)
        self.assertEqual(self.manager.credentials.read_bytes(), vault)
        self.assertTrue(key.exists())
        self.assertTrue(replacement.exists())
        self.change_auth(['node-01', '1', '', 'y'], [''])
        self.change_auth(['node-02', '1', '', 'y'], [''])
        with mock.patch('builtins.input', side_effect=['1', 'n']), redirect_stdout(io.StringIO()):
            self.manager.run_action('remove_named_key', ui.Terminal())
        self.assertEqual(self.manager.named_keys(), ['aws'])
        with mock.patch('builtins.input', side_effect=['1', 'y']), redirect_stdout(io.StringIO()):
            self.manager.run_action('remove_named_key', ui.Terminal())
        self.assertEqual(self.manager.named_keys(), [])
        self.assertEqual(self.manager.active_path(), self.manager.managed)

    def test_named_key_maintenance_blocks_unmanaged_references(self):
        key = self.root / 'fixture-key'
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)], check=True)
        with mock.patch('builtins.input', side_effect=['amazon', str(key), 'y']), redirect_stdout(io.StringIO()):
            self.manager.run_action('named_keys', ui.Terminal())
        (self.directory / 'host_vars').mkdir()
        (self.directory / 'host_vars/node-01.yml').write_text(
            'ansible_ssh_private_key_file: "' + im.NAMED_KEY_PREFIX + 'amazon"\n')
        for action in ('rename_named_key', 'remove_named_key', 'replace_named_key'):
            with mock.patch('builtins.input', side_effect=['1']), redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(old.BackupError, 'outside managed assignments'):
                    self.manager.run_action(action, ui.Terminal())
        self.assertEqual(self.manager.named_keys(), ['amazon'])

    def test_nested_ssh_menus_are_read_only_and_back_returns_to_parent(self):
        key = self.root / 'fixture-key'
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)], check=True)
        with mock.patch('builtins.input', side_effect=['amazon', str(key), 'y']), redirect_stdout(io.StringIO()):
            self.manager.run_action('named_keys', ui.Terminal())
        before = self.manager.managed.read_bytes()
        trust = self.manager.known.read_bytes()
        out = io.StringIO()
        with mock.patch('builtins.input', side_effect=['4', '1', '0', '2', '1', '2', '0', '0', '0', '0']), \
             mock.patch.object(ui.Terminal, 'interactive', new=False), redirect_stdout(out):
            self.manager.menu()
        value = out.getvalue()
        for label in ('SSH Key Management', 'SSH Trust Management', 'Manual Verification',
                      'Import SSH Key', 'Rename SSH Key', 'Replace SSH Key', 'Remove SSH Key',
                      'amazon', 'ED25519', 'Assigned servers', 'Verify Single Server',
                      'Import Verified Host Keys', 'Automatic Trust (Default)', 'PENDING'):
            self.assertIn(label, value)
        for label in ('Pin SSH host key', 'Server authentication', 'Import per-host key (legacy)',
                      'Pin status', key.read_text()):
            self.assertNotIn(label, value)
        self.assertEqual(self.manager.managed.read_bytes(), before)
        self.assertEqual(self.manager.known.read_bytes(), trust)

    def test_add_using_named_key_and_edit_preserves_auth(self):
        self.vault_fixture()
        key = self.root / 'fixture-key'
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)], check=True)
        with mock.patch('builtins.input', side_effect=['ovh', str(key), 'y']), redirect_stdout(io.StringIO()):
            self.manager.run_action('named_keys', ui.Terminal())
        # New server with an OVH login key, preset deployment/profiles, no manual
        # secrets, default functional memberships, optional metadata skipped.
        answers = ['new-server', '192.0.2.99', '3', 'DE', 'Frankfurt', 'VPS', '2', '3,11,16', '', '',
                   '', 'ubuntu', '2', '2', '3', 'y']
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
        answers = ['new-server', '', '', '', '', '', '', '', '', '', '', '', '0', 'y']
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
        with mock.patch('builtins.input', side_effect=['ovh', str(key), 'y']), redirect_stdout(io.StringIO()):
            self.manager.run_action('named_keys', ui.Terminal())
        before = self.manager.managed.read_bytes()
        (self.directory / 'host_vars').mkdir()
        (self.directory / 'host_vars/node-01.yml').write_text('ansible_private_key_file: /fixture/wrong-key\n')
        with self.assertRaisesRegex(old.BackupError, 'overrides the selected named SSH key'):
            self.change_auth(['node-01', '2', '2', '', 'y'])
        self.assertEqual(before, self.manager.managed.read_bytes())
        self.assertFalse(self.manager.credentials.exists())

    def test_profile_library_defaults_and_custom_override(self):
        self.assertIn('abuse_protected', self.manager.profiles()['deployment']['pasarguard_node'])
        self.assertNotIn('abuse_protected', self.manager.profiles()['deployment']['port_forward'])
        old.atomic_bytes(self.manager.custom, b'provider: {}\ndeployment: {}\nperformance: []\n', 0o600)
        self.assertIn('batch_1', self.manager.profiles()['maintenance'])
        before = self.manager.managed.read_bytes()
        with mock.patch('builtins.input', side_effect=['deployment', 'pasarguard_node', 'common,pasarguard_nodes', 'y']), redirect_stdout(io.StringIO()):
            self.manager.run_action('11', ui.Terminal())
        self.assertEqual(self.manager.profiles()['deployment']['pasarguard_node'], ['common', 'pasarguard_nodes'])
        self.assertEqual(before, self.manager.managed.read_bytes())

    def test_menu_navigation_search_details_and_safe_exit(self):
        before = self.manager.managed.read_bytes()
        out = io.StringIO()
        with mock.patch('builtins.input', side_effect=['1', '/', 'node-02', '1', '0',
                                                        '3', '1', '0', '0']), \
             mock.patch.object(ui.Terminal, 'interactive', new=False), redirect_stdout(out):
            self.manager.menu()
        value = out.getvalue()
        for label in ('Ansible Inventory Manager', ui.project_version(ROOT), 'Ansible core',
                      'Staged; not selected', '1 of 4 servers', 'Server details',
                      'Direct groups', 'Browse groups',
                      str(self.directory)):
            self.assertIn(label, value)
        self.assertNotIn('\x1b[', value)
        self.assertNotIn('Help & commands', value)
        self.assertEqual([item[0] for item in ui.HOME], ['1', '2', '3', '4', '5'])
        self.assertEqual(self.manager.managed.read_bytes(), before)
        self.assertFalse(self.manager.active.exists())

    def test_menu_numbered_hosts_and_cancelled_change(self):
        before = self.manager.managed.read_bytes()
        # Manage servers -> Rename -> choose first host -> decline commit -> back.
        with mock.patch('builtins.input', side_effect=['2', '4', '1', 'new-node', 'n', '0', '0']), \
             mock.patch.object(ui.Terminal, 'interactive', new=False), redirect_stdout(io.StringIO()):
            self.manager.menu()
        self.assertEqual(self.manager.managed.read_bytes(), before)
        # Now explicitly commit the rename; ID and address are preserved.
        with mock.patch('builtins.input', side_effect=['2', '4', '1', 'new-node', 'y', '0', '0']), \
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
            '99', '2',
            '+49', 'ZZ', 'de', 'Frankfurt\x1b[2J', 'Frankfurt',
            'VPS', '99', '5',
            '99', '3,4', '3,10,16',
            'meta_provider_aws', 'bad group', 'node-01', 'common,monitoring', 'common',
            'y', '8 cores', 'pool-1',
            'abc', '65536', '', ':back', '192.0.2.99', '2222',
            'root user', '', '99', '1', '', 'y',
        ]
        out = io.StringIO()
        with mock.patch('builtins.input', side_effect=answers) as prompts, \
             mock.patch.object(im.getpass, 'getpass', return_value=''), \
             mock.patch.object(ui.Terminal, 'interactive', new=False), redirect_stdout(out):
            self.manager.run_action('3', ui.Terminal())
        # Verify the same prompt is repeated immediately, not at form completion.
        asked = [call.args[0] for call in prompts.call_args_list]
        self.assertEqual(len(asked), len(answers))
        for first, last in ((0, 2), (3, 5), (6, 7), (8, 10), (11, 12),
                            (14, 15), (16, 18), (19, 23), (27, 30), (33, 34), (35, 36)):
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
        with mock.patch('builtins.input', side_effect=['lab-new', '192.0.2.99', '2', '+49', KeyboardInterrupt]), \
             mock.patch.object(im.getpass, 'getpass', return_value='fixture-secret'), \
             mock.patch.object(ui.Terminal, 'interactive', new=False), redirect_stdout(io.StringIO()):
            with self.assertRaises(KeyboardInterrupt):
                self.manager.run_action('3', ui.Terminal())
        self.assertEqual(self.manager.managed.read_bytes(), before)
        self.assertFalse(self.manager.credentials.exists())

    def test_edit_retry_retains_existing_connection_and_identity(self):
        before = self.manager.load()
        answers = ['9999', 'node-01', 'bad host', '', '99', '', '+49', 'FR', '', '', '', '', '', '', '65536', '', '', '0', 'y']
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
        with mock.patch('builtins.input', side_effect=[str(source), 'y']), redirect_stdout(io.StringIO()):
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

    def test_menu_activation_defaults_to_no_and_back_works(self):
        out = io.StringIO()
        with mock.patch('builtins.input', side_effect=['5', '2', '1', '', '0', '0', '0']), \
             mock.patch.object(ui.Terminal, 'interactive', new=False), redirect_stdout(out):
            self.manager.menu()
        self.assertIn('Selection unchanged', out.getvalue())
        self.assertFalse(self.manager.active.exists())

    def test_menu_activation_and_classic_point_to_readme(self):
        out = io.StringIO()
        with mock.patch('builtins.input', side_effect=['5', '2', '1', 'y', '1', 'y', '0', '0', '0']), \
             mock.patch.object(ui.Terminal, 'interactive', new=False), redirect_stdout(out):
            self.manager.menu()
        value = out.getvalue()
        self.assertIn('Managed YAML selected.', value)
        self.assertIn('Classic INI selected.', value)
        self.assertGreaterEqual(value.count('README.md'), 2)
        self.assertIn('ANSIBLE_INVENTORY', value)
        self.assertNotIn('Help & commands', value)
        self.assertFalse(self.manager.active.exists())

    def test_migration_wizard_fresh_cancel_stage_resume_without_pins(self):
        # New private synthetic inventory with no staged YAML or manager state.
        directory = self.root / 'fresh'
        directory.mkdir()
        original = self.manager.legacy.read_bytes()
        (directory / 'hosts.ini').write_bytes(original)
        fresh = im.Manager(directory)
        terminal = ui.Terminal()
        self.assertEqual(fresh.migration_state(), 'not_imported')
        with mock.patch('builtins.input', return_value=''), redirect_stdout(io.StringIO()):
            fresh.run_action('migration', terminal)
        self.assertFalse(fresh.managed.exists())
        self.assertFalse(fresh.active.exists())
        # Import is a separate confirmation; declining activation leaves a
        # validated staged candidate, never selects it implicitly.
        out = io.StringIO()
        with mock.patch('builtins.input', side_effect=['y', '']), redirect_stdout(out):
            fresh.run_action('migration', terminal)
        self.assertEqual(fresh.migration_state(), 'staged')
        staged = fresh.managed.read_bytes()
        before = fresh.load()
        self.assertTrue(all(ui.trust_label(v) == 'PENDING' for v in before['hosts'].values()))
        self.assertIn('Review managed YAML', out.getvalue())
        self.assertIn('Manual SSH host key verification is optional', out.getvalue())
        self.assertIn('Selection unchanged', out.getvalue())
        with mock.patch.object(fresh, 'import_ini', side_effect=AssertionError('Must not re-import')), \
             mock.patch('builtins.input', return_value='y'), redirect_stdout(io.StringIO()):
            fresh.run_action('migration', terminal)
        self.assertEqual(fresh.migration_state(), 'active')
        self.assertEqual(fresh.active_path(), fresh.managed)
        self.assertNotEqual(fresh.managed.read_bytes(), staged)
        after = fresh.load()
        self.assertEqual({n: v['server_id'] for n, v in before['hosts'].items()},
                         {n: v['server_id'] for n, v in after['hosts'].items()})
        self.assertTrue(all(ui.trust_label(v) == 'AUTOMATIC' for v in after['hosts'].values()))
        self.assertTrue(all((fresh.auto_known / v['server_id']).read_bytes() == b''
                            for v in after['hosts'].values()))
        self.assertEqual(fresh.legacy.read_bytes(), original)
        # A stale menu must not re-import or start a second migration.
        with self.assertRaisesRegex(old.BackupError, 'already selected'):
            fresh.run_action('migration', terminal)

    def test_migration_still_rejects_conflicting_effective_ssh_settings(self):
        # Optional pinning does not permit overriding managed trust or silently
        # marking an invalid candidate active.
        (self.directory / 'host_vars').mkdir()
        (self.directory / 'host_vars/node-01.yml').write_text(
            'ansible_ssh_common_args: "-o StrictHostKeyChecking=no"\n')
        before = self.manager.managed.read_bytes()
        pins = self.manager.known.read_bytes()
        with mock.patch('builtins.input', return_value='y'), redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(old.BackupError, 'override.*trust policy'):
                self.manager.run_action('migration', ui.Terminal())
        self.assertFalse(self.manager.active.exists())
        self.assertEqual(self.manager.managed.read_bytes(), before)
        self.assertEqual(self.manager.known.read_bytes(), pins)

    def test_migration_menu_state_and_compatibility_navigation(self):
        out = io.StringIO()
        with mock.patch('builtins.input', side_effect=['5', '1', '2', '1', 'y', '0', '0', '0']), \
             mock.patch.object(ui.Terminal, 'interactive', new=False), redirect_stdout(out):
            self.manager.menu()
        value = out.getvalue()
        for label in ('Inventory Tools', 'Validate Inventory', 'Validated managed YAML inventory',
                      'Migration & Compatibility', 'Resume YAML migration', 'Switch to Classic'):
            self.assertIn(label, value)
        self.assertNotIn('Migrate INI to YAML', value)
        self.assertNotIn('Import & migration', value)
        self.assertNotIn('Bulk import servers (CSV)', value)
        self.assertEqual(self.manager.active_path(), self.manager.managed)
        self.assertEqual([item[1] for item in ui.MIGRATION_OPTIONS['active']], ['Switch to Classic'])
        self.assertEqual([item[1] for item in ui.MIGRATION_OPTIONS['staged']], ['Resume YAML migration'])
        self.assertEqual([item[1] for item in ui.MIGRATION_OPTIONS['not_imported']], ['Migrate INI to YAML'])

    def test_csv_import_from_manage_servers(self):
        source = self.root / 'servers.csv'
        source.write_text('name,ip,port,provider,country,groups\n'
                          'node-demo,192.0.2.40,22,hetzner,DE,common\n')
        out = io.StringIO()
        with mock.patch('builtins.input', side_effect=['2', '2', str(source), 'y', '0', '0']), \
             mock.patch.object(ui.Terminal, 'interactive', new=False), redirect_stdout(out):
            self.manager.menu()
        self.assertIn('Bulk import servers (CSV)', out.getvalue())
        self.assertIn('Inventory change saved and validated.', out.getvalue())
        self.assertEqual(self.manager.load()['hosts']['node-demo']['ansible_host'], '192.0.2.40')
        self.assertEqual(im.memberships(self.manager.load(), 'node-demo'),
                         ['common', 'meta_country_de', 'meta_provider_hetzner'])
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
                    'Frankfurt', 'primary-pool', 'common', 'abuse_protected', 'PENDING']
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
