"""Offline deployment, rollback, forced transition and discovery regressions."""
from copy import deepcopy
import json
from pathlib import Path
import re
import sys
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / d) for d in ('scripts', 'playbooks/operations/library', 'roles/monitoring/library',
                                       'roles/infrastructure_audit/library')]
import deploy
import initial_password
import linux_audit as audit
import noc_snapshot as noc
import rollout


def sample():
    return dict(status='OK', sample_seconds=10, cpu=dict(busy_pct=5), memory=dict(used_pct=30),
                runtime=dict(container_started_at=[], median_tcp_rtt_ms=6),
                conntrack=dict(used_pct=22), softnet_deltas=dict(dropped=0),
                tcp_deltas=dict(retransmits_per_100_out_segments=1), default_route_interfaces=['eth0'],
                interfaces=dict(eth0=dict(rx_bps=123, tx_bps=789, rx_pps=3, tx_pps=4, tx_drops_delta=0,
                                          rx_drops_delta=0, qdisc=[dict(drops_total=0)])))


class Operations(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.manager = deploy.im.Manager(self.directory, self.directory / 'pass')
        self.args = SimpleNamespace(action='deploy', user=None, provider_user=False, settle=5, annotations=False, expired=False,
                                    tune=False, sudo_follows_login=False)
        self.op = deploy.Operation(self.manager, self.args, 'node', {'server_id': 'a'*32}, 'ubuntu', 'port_forward', 'b'*32)
        self.op.root = self.directory / 'op'

    def test_exact_targets_and_canary(self):
        hosts = {'one': {'server_pool': 'a'}, 'two': {'server_pool': 'a'}, 'three': {'server_pool': 'b'}}
        self.assertEqual(list(rollout.waves(list(hosts), hosts)), ['one', 'three', 'two'])
        for value in ('*', '', 'all', 'one,two,', 'one,one', 'one:two', 'one', 'monitor-only'):
            with self.assertRaises(deploy.Stop):
                deploy.select(value, hosts, {'one'})

    def test_change_detection(self):
        old = sample()
        new = deepcopy(old)
        self.assertEqual(rollout.compare(old, new), 'OK')
        new['interfaces']['eth0']['tx_bps'] *= 10
        self.assertEqual(rollout.compare(old, new), 'INCOMPARABLE')
        self.assertEqual(rollout.compare(old, {}), 'EVIDENCE_UNAVAILABLE')
        new = deepcopy(old)
        new['runtime']['median_tcp_rtt_ms'] = 35
        self.assertEqual(rollout.compare(old, new), 'DEGRADED')

    @patch('deploy.time.sleep')
    def test_degradation_rolls_back_only_current_change(self, sleep):
        for changed in (True, False):
            self.op.audit = Mock(side_effect=[sample(), {}, sample()])
            self.op.optimize = Mock(return_value='ADAPTIVE_CHANGED_' + self.op.job if changed else '')
            self.op.verify = Mock()
            with self.assertRaisesRegex(deploy.Stop, 'ROLLED_BACK' if changed else 'EVIDENCE_UNAVAILABLE'):
                self.op.tune()
            self.assertEqual([x.args[0] for x in self.op.optimize.call_args_list],
                             ['report', 'apply'] + (['rollback'] if changed else []))
            self.assertEqual(self.op.verify.call_count, 3 if changed else 2)

    @patch('deploy.subprocess.run')
    def test_receipt_requires_service_proof_and_redacts(self, run):
        for output, code in [(b'unreachable', 'DEPLOY_FAILED'), (b'HOST_IDENTITY_CHANGED', 'HOST_IDENTITY_CHANGED'),
                             (b'PASSWORD_REQUIRED', 'PASSWORD_REQUIRED')]:
            run.return_value = SimpleNamespace(returncode=0, stdout=('PREFLIGHT_OK_' + self.op.sid).encode() + b' ' + output + b' sensitive')
            with self.assertRaisesRegex(deploy.Stop, code):
                self.op.execute({})
            self.assertNotIn('sensitive', (self.op.root / 'receipt.json').read_text())
        run.return_value.stdout = ('PREFLIGHT_OK_' + self.op.sid + ' SERVICE_VERIFIED_' + self.op.sid + ' DISCOVERY_SYNC_RETRY').encode()
        self.op.execute({})
        self.assertEqual(self.op.receipt['outcome'], 'OK')
        self.assertEqual(self.op.receipt['discovery'], 'DISCOVERY_SYNC_RETRY')

    def test_changed_identity_stops_before_password_probe(self):
        # Exercise Ansible's SSH error handling, including its no_log censorship.
        # Only the discovery tasks run, with an inert executable and no network.
        play = yaml.safe_load((ROOT / 'playbooks/bootstrap-auto.yml').read_text())[0]
        play.pop('vars_files')
        stop = next(i for i, t in enumerate(play['tasks']) if t.get('register') == 'bootstrap_auto_password_probe')
        play['tasks'] = play['tasks'][:stop + 1]
        path = self.directory / 'probe.yml'
        path.write_text(yaml.safe_dump([play]))
        fake = self.directory / 'ssh'
        fake.write_text("#!/bin/sh\necho '@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!' >&2\n"
                        "echo 'Host key verification failed.' >&2\nexit 255\n")
        fake.chmod(0o700)
        params = dict(ansible_ssh_executable=str(fake), deploy_target='fixture', bootstrap_probe_command='true',
                      ansible_host_key_checking=True, vault_ansible_password='fixture-only')
        result = subprocess.run(['ansible-playbook', '-i', 'fixture,', str(path), '-e', json.dumps(params)],
                                cwd=ROOT, timeout=60, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('HOST_IDENTITY_CHANGED', result.stdout)
        self.assertNotIn(play['tasks'][-1]['name'], result.stdout)
        self.assertNotIn('fixture-only', result.stdout + result.stderr)

    @patch('deploy.subprocess.run')
    def test_preflight_precedes_rotation_and_keeps_dns_choice(self, run):
        self.args.dns = 'disabled'
        self.args.expired = True
        self.op.rotate = Mock()
        run.return_value = SimpleNamespace(returncode=2, stdout=b'DNS_PREFLIGHT_FAILED')
        with self.assertRaisesRegex(deploy.Stop, 'DNS_PREFLIGHT_FAILED'):
            self.op.execute({})
        self.op.rotate.assert_not_called()
        self.assertEqual(run.call_count, 1)
        self.assertEqual(json.loads(run.call_args.args[0][-1])['cloudflare_dns_mode'], 'disabled')
        self.assertNotIn('ANSIBLE_SSH_RETRIES', run.call_args.kwargs['env'])
        self.args.expired = False
        run.side_effect = [SimpleNamespace(returncode=0, stdout=('PREFLIGHT_OK_' + self.op.sid).encode()),
                           SimpleNamespace(returncode=2, stdout=b'NODE_KEY_MISMATCH')]
        with self.assertRaisesRegex(deploy.Stop, 'NODE_KEY_MISMATCH'):
            self.op.execute({})
        self.assertEqual(json.loads(run.call_args.args[0][-1])['cloudflare_dns_mode'], 'disabled')
        self.assertEqual(run.call_args.kwargs['env']['ANSIBLE_SSH_RETRIES'], '2')

    def test_dns_preflight_without_network(self):
        inv = self.directory / 'lab.ini'
        inv.write_text('[pasarguard_nodes]\nfixture ansible_connection=local server_id=fixture\n')
        for mode, ok in [('disabled', True), ('optional', True), ('required', False), ('typo', False)]:
            params = dict(deploy_target='fixture', common_api_key='example-private-value',
                          domain_suffix='test.invalid', cloudflare_dns_mode=mode)
            r = subprocess.run(['ansible-playbook', '-i', str(inv), 'playbooks/operations/deploy-preflight.yml',
                                '--limit', 'fixture', '-e', json.dumps(params)], cwd=ROOT, timeout=60,
                               capture_output=True, text=True)
            self.assertEqual(r.returncode == 0, ok, r.stdout + r.stderr)
            self.assertEqual('PREFLIGHT_OK_fixture' in r.stdout, ok)
            self.assertNotIn('example-private-value', r.stdout + r.stderr)

    def test_node_identity_and_credential_drift(self):
        sys.path.insert(0, str(ROOT / 'roles/pasarguard/library'))
        self.addCleanup(sys.path.pop, 0)
        import pasarguard_probe as probe
        path = self.directory / '.env'
        path.write_text('API_KEY= lab-value\n')
        config = dict(Image='pasarguard/node:latest', Env=['API_KEY=lab-value'],
                      Labels={'com.docker.compose.service': 'node',
                              'com.docker.compose.project.working_dir': str(self.directory)})
        item = dict(Name='/node', State=dict(Status='running'), Config=config)
        def inspect(argv, **kwargs):
            if argv[-1] != 'node':
                return SimpleNamespace(returncode=1)
            return SimpleNamespace(returncode=0, stdout=json.dumps([item]))
        def check(name=''):
            with patch.object(probe.subprocess, 'run', side_effect=inspect):
                return probe.probe('lab-value', name, 'pasarguard/node', path)
        self.assertEqual(check(), 'NODE_OK')
        self.assertEqual(check('node'), 'NODE_OK')
        for field, value, code in [('Name', '/node-exporter', 'NODE_NOT_FOUND'),
                                   ('State', {'Status': 'paused'}, 'NODE_NOT_READY')]:
            with patch.dict(item, {field: value}):
                self.assertEqual(check(), code)
        with patch.dict(config, Image='pasarguard/node-exporter:latest'):
            self.assertEqual(check(), 'NODE_NOT_FOUND')
        with patch.dict(config, Env=['API_KEY=stale']):
            self.assertEqual(check(), 'NODE_KEY_MISMATCH')
            with patch.dict(config, Labels={}):
                self.assertEqual(check(), 'NODE_KEY_MISMATCH_MANUAL')
        path.write_text('API_KEY=other\n')
        self.assertEqual(check(), 'NODE_KEY_MISMATCH')
        path.write_text('API_KEY=one\nAPI_KEY=two\n')
        self.assertEqual(check(), 'NODE_CONFIG_INVALID')

    def test_private_development_setup(self):
        import controller_manager as ctl
        paths = ctl.Paths(repository=self.directory / 'project', home=self.directory / 'home',
                          work_dir=self.directory)
        paths.repository.mkdir()
        with patch('getpass.getpass', side_effect=['', '', '', 'lab-pass', 'lab-pass']), patch('builtins.input', side_effect=AssertionError):
            ctl.fresh(paths, vault_binary='ansible-vault', development=True)
        vault = paths.repository / 'inventory/group_vars/all/vault.yml'
        self.assertTrue(vault.read_bytes().startswith(b'$ANSIBLE_VAULT;'))
        data = json.loads(ctl.run_vault(paths, 'ansible-vault', 'view', str(vault)))
        self.assertEqual(data['cloudflare_dns_mode'], 'disabled')
        self.assertEqual(data['monitoring_discovery_mode'], 'off')
        self.assertEqual(data['vault_domain_suffix'], 'test.invalid')
        self.assertEqual(len(data['vault_common_api_key']), 36)
        self.assertTrue(Path(data['vault_ssh_public_key_path']).is_relative_to(paths.home))
        with self.assertRaises(ctl.BackupError):
            ctl.fresh(paths, vault_binary='ansible-vault', development=True)

    def test_conntrack_sources(self):
        with patch.object(Path, 'read_text', return_value='drop insert_failed early_drop\n01 0a 02\n00 01 00'):
            self.assertEqual(audit.conntrack(), ('procfs', dict(drop=1, insert_failed=11, early_drop=2)))
        with patch.object(Path, 'read_text', side_effect=PermissionError()):
            self.assertEqual(audit.conntrack(), ('procfs', {}))
        with patch.object(Path, 'read_text', side_effect=FileNotFoundError()), patch.object(audit.shutil, 'which') as which:
            which.return_value = None
            self.assertEqual(audit.conntrack(), ('unsupported', {}))
            which.return_value = '/usr/sbin/conntrack'
            with patch.object(audit, 'command') as run:
                run.return_value = 'cpu=0 insert_failed=10 drop=1 early_drop=2\ncpu=1 drop=0 early_drop=3 insert_failed=2'
                self.assertEqual(audit.conntrack(), ('netlink', dict(drop=1, insert_failed=12, early_drop=5)))
                run.assert_called_once_with(which.return_value, '-S')
                for bad in (None, 'cpu=0 drop=1', 'broken'):
                    run.return_value = bad
                    self.assertEqual(audit.conntrack(), ('netlink', {}))

    def test_watch_only_tolerates_unsupported_event_counters(self):
        self.args.action = 'watch'
        self.op.verify = Mock()
        report = dict(status='UNKNOWN', conntrack=dict(counter_source='unsupported'),
                      findings=[dict(metric='conntrack_' + key, status='UNKNOWN') for key in audit.CT_COUNTERS])
        self.op.audit = Mock(return_value=report)
        report['findings'].append(dict(metric='conntrack_pct', status='OK'))
        self.op.execute({})
        self.assertEqual(self.op.receipt['health'], 'LIMITED')
        self.assertEqual(report['status'], 'UNKNOWN')
        for source in ('procfs', 'netlink', 'changed'):
            report['conntrack']['counter_source'] = source
            with self.assertRaisesRegex(deploy.Stop, 'WATCH_REVIEW'):
                self.op.execute({})
        report['conntrack']['counter_source'] = 'unsupported'
        for status in ('WARNING', 'CRITICAL', 'UNKNOWN'):
            report['status'] = status
            report['findings'][-1]['status'] = status
            with self.assertRaisesRegex(deploy.Stop, 'WATCH_REVIEW'):
                self.op.execute({})

    def test_expiry_exchange(self):
        prompts = ["root@lab's password: ", 'Current password: ', 'New password: ',
                   'Retype new password: ', 'passwd: password updated successfully\r\n']
        for prefix in ('', '\r', 'Welcome\r\n\r'):
            self.check_exchange([prefix + prompts[0], *prompts[1:]], True)
        for interrupt in ('Verification code: ', 'Unknown challenge: ', 'Account locked'):
            self.check_exchange(['\r' + prompts[0], interrupt], False)

    def check_exchange(self, prompts, success):
        messages = iter(prompts)
        def expect(patterns, timeout):
            msg = next(messages)
            return next(i for i, pattern in enumerate(patterns) if re.search(pattern, msg))
        child = Mock(expect=expect)
        self.assertEqual(initial_password.exchange(child, 'current', 'recovery'), success)
        self.assertEqual(child.sendline.call_count, 4 if success else 1)

    def test_rotation_stages_real_vault_before_ambiguous_result(self):
        self.manager.vault_file.write_text('fixture-only\n')
        self.manager.vault_file.chmod(0o600)
        self.op.play = Mock(side_effect=deploy.Stop('FAILED'))
        with self.assertRaisesRegex(deploy.Stop, 'ROTATION_REVIEW_REQUIRED'):
            self.op.rotate({}, 'current')
        data = self.manager.credentials.read_bytes()
        self.assertTrue(data.startswith(b'$ANSIBLE_VAULT;'))
        self.assertNotIn(b'pending_password', data)
        self.assertIsNotNone(self.manager.credential_update((self.op.sid, {'pending_password': None})))
        with self.assertRaisesRegex(deploy.Stop, 'ROTATION_REVIEW_REQUIRED'):
            self.op.execute(dict(vault_host_credentials={self.op.sid: {'pending_password': 'pending'}}))
        self.op.play.assert_called_once()

    def test_failed_delegate_never_writes_locally(self):
        inventory = self.directory / 'test.ini'
        inventory.write_text('[all]\nremote ansible_host=demo.invalid ansible_connection=deliberately_unavailable\n')
        path = self.directory / 'targets.json'
        path.write_text('previous')
        command = ['ansible-playbook', '-i', str(inventory), 'playbooks/operations/monitoring-targets.yml',
                   '-e', 'monitoring_discovery_mode=delegated monitoring_discovery_delegate=remote',
                   '-e', 'monitoring_targets_path=' + str(path)]
        result = subprocess.run(command, cwd=ROOT, timeout=60, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('DISCOVERY_SYNC_RETRY', result.stdout)
        self.assertEqual(path.read_text(), 'previous')

    def test_discovery(self):
        item = dict.fromkeys(noc.FIELDS, 'lab')
        item.update(address='2001:db8::5', port=9100, extra='ignored')
        snapshot = noc.render([item], True)
        self.assertEqual(json.loads(snapshot)[0]['targets'], ['[2001:db8::5]:9100'])
        self.assertNotIn(b'ignored', snapshot)
        for items in ([], [item, item], [dict(item, port=0)], [dict(item, address='bad address')]):
            with self.assertRaises(ValueError):
                noc.render(items, True)
        path = self.directory / 'file'
        self.assertTrue(noc.publish(path, snapshot))
        self.assertFalse(noc.publish(path, snapshot))
        noc.publish(path, noc.render([dict(item, instance='changed')], True))
        self.assertEqual((self.directory / 'file.previous').read_bytes(), snapshot)
