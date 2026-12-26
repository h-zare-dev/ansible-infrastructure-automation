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

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / d) for d in ('scripts', 'playbooks/operations/library', 'roles/monitoring/library')]
import deploy
import initial_password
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
            run.return_value = SimpleNamespace(returncode=0, stdout=output + b' sensitive')
            with self.assertRaisesRegex(deploy.Stop, code):
                self.op.execute({})
            self.assertNotIn('sensitive', (self.op.root / 'receipt.json').read_text())
        run.return_value.stdout = ('SERVICE_VERIFIED_' + self.op.sid + ' DISCOVERY_SYNC_RETRY').encode()
        self.op.execute({})
        self.assertEqual(self.op.receipt['outcome'], 'OK')
        self.assertEqual(self.op.receipt['discovery'], 'DISCOVERY_SYNC_RETRY')

    def test_expiry_exchange(self):
        prompts = ["root@lab's password: ", 'Current password: ', 'New password: ',
                   'Retype new password: ', 'passwd: password updated successfully\r\n']
        for interrupt in (None, 'Verification code: ', 'Unknown challenge: ', 'Account locked'):
            messages = iter(prompts if interrupt is None else [prompts[0], interrupt])
            def expect(patterns, timeout):
                msg = next(messages)
                return next(i for i, pattern in enumerate(patterns) if re.search(pattern, msg))
            child = Mock(expect=expect)
            self.assertEqual(initial_password.exchange(child, 'current', 'recovery'), interrupt is None)
            self.assertEqual(child.sendline.call_count, 1 if interrupt else 4)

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
