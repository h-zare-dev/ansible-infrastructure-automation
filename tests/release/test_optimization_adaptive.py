"""Unprivileged adaptive optimization contracts; no real sysctl writes."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    'optimization_adaptive', ROOT / 'roles/optimization/library/optimization_adaptive.py')
engine = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(engine)


def live_values():
    return {
        'net.core.rmem_max': '33554432',
        'net.core.wmem_max': '33554432',
        'net.core.rmem_default': '262144',
        'net.core.wmem_default': '262144',
        'net.ipv4.tcp_rmem': '4096 131072 33554432',
        'net.ipv4.tcp_wmem': '4096 65536 33554432',
        engine.CT: '262144', engine.COUNT: '28499',
        engine.TCP_MEM: '138240 184320 276480',
        engine.QDISC: 'fq', 'net.ipv4.tcp_moderate_rcvbuf': '1',
    }


class AdaptivePlanner(unittest.TestCase):
    def hardware(self, ram=11674, cpu=6, page=4096):
        return {'ram_mib': ram, 'logical_cpus': cpu, 'effective_cpus': cpu,
                'page_size_bytes': page, 'tcp_allocated_pages': 100,
                'fq_available': True, 'rx_queues': 1, 'tx_queues': 1}

    def test_group_precedence(self):
        for groups, expected in [
            ([], 'general'), (['pasarguard_nodes'], 'pasarguard_node'),
            (['pia_gateways'], 'pia_gateway'), (['haproxy'], 'haproxy'),
            (['gre_tunnels', 'port_forward_nodes'], 'gre_tunnel'),
            (['port_forward_nodes'], 'port_forward'),
            (['pasarguard_nodes', 'pia_gateways', 'haproxy'], 'pasarguard_pia'),
        ]:
            self.assertEqual(engine.profile_for('auto', groups, 'network-host')[0], expected)
        self.assertEqual(engine.profile_for('gre_tunnel', ['pasarguard_nodes'], 'vpn-node')[0],
                         'gre_tunnel')
        self.assertEqual(engine.profile_for('auto', [], 'vpn-node')[0], 'pasarguard_node')
        with self.assertRaises(ValueError):
            engine.profile_for('unknown', [], 'network-host')

    def test_ovh_de02_and_de04(self):
        a, sa = engine.plan(self.hardware(), {'connections': 28499, 'bandwidth_mbps': 400,
                                             'rtt_ms': 100}, live_values(), 'pasarguard_pia')
        b, sb = engine.plan(self.hardware(), {'connections': 12733}, live_values(), 'pasarguard_node')
        self.assertEqual(a['net.core.rmem_max'], str(16 * engine.MIB))
        self.assertEqual(b['net.core.rmem_max'], str(16 * engine.MIB))
        self.assertGreater(sa['application_reserve_mib'], sb['application_reserve_mib'])
        self.assertNotIn(engine.TCP_MEM, a)
        self.assertNotIn(engine.QDISC, a)
        self.assertGreaterEqual(int(a[engine.CT]), int(live_values()[engine.CT]))

    def test_hardware_boundaries_and_profiles(self):
        for ram in (1024, 1536, 1537, 2048, 4096, 6144, 6145, 8191, 8192,
                    12288, 16384, 16385, 24576, 24577, 32768, 65536, 131072):
            for cpu in (1, 2, 4, 6, 16, 64):
                for profile in engine.PROFILES:
                    with self.subTest(ram=ram, cpu=cpu, profile=profile):
                        desired, summary = engine.plan(self.hardware(ram, cpu),
                                                       {}, live_values(), profile)
                        if profile not in engine.ENDPOINTS:
                            self.assertFalse(set(engine.BUFFER_KEYS) & desired.keys())
                        for key in engine.BUFFER_KEYS[4:]:
                            if key in desired:
                                vec = list(map(int, desired[key].split()))
                                self.assertEqual(vec, sorted(vec))
                                self.assertEqual(vec[-1], int(desired['net.core.rmem_max']))
                        self.assertGreaterEqual(int(desired[engine.CT]), 262144)
                        if cpu <= 2:
                            self.assertLessEqual(summary['tcp_socket_max_candidate_mib'], 8)

    def test_memory_page_sizes_and_constraints(self):
        for page in (4096, 16384, 65536):
            desired, summary = engine.plan(self.hardware(page=page), {}, live_values(),
                                           'pasarguard_pia', 'budget')
            pages = list(map(int, desired[engine.TCP_MEM].split()))
            self.assertEqual(pages, sorted(pages))
            self.assertLessEqual(pages[-1] * page, summary['tcp_global_budget_candidate_bytes'])
            self.assertLess(summary['tcp_global_budget_candidate_bytes'] - pages[-1] * page, page)
        h = self.hardware(65536, 64)
        h.update(cgroup_memory_mib=2048, effective_cpus=2)
        _, summary = engine.plan(h, {}, live_values(), 'pasarguard_pia')
        self.assertLessEqual(summary['tcp_socket_max_candidate_mib'], 8)
        self.assertEqual(summary['effective_ram_mib'], 2048)
        self.assertEqual(summary['effective_cpus'], 2)

    def test_missing_features_and_overrides(self):
        live = live_values()
        del live['net.ipv4.tcp_rmem']
        h = self.hardware()
        h.update(tcp_allocated_pages=None, fq_available=False)
        desired, _ = engine.plan(h, {}, live, 'haproxy', 'budget', 'persist_only')
        self.assertFalse(set(engine.BUFFER_KEYS) & desired.keys())
        self.assertNotIn(engine.TCP_MEM, desired)
        self.assertNotIn(engine.QDISC, desired)
        desired, _ = engine.plan(self.hardware(), {'tcp_max_mib': 8},
                                  live_values(), 'pasarguard_pia')
        self.assertEqual(desired['net.core.rmem_max'], str(8 * engine.MIB))
        with self.assertRaises(ValueError):
            engine.plan(self.hardware(), {'tcp_max_mib': -8}, live_values(), 'haproxy')

    def test_bdp_can_influence_large_hosts(self):
        h = self.hardware(65536, 16)
        low, _ = engine.plan(h, {}, live_values(), 'haproxy')
        high, _ = engine.plan(h, {'bandwidth_mbps': 4000, 'rtt_ms': 100},
                              live_values(), 'haproxy')
        self.assertGreater(int(high['net.core.rmem_max']), int(low['net.core.rmem_max']))

    def test_conntrack_never_shrinks_or_flushes(self):
        live = live_values()
        live[engine.CT] = '1048576'
        live[engine.COUNT] = '500000'
        desired, summary = engine.plan(self.hardware(1024, 1), {'tracked_connections': 300000},
                                       live, 'port_forward')
        self.assertEqual(desired[engine.CT], '1048576')
        self.assertTrue(any('budget' in warning for warning in summary['warnings']))

    def test_qdisc_preservation_and_persist_only(self):
        h = self.hardware()
        for active in ('pfifo_fast', 'mq', 'htb', 'cake', 'fq'):
            h['active_qdisc'] = active
            for queues in (1, 8):
                h['rx_queues'] = queues
                desired, _ = engine.plan(h, {}, live_values(), 'haproxy')
                self.assertNotIn(engine.QDISC, desired)
                self.assertNotIn('net.core.netdev_budget', desired)
                desired, _ = engine.plan(h, {}, live_values(), 'haproxy', qdisc_mode='persist_only')
                self.assertEqual(desired[engine.QDISC], 'fq')

    def test_profile_edit_preserves_unmanaged_lines(self):
        old = engine.MARKER + '\nnet.ipv4.ip_forward = 1\nnet.core.rmem_max = 33554432\n'
        desired = {'net.core.rmem_max': '16777216'}
        new = engine.update_profile(old, desired)
        self.assertIn('net.ipv4.ip_forward = 1', new)
        self.assertEqual(new.count('net.core.rmem_max'), 1)
        self.assertEqual(engine.update_profile(new, desired), new)
        with self.assertRaises(ValueError):
            engine.update_profile('# unmanaged\n', desired)


class AdaptiveTransaction(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        directory = Path(self.temp.name)
        self.path = directory / 'profile.conf'
        self.backup = directory / 'profile.conf.json'
        self.before = engine.MARKER + '\nnet.ipv4.ip_forward = 1\n'
        self.path.write_text(self.before)
        self.live = live_values()

        def reads(keys):
            return {key: self.live[key] for key in keys if key in self.live}

        def writes(values):
            self.live.update(values)

        for name, value in {
            'PROFILE_DIR': directory, 'BACKUP_DIR': directory,
            'file_state': lambda path: path.read_text() if path.exists() else None,
            'private_backup': lambda path: None, 'read_live': reads,
            'write_live': writes, 'identity': lambda iface: ['unchanged'],
            'conflicts': lambda path, desired: [],
            'probe': lambda facts: AdaptivePlanner().hardware(),
        }.items():
            patcher = patch.object(engine, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.params = dict(sysctl_file=str(self.path), mode='apply',
                           profile='pasarguard_pia', groups=[], legacy_profile='network-host',
                           hardware={}, hints={}, tcp_memory_policy='preserve', qdisc_mode='preserve')

    def test_report_check_apply_repeat_and_rollback(self):
        original = dict(self.live)
        self.assertFalse(engine.reconcile(dict(self.params, mode='report'), False)[0])
        self.assertTrue(engine.reconcile(self.params, True)[0])
        self.assertEqual(self.path.read_text(), self.before)
        self.assertFalse(self.backup.exists())
        self.assertEqual(self.live, original)
        self.assertTrue(engine.reconcile(self.params, False)[0])
        self.assertEqual(self.live['net.core.rmem_max'], str(16 * engine.MIB))
        content = self.backup.read_text()
        self.assertFalse(engine.reconcile(self.params, False)[0])
        self.assertEqual(self.backup.read_text(), content)
        self.assertEqual(self.backup.stat().st_mode & 0o777, 0o600)
        rollback = dict(self.params, mode='rollback')
        self.assertTrue(engine.reconcile(rollback, True)[0])
        self.assertNotEqual(self.path.read_text(), self.before)
        self.assertTrue(engine.reconcile(rollback, False)[0])
        self.assertEqual(self.live, original)
        self.assertEqual(self.path.read_text(), self.before)
        self.assertFalse(engine.reconcile(rollback, False)[0])

    def test_failed_apply_restores_previous_values(self):
        original = dict(self.live)
        calls = 0

        def fail_once(values):
            nonlocal calls
            calls += 1
            self.live.update(values)
            if calls == 1:
                raise ValueError('simulated partial write')

        with patch.object(engine, 'write_live', fail_once):
            with self.assertRaisesRegex(ValueError, 'previous settings restored'):
                engine.reconcile(self.params, False)
        self.assertEqual(self.live, original)
        self.assertEqual(self.path.read_text(), self.before)

    def test_conflict_blocks_apply(self):
        with patch.object(engine, 'conflicts', return_value=['different.conf: net.core.rmem_max']):
            with self.assertRaisesRegex(ValueError, 'Conflicting persistent'):
                engine.reconcile(self.params, False)
        self.assertFalse(self.backup.exists())

    def test_rollback_rejects_file_drift(self):
        engine.reconcile(self.params, False)
        self.path.write_text(self.path.read_text() + '# external edit\n')
        with self.assertRaisesRegex(ValueError, 'file drifted'):
            engine.reconcile(dict(self.params, mode='rollback'), False)


if __name__ == '__main__':
    unittest.main()
