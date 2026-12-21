"""Contracts for batched reads and optional optimization work."""
import unittest
from pathlib import Path

import yaml
from jinja2 import Environment

ROOT = Path(__file__).resolve().parents[2] / "roles/optimization"


def load(path):
    return yaml.safe_load((ROOT / path).read_text())


def task_named(tasks, name):
    return next(task for task in tasks if task["name"] == name)


class OptimizationExecution(unittest.TestCase):
    def test_normal_run_has_one_verification_and_no_legacy_cleanup(self):
        defaults = load("defaults/main.yml")
        self.assertFalse(defaults["optimization_migrate_servertools"])
        self.assertFalse(defaults["optimization_report_network_counters"])
        tasks = load("tasks/legacy.yml")
        env = Environment()
        env.filters["bool"] = bool
        for enabled, expected in ((False, ["verify.yml"]),
                                  (True, ["verify.yml", "migrate_servertools.yml", "verify.yml"])):
            selected = []
            for task in tasks:
                include = task.get("ansible.builtin.include_tasks")
                if include not in ("verify.yml", "migrate_servertools.yml"):
                    continue
                if "when" not in task or env.compile_expression(task["when"])(
                        optimization_migrate_servertools=enabled):
                    selected.append(include)
            self.assertEqual(selected, expected)

    def test_probe_is_batched_and_keys_are_complete(self):
        tasks = load("tasks/preflight.yml")
        keys = task_named(tasks, "Define ordered sysctl probe keys")["ansible.builtin.set_fact"]
        scalar = keys["optimization_scalar_sysctl_keys"]
        tcp = keys["optimization_tcp_buffer_keys"]
        self.assertEqual(len(set(scalar)), 15)
        self.assertEqual(tcp, ["net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem"])
        self.assertIn("net.netfilter.nf_conntrack_count", scalar)
        probe = task_named(tasks, "Probe current scalar sysctls and TCP buffer triples together")
        self.assertNotIn("loop", probe)
        self.assertFalse(probe["check_mode"])
        self.assertFalse(probe["changed_when"])
        argv = probe["ansible.builtin.command"]["argv"]
        self.assertEqual(Environment().compile_expression(argv[3:-3])(**keys),
                         ["sysctl", "-n"] + scalar + tcp)
        validate = task_named(tasks, "Require complete and numeric scalar probe results")
        self.assertEqual(len(validate["ansible.builtin.assert"]["that"]), 3)

    def test_verification_is_batched_but_network_guards_are_retained(self):
        tasks = load("tasks/verify.yml")
        values = task_named(tasks, "Build expected critical sysctl values")["ansible.builtin.set_fact"]
        self.assertEqual(len(values["optimization_verify_sysctls"]), 18)
        probe = task_named(tasks, "Read critical live sysctl values together")
        self.assertNotIn("loop", probe)
        self.assertFalse(probe["check_mode"])
        for name in ("Validate complete critical live sysctl values",
                     "Read and verify live conntrack hash buckets",
                     "Assert networking identity and resolver were not changed",
                     "Assert Docker containers were not restarted",
                     "Confirm Ansible can still reach the host"):
            self.assertIsNotNone(task_named(tasks, name))

    def test_counter_sampling_is_optional_but_conntrack_warning_remains(self):
        preflight = load("tasks/preflight.yml")
        report = load("tasks/report.yml")
        for tasks, name in ((preflight, "Capture network counters before tuning"),
                            (report, "Capture network counters after tuning")):
            self.assertEqual(task_named(tasks, name)["when"],
                             "optimization_report_network_counters | bool")
        self.assertIsNotNone(task_named(report, "Warn when live conntrack usage is high"))


if __name__ == "__main__":
    unittest.main()
