"""Offline contracts for the host-only network policy roles."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, call
import subprocess

import yaml

ROOT = Path(__file__).resolve().parents[2]
ROLE = ROOT / "roles/iran_ip_block"
SPEC = importlib.util.spec_from_file_location(
    "iran_block", ROLE / "files/iran-ip-block.py"
)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class NetworkPolicies(unittest.TestCase):
    def test_validate_and_collapse(self):
        self.assertEqual(MODULE.parse("8.8.8.0/25\n8.8.8.128/25\n", 4, 1),
                         ["8.8.8.0/24"])
        for value in ("0.0.0.0/0", "10.0.0.0/8", "2001:4860::/32", "bad"):
            with self.assertRaises(ValueError):
                MODULE.parse(value, 4, 1)
        with self.assertRaises(ValueError):
            MODULE.parse("8.8.8.0/24", 4)

    def test_only_owned_output_table(self):
        rules = MODULE.render([["8.8.8.0/24"], ["2001:4860::/32"]], True, ([], []))
        self.assertTrue(rules.startswith("delete table inet ansible_iran_block\n"))
        self.assertIn("hook output", rules)
        self.assertIn("ct direction reply return", rules)
        self.assertIn("ip daddr @iran_ipv4 drop", rules)
        self.assertIn("ip6 daddr @iran_ipv6 drop", rules)
        self.assertNotIn("allow_ipv4", rules)
        self.assertNotIn("allow_ipv6", rules)
        for forbidden in ("flush ruleset", "hook forward", "hook input"):
            self.assertNotIn(forbidden, rules)

    def test_allowlist_parse_render_and_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            allow_file = Path(directory) / "allowlist.txt"
            with patch.object(MODULE, "ALLOWLIST", allow_file):
                self.assertEqual(MODULE.read_allowlist(), ([], []))
                allow_file.write_text(
                    "# tunnel endpoints\n"
                    "8.8.8.8\n"
                    "1.1.1.0/25\n"
                    "1.1.1.128/25\n"
                    "2001:4860:4860::8888 # dns\n"
                )
                allow = MODULE.read_allowlist()
                self.assertEqual(allow, (["1.1.1.0/24", "8.8.8.8/32"], ["2001:4860:4860::8888/128"]))
                rules = MODULE.render([["8.8.8.0/24"], ["2001:4860::/32"]], False, allow)
                self.assertLess(
                    rules.index("ip daddr @allow_ipv4 return"),
                    rules.index("ip daddr @iran_ipv4 drop"),
                )
                self.assertLess(
                    rules.index("ip6 daddr @allow_ipv6 return"),
                    rules.index("ip6 daddr @iran_ipv6 drop"),
                )
                for bad in ("0.0.0.0/0", "10.0.0.1", "1.0.0.0/7", "2001::/15", "not-an-ip"):
                    allow_file.write_text(bad + "\n")
                    with self.assertRaises(ValueError):
                        MODULE.read_allowlist()

    def test_allowlist_reconciliation_and_idempotency(self):
        data = [["8.8.8.0/24"], ["2001:4860::/32"]]
        with tempfile.TemporaryDirectory() as directory:
            allow_file = Path(directory) / "allowlist.txt"
            allow_file.write_text("8.8.8.8/32\n")
            live_table = subprocess.CompletedProcess(
                ["nft"], 0,
                stdout=(
                    "table inet ansible_iran_block {\n"
                    "  chain output {\n"
                    "    ct direction reply return\n"
                    "    ip daddr @allow_ipv4 return\n"
                    "    ip daddr @iran_ipv4 drop\n"
                    "    ip6 daddr @iran_ipv6 drop\n"
                    "  }\n"
                    "}\n"
                ),
            )
            matching_set = subprocess.CompletedProcess(
                ["nft"], 0,
                stdout=json.dumps({"nftables": [{"set": {"elem": ["8.8.8.8"]}}]}),
            )
            drifted_set = subprocess.CompletedProcess(
                ["nft"], 0,
                stdout=json.dumps({"nftables": [{"set": {"elem": [
                    {"prefix": {"addr": "1.1.1.0", "len": 24}}
                ]}}]}),
            )
            with patch.object(MODULE, "ALLOWLIST", allow_file):
                with patch.object(MODULE, "nft", side_effect=[live_table, matching_set]):
                    self.assertFalse(MODULE.apply(data, data, True))
                with patch.object(MODULE, "nft", side_effect=[
                    live_table,
                    drifted_set,
                    subprocess.CompletedProcess(["nft"], 0),
                    subprocess.CompletedProcess(["nft"], 0),
                ]) as nft_mock:
                    self.assertTrue(MODULE.apply(data, data, True))
                    self.assertEqual(nft_mock.call_count, 4)
                allow_file.write_text("")
                with patch.object(MODULE, "nft", side_effect=[
                    live_table,
                    subprocess.CompletedProcess(["nft"], 0),
                    subprocess.CompletedProcess(["nft"], 0),
                ]) as nft_mock:
                    self.assertTrue(MODULE.apply(data, data, True))
                    self.assertEqual(nft_mock.call_count, 3)

    def test_live_allow_set_range_and_missing(self):
        range_payload = json.dumps({"nftables": [{"set": {"elem": [
            {"range": ["8.8.8.0", "8.8.8.1"]}
        ]}}]})
        with patch.object(MODULE, "nft", return_value=subprocess.CompletedProcess(
            ["nft"], 0, stdout=range_payload
        )):
            self.assertEqual(MODULE.live_allow_set("allow_ipv4", 4), ["8.8.8.0/31"])
        with patch.object(MODULE, "nft", return_value=subprocess.CompletedProcess(
            ["nft"], 1, stdout=""
        )):
            self.assertEqual(MODULE.live_allow_set("allow_ipv4", 4), [])

    def test_atomic_validation_before_apply(self):
        data = [["8.8.8.0/24"], ["2001:4860::/32"]]
        with patch.object(MODULE, "ALLOWLIST", Path("/nonexistent/allowlist.txt")):
            with patch.object(MODULE, "nft") as nft:
                self.assertTrue(MODULE.apply(data, None, False))
                rules = MODULE.render(data, False, ([], []))
                self.assertEqual(nft.call_args_list, [
                    call("-c", "-f", "-", input=rules, check=True),
                    call("-f", "-", input=rules, check=True),
                ])
            with patch.object(MODULE, "nft", side_effect=subprocess.CalledProcessError(1, "nft")) as nft:
                with self.assertRaises(subprocess.CalledProcessError):
                    MODULE.apply(data, None, False)
                self.assertEqual(nft.call_count, 1)

    def test_failed_download_preserves_cache(self):
        data = [["8.8.8.0/24"], ["2001:4860::/32"]]
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(MODULE, "STATE", Path(directory)), \
                 patch.object(MODULE, "exists", return_value=True), \
                 patch.object(MODULE, "read_cache", return_value=data), \
                 patch.object(MODULE, "fetch", side_effect=OSError), \
                 patch.object(MODULE, "apply", return_value=False) as apply, \
                 patch.object(MODULE.sys, "argv", ["update"]):
                MODULE.main()
                apply.assert_called_once_with(data, data, True)

    def test_group_scope_and_cleanup(self):
        from jinja2 import Environment, StrictUndefined

        tasks = yaml.safe_load((ROLE / "tasks/main.yml").read_text())
        env = Environment(undefined=StrictUndefined)
        env.filters["bool"] = bool
        enable = env.compile_expression(tasks[0]["when"])
        reconcile = tasks[-1]["block"]
        disable = env.compile_expression(reconcile[-1]["when"][0])
        probe = env.compile_expression(reconcile[-2]["when"])
        for groups in ([], ["common"], ["pasarguard_nodes"],
                       ["port_forward_nodes"],
                       ["pasarguard_nodes", "port_forward_nodes"]):
            for flag in (True, False):
                context = dict(group_names=groups, iran_ip_block_enabled=flag)
                expected = flag and bool(
                    set(groups) & {"pasarguard_nodes", "port_forward_nodes"})
                self.assertEqual(enable(**context), expected)
                self.assertEqual(disable(**context), not expected)
                self.assertEqual(probe(**context), not expected)
                for task in tasks[:-1] + reconcile[:2]:
                    self.assertEqual(env.compile_expression(task["when"])(**context),
                                     expected)
        cleanup = reconcile[-1]["block"]
        self.assertIn("iran-ip-block-update.timer", cleanup[0]["loop"])
        self.assertFalse(cleanup[0]["ansible.builtin.systemd_service"]["enabled"])
        self.assertTrue(cleanup[-1]["ansible.builtin.command"].endswith("--disable"))
        allowlist_task = next(
            task for task in tasks if task.get("name") == "Manage Iran IP block allowlist"
        )
        template = env.from_string(allowlist_task["ansible.builtin.copy"]["content"])
        self.assertEqual(
            template.render(iran_ip_block_allowlist=[]),
            "# Managed by Ansible (iran_ip_block_allowlist).\n",
        )
        self.assertEqual(
            template.render(iran_ip_block_allowlist=["8.8.8.8/32", "2001:4860:4860::8888/128"]),
            "# Managed by Ansible (iran_ip_block_allowlist).\n8.8.8.8/32\n2001:4860:4860::8888/128\n",
        )

    def test_ping_policy_contract(self):
        role = ROOT / "roles/ping_control"
        tasks = yaml.safe_load((role / "tasks/main.yml").read_text())
        policies = [task["ansible.posix.sysctl"] for task in tasks
                    if "ansible.posix.sysctl" in task]
        self.assertEqual({p["name"] for p in policies}, {
            "net.ipv4.icmp_echo_ignore_all", "net.ipv6.icmp.echo_ignore_all"})
        for policy in policies:
            self.assertTrue(policy["sysctl_set"])
            self.assertFalse(policy["reload"])
            self.assertIn("ping_control_action == 'block'", policy["value"])
        defaults = yaml.safe_load((role / "defaults/main.yml").read_text())
        self.assertIn("ping_action", defaults["ping_control_action"])


if __name__ == "__main__":
    unittest.main()
