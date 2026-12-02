#!/usr/bin/env python3
"""Contract checks for read-only PasarGuard certificate inspection."""
from pathlib import Path
import runpy
from types import SimpleNamespace
from unittest.mock import patch
import unittest
import yaml

ROOT = Path(__file__).resolve().parents[2]


def load(path):
    return yaml.safe_load((ROOT / path).read_text(encoding="utf-8"))


class PasarguardCertificateContracts(unittest.TestCase):
    def test_certificate_view_never_copies_or_outputs_private_key(self):
        play = load("playbooks/operations/show-pasarguard-certificate.yml")[0]
        self.assertEqual(play["hosts"], "pasarguard_nodes")
        self.assertFalse(play["gather_facts"])
        self.assertTrue(play["become"])
        self.assertIn("../../roles/pasarguard/defaults/main.yml", play["vars_files"])
        tasks = play["tasks"]
        self.assertTrue(any("ansible.builtin.stat" in t for t in tasks))
        self.assertTrue(any("ansible.builtin.assert" in t for t in tasks))
        self.assertFalse(any(
            any(op in t for op in (
                "ansible.builtin.fetch",
                "ansible.builtin.copy",
                "ansible.builtin.slurp",
                "ansible.builtin.shell",
                "ansible.builtin.template",
            ))
            for t in tasks
        ))
        commands = [t["ansible.builtin.command"] for t in tasks if "ansible.builtin.command" in t]
        self.assertEqual(len(commands), 2)
        for command in commands:
            argv = command["argv"]
            self.assertEqual(argv[:2], ["openssl", "x509"])
            self.assertIn("{{ pasarguard_cert_path }}", argv)
        self.assertIn("-outform", commands[1]["argv"])
        self.assertIn("PEM", commands[1]["argv"])
        self.assertIn("-fingerprint", commands[0]["argv"])
        self.assertIn("-dates", commands[0]["argv"])
        self.assertTrue(all(t["changed_when"] is False for t in tasks if "ansible.builtin.command" in t))
        self.assertFalse(any("ansible.builtin.pause" in t for t in tasks))
        self.assertFalse(any("ansible.builtin.debug" in t for t in tasks))
        self.assertIn("callback_plugins", (ROOT / "ansible.cfg").read_text())
        self.assertIn("callbacks_enabled", (ROOT / "ansible.cfg").read_text())
        self.assertFalse(any("ansible.builtin.fetch" in t for t in load("roles/pasarguard/tasks/main.yml")))

    def test_primary_ipv4_comes_only_from_inventory_without_remote_changes(self):
        play = load("playbooks/operations/show-pasarguard-certificate.yml")[0]
        task = play["tasks"][0]
        self.assertEqual(task["ansible.builtin.set_fact"]["pasarguard_certificate_primary_ipv4"],
                         "{{ ansible_host | default('') }}")
        self.assertFalse(task["ansible.builtin.set_fact"]["cacheable"])
        self.assertFalse(task["changed_when"])
        self.assertFalse(play["gather_facts"])

    def test_callback_keeps_primary_ipv4_separate_by_host_and_rejects_non_ipv4(self):
        callback = runpy.run_path(str(ROOT / "callback_plugins/pasarguard_certificate_output.py"))["CallbackModule"]()
        def result(host, task, action, data):
            return SimpleNamespace(
                _host=SimpleNamespace(get_name=lambda: host),
                _task=SimpleNamespace(get_name=lambda: task, action=action),
                _result=data,
            )

        def address(host, value):
            callback.v2_runner_on_ok(result(
                host, "Resolve primary inventory IPv4 for certificate display", "ansible.builtin.set_fact",
                {"ansible_facts": {"pasarguard_certificate_primary_ipv4": value}},
            ))

        def metadata(host):
            callback.v2_runner_on_ok(result(
                host, "Read certificate validity and SHA256 fingerprint on the node", "ansible.builtin.command",
                {"stdout": "notBefore=fixture\nnotAfter=fixture\nsha256 Fingerprint=fixture"},
            ))

        with patch.object(callback._display, "display") as display:
            address("node-a", "192.0.2.10")
            address("node-b", "198.51.100.11")
            address("node-c", "2001:db8::1")
            address("node-d", "host.example.invalid")
            metadata("node-b")
            metadata("node-a")
            metadata("node-c")
            metadata("node-d")
            output = [call.args[0] for call in display.call_args_list]
            self.assertEqual(len(output), 4)
            self.assertIn("node-b:\nPrimary IPv4: 198.51.100.11\n", output[0])
            self.assertNotIn("192.0.2.10", output[0])
            self.assertIn("node-a:\nPrimary IPv4: 192.0.2.10\n", output[1])
            self.assertIn("Primary IPv4: unavailable", output[2])
            self.assertNotIn("2001:db8::1", output[2])
            self.assertIn("Primary IPv4: unavailable", output[3])
            self.assertNotIn("host.example.invalid", output[3])
            callback.v2_playbook_on_play_start(None)
            metadata("node-a")
            self.assertIn("Primary IPv4: unavailable", display.call_args.args[0])

    def test_installer_keeps_api_key_out_of_task_logs(self):
        roles = load("roles/pasarguard/tasks/main.yml")
        self.assertIn("common_api_key", roles[0]["ansible.builtin.shell"])
        self.assertTrue(roles[0]["no_log"])
        self.assertFalse(any(t.get("no_log") for t in roles[1:]))

    def test_certificate_path_is_shared_default_without_controller_cache(self):
        defaults = load("roles/pasarguard/defaults/main.yml")
        self.assertEqual(defaults["pasarguard_cert_path"], "/var/lib/pg-node/certs/ssl_cert.pem")
        group_vars = load("inventory/group_vars/all/vars.yml")
        self.assertNotIn("pasarguard_cert_destination_dir", group_vars)
        assert "pasarguard_cert_destination_dir" not in (ROOT / "roles/pasarguard/tasks/main.yml").read_text()

    def test_abuse_firewall_script_path_is_not_duplicated(self):
        tasks = load("roles/abuse_firewall/tasks/main.yml")
        handler = load("roles/abuse_firewall/handlers/main.yml")
        cron = next(t for t in tasks if "ansible.builtin.cron" in t)
        template = next(t for t in tasks if "ansible.builtin.template" in t)
        self.assertEqual(template["ansible.builtin.template"]["dest"], "{{ abuse_firewall_script_path }}")
        self.assertEqual(cron["ansible.builtin.cron"]["job"], "{{ abuse_firewall_script_path }}")
        self.assertEqual(handler[0]["ansible.builtin.command"]["argv"], ["{{ abuse_firewall_script_path }}"])


if __name__ == "__main__":
    unittest.main()
