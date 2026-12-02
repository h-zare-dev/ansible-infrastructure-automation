#!/usr/bin/env python3
"""Exercise actual Ansible prompt plumbing with a safe recording backend."""
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

try:
    import pexpect
except ImportError:
    pexpect = None

ROOT = Path(__file__).resolve().parents[2]
PASSWORD = "  fixture-only recovery password  "
TOKEN = "123456:" + "fixture_" * 5
ARCHIVE = "/fixture/backup.tar.gz.age"

# No real Telegram or systemd operations: the backend checks the exact request
# received via stdin and records only which public action was invoked.
BACKEND = '''
import json
from pathlib import Path
import sys

spec = json.loads(Path(sys.argv[1]).read_text())
action = sys.argv[2]
if action == "list":
    print("1) /fixture/backup.tar.gz.age")
elif action == "enable":
    Path(spec["enabled_marker"]).touch()
    print("changed")
else:
    request = json.load(sys.stdin)
    if action != spec["action"] or request != spec["request"]:
        print("Fixture request did not match expected input.", file=sys.stderr)
        sys.exit(1)
    Path(spec["called_marker"]).touch()
    print("Fixture request accepted.")
'''


def request(source, **kwargs):
    return {"source": source, "archive": "", "bot_token": "", "chat_id": "",
            "owner_id": "", "password": PASSWORD, "confirm": "", **kwargs}


@unittest.skipUnless(pexpect and shutil.which("ansible-playbook"), "Ansible and pexpect required")
class RecoveryPrompts(unittest.TestCase):
    def exercise(self, action, expected, prompts, *, enable=False, extra=None, invalid=False):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            script = directory / "backend.py"
            script.write_text(BACKEND)
            called = directory / "called"
            enabled = directory / "enabled"
            spec = directory / "expected.json"
            spec.write_text(json.dumps({
                "action": action, "request": expected,
                "called_marker": str(called), "enabled_marker": str(enabled),
            }))
            varfile = directory / "vars.json"
            varfile.write_text(json.dumps({
                "controller_workflow_argv": [sys.executable, str(script), str(spec)],
                **(extra or {}),
            }))
            env = {k: v for k, v in os.environ.items() if not k.startswith("ANSIBLE_")}
            env.update(ANSIBLE_CONFIG=str(ROOT / "ansible.cfg"),
                       ANSIBLE_NOCOLOR="1", ANSIBLE_DEPRECATION_WARNINGS="true")
            child = pexpect.spawn("ansible-playbook", [
                "-i", "localhost,", str(ROOT / "playbooks/backup" / (action + ".yml")),
                "-e", "@" + str(varfile),
            ], cwd=str(ROOT), env=env, encoding="utf-8", timeout=60, echo=False)
            output = io.StringIO()
            child.logfile_read = output
            try:
                for prompt, answer in prompts:
                    child.expect_exact(prompt)
                    child.sendline(answer)
                child.expect(pexpect.EOF)
                child.close()
            finally:
                if not child.closed:
                    child.close(force=True)
            log = output.getvalue()
            # Do not log actual request contents even on assertion failure.
            self.assertNotIn(TOKEN, log, "Token appeared in playbook output")
            self.assertNotIn(PASSWORD, log, "Password appeared in playbook output")
            self.assertNotIn("filter coerced invalid value", log)
            if invalid:
                self.assertNotEqual(child.exitstatus, 0)
                self.assertIn("Invalid recovery source.", log)
                self.assertFalse(called.exists())
                self.assertFalse(enabled.exists())
            else:
                self.assertEqual(child.exitstatus, 0, "Interactive playbook failed")
                self.assertTrue(called.exists(), "Backend did not receive expected request")
                self.assertEqual(enabled.exists(), enable)

    def test_local_default_and_blank_timer(self):
        self.exercise("restore", request("local", archive="1", confirm="RESTORE"), [
            ("Choose recovery source [1]", ""),
            ("Choose archive number or path", "  1  "),
            ("Recovery password (output is hidden)", PASSWORD),
            ("Type RESTORE to authorize", "RESTORE"),
            ("Enable automatic daily backup", ""),
        ])

    def test_latest_menu_and_pasted_values(self):
        self.exercise("restore", request("telegram-latest", bot_token=TOKEN,
                                       chat_id="-10012345", confirm="RESTORE"), [
            ("Choose recovery source [1]", "  2  "),
            ("Telegram bot token", " " + TOKEN + " "),
            ("Backup chat ID", "  -10012345  "),
            ("Recovery password (output is hidden)", PASSWORD),
            ("Type RESTORE to authorize", "  RESTORE  "),
            ("Enable automatic daily backup", "  YES  "),
        ], enable=True)

    def test_forward_menu_and_explicit_no(self):
        self.exercise("restore", request("telegram-forward", bot_token=TOKEN,
                                       owner_id="12345", confirm="RESTORE"), [
            ("Choose recovery source [1]", "3"),
            ("Telegram bot token", TOKEN),
            ("Authorized private Telegram user ID", "12345"),
            ("Recovery password (output is hidden)", PASSWORD),
            ("Type RESTORE to authorize", "RESTORE"),
            ("Enable automatic daily backup", "no"),
        ])

    def test_verify_legacy_name(self):
        self.exercise("verify", request("local", archive=ARCHIVE), [
            ("Choose recovery source [1]", " LOCAL "),
            ("Choose archive number or path", ARCHIVE),
            ("Recovery password (output is hidden)", PASSWORD),
        ])

    def test_literal_paste_delimiters_and_existing_extra_vars(self):
        def paste(value):
            return "\x1b[200~" + value + "\x1b[201~"
        self.exercise("verify", request("telegram-latest", bot_token=TOKEN, chat_id="-10012345"), [],
                      extra={"controller_recovery_source": paste(" telegram-latest "),
                             "controller_recovery_token": paste(" " + TOKEN + " "),
                             "controller_recovery_chat": paste(" -10012345 "),
                             "controller_recovery_password": paste(PASSWORD)})

    def test_invalid_source_stops_before_backend(self):
        self.exercise("verify", {}, [("Choose recovery source [1]", "4")], invalid=True)


if __name__ == "__main__":
    unittest.main()
