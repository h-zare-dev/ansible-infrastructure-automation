#!/usr/bin/env python3
"""Real age passphrases, local restore, fake Telegram and timer contracts."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import controller_manager as old  # noqa: E402
import controller_workflow as flow  # noqa: E402

FIXTURE_PASSWORD = "fixture-only passphrase words"
CONFIG = {
    "password": FIXTURE_PASSWORD, "confirm": FIXTURE_PASSWORD,
    "bot_token": "123456:" + "fixture_" * 5,
    "chat_id": "-10012345", "owner_id": "12345",
    "schedule": "23:59", "initial_backup": False,
}


def fixture(root):
    paths = old.Paths(repository=root / "repo", home=root / "home",
                      state=root / "state", config=root / "config",
                      work_dir=root / "work")
    paths.work_dir.mkdir(parents=True, mode=0o700)
    paths.repository.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main", str(paths.repository)], check=True)
    (paths.repository / ".gitignore").write_text(
        (ROOT / ".gitignore").read_text())
    subprocess.run(["git", "-C", str(paths.repository), "add", ".gitignore"], check=True)
    subprocess.run(["git", "-C", str(paths.repository), "-c", "user.name=CI",
                    "-c", "user.email=ci@example.invalid", "commit", "-qm", "fixture"], check=True)
    return paths


def create_fresh(paths):
    with mock.patch("builtins.input", side_effect=["example.invalid", ""]), \
         mock.patch.object(old.getpass, "getpass", side_effect=[
             "initial-fixture", "sudo-fixture", "cf-fixture", "api-fixture",
             "vault-fixture", "vault-fixture"]), redirect_stdout(io.StringIO()):
        old.fresh(paths, vault_binary="ansible-vault")
    paths.target("inventory/hosts.ini").write_text(
        "[common]\nCanary ansible_user=ubuntu ansible_host=127.0.0.1\n")


def tools_available():
    return all(shutil.which(x) for x in ("age", "ssh-keygen", "ansible-vault", "ansible-playbook"))


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.paths = fixture(self.root / "source")
        self.controller = flow.Controller(self.paths)

    def test_setup_preserves_settings_and_rejects_bad_password(self):
        with mock.patch.object(flow.Controller, "systemctl", return_value=(1, "disabled")):
            self.controller.setup(CONFIG)
            first = self.controller.settings()
            self.controller.setup({"initial_backup": False})
            self.assertEqual(self.controller.settings(), first)
            with self.assertRaisesRegex(old.BackupError, "match"):
                self.controller.setup({"password": "other strong password", "confirm": "wrong"})
            with self.assertRaisesRegex(old.BackupError, "12 characters"):
                self.controller.setup({"password": "short", "confirm": "short"})
        self.assertEqual(self.controller.password_file.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.controller.settings_file.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(FIXTURE_PASSWORD, self.controller.settings_file.read_text())

    def test_recovery_password_length_boundaries(self):
        for size in (0, 11, 257):
            with self.subTest(size=size):
                with self.assertRaisesRegex(old.BackupError, "12 characters"):
                    flow.password("x" * size)
        for size in (12, 16, 256):
            with self.subTest(size=size):
                self.assertEqual(flow.password("x" * size), "x" * size)
        with self.assertRaises(old.BackupError):
            flow.password("x" * 11 + "\n")

    @unittest.skipUnless(tools_available(), "real age and Ansible required")
    def test_minimum_length_password_backup_and_restore(self):
        minimum = "fixture-" + "1234"
        self.assertEqual(len(minimum), 12)
        create_fresh(self.paths)
        with mock.patch.object(flow.Controller, "systemctl", return_value=(1, "disabled")):
            with self.assertRaisesRegex(old.BackupError, "12 characters"):
                self.controller.setup({"password": minimum[:-1], "confirm": minimum[:-1],
                                       "initial_backup": False})
            self.assertFalse(self.controller.password_file.exists())
            self.controller.setup({"password": minimum, "confirm": minimum, "initial_backup": False})
        archive = self.controller.backup(upload=False)
        request = {"source": "local", "archive": str(archive),
                   "password": minimum, "confirm": "RESTORE"}
        self.assertIn("verified", self.controller.verify_or_restore(request))
        recovered = flow.Controller(fixture(self.root / "minimum-restored"))
        self.assertIn("Restore successful", recovered.verify_or_restore(request, restore=True))
        self.assertEqual(recovered.secret(), minimum)
        for name in old.FILES:
            self.assertEqual(recovered.paths.target(name).read_bytes(), self.paths.target(name).read_bytes())

    @unittest.skipUnless(tools_available(), "real age and Ansible required")
    def test_managed_format_three_backup_restores_pins_and_inventory(self):
        import inventory_manager as im
        create_fresh(self.paths)
        manager = im.Manager(self.paths.repository / "inventory", self.paths.target("credentials/vault_pass"))
        manager.import_ini()
        candidate = manager.load()
        # The local fixture's generated key is used only as a synthetic host key.
        public = " ".join(self.paths.target("ssh/ansible_ssh_key.pub").read_text().split()[:2])
        with mock.patch("builtins.input", side_effect=[public, im.fingerprint(public)]):
            manager.pin(candidate, "Canary")
        manager.commit(candidate, im.digest(manager.managed.read_bytes()))
        # Register a distinct disposable login key and select it while retaining
        # the independently verified synthetic host identity.
        import inventory_ui as ui
        login_key = self.root / "provider-fixture"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(login_key)], check=True)
        with mock.patch("builtins.input", side_effect=["amazon", str(login_key), "YES"]), redirect_stdout(io.StringIO()):
            manager.run_action("named_keys", ui.Terminal())
        with mock.patch("builtins.input", side_effect=["Canary", "2", "2", "3", "YES"]), redirect_stdout(io.StringIO()):
            manager.run_action("8", ui.Terminal())
        old.atomic_bytes(manager.active, b"managed\n", 0o600)
        old.atomic_bytes(manager.selector, b'{"mode":"automatic","vault_password_file":null}\n', 0o600)
        with mock.patch.object(flow.Controller, "systemctl", return_value=(1, "disabled")):
            self.controller.setup({"password": FIXTURE_PASSWORD, "confirm": FIXTURE_PASSWORD,
                                   "initial_backup": False})
        archive = self.controller.backup(upload=False)
        manifest, payload = self.controller.inspect(archive, FIXTURE_PASSWORD)
        self.assertEqual(manifest["format"], 3)
        self.assertIn("inventory/.manager/known_hosts", payload)
        self.assertIn("inventory/.manager/default-selector.json", payload)
        self.assertIn("inventory/.manager/named_keys/amazon", payload)
        self.assertIn("inventory/group_vars/all/host_credentials.yml", payload)
        recovered = flow.Controller(fixture(self.root / "managed-restored"))
        request = {"source": "local", "archive": str(archive), "password": FIXTURE_PASSWORD, "confirm": "RESTORE"}
        self.assertIn("Restore successful", recovered.verify_or_restore(request, restore=True))
        restored = im.Manager(recovered.paths.repository / "inventory", recovered.paths.target("credentials/vault_pass"))
        self.assertEqual(restored.managed.read_bytes(), manager.managed.read_bytes())
        self.assertEqual(restored.known.read_bytes(), manager.known.read_bytes())
        self.assertEqual(restored.named_keys(), ["amazon"])
        self.assertEqual((restored.keyring / "amazon").read_bytes(), login_key.read_bytes())
        self.assertEqual((restored.keyring / "amazon").stat().st_mode & 0o777, 0o600)
        self.assertEqual(restored.credentials.read_bytes(), manager.credentials.read_bytes())
        self.assertEqual(restored.load()["hosts"]["Canary"]["controller_key_name"], "amazon")
        self.assertEqual(restored.active_path(), restored.managed)
        self.assertEqual(restored.selector.read_bytes(), manager.selector.read_bytes())
        self.assertEqual(restored.default_selection()["vault_password_file"], restored.vault_file)

    def test_local_only_setup_and_timer_command(self):
        with mock.patch.object(flow.Controller, "systemctl", return_value=(1, "disabled")):
            self.controller.setup({"password": FIXTURE_PASSWORD, "confirm": FIXTURE_PASSWORD,
                                   "initial_backup": False})
            self.assertFalse(self.controller.status()["telegram_configured"])
        service, timer = self.controller.units("03:00", upload=False)
        self.assertIn(" backup-local\n", service)
        self.assertIn("03:00:00 UTC", timer)

    @unittest.skipUnless(tools_available(), "real age and Ansible required")
    def test_real_password_backup_verify_restore_and_telegram_failure(self):
        create_fresh(self.paths)
        with mock.patch.object(flow.Controller, "systemctl", return_value=(1, "disabled")):
            self.controller.setup(CONFIG)
        settings = self.controller.settings()
        with mock.patch.object(flow.Telegram, "upload", return_value={"message_id": 7}), \
             mock.patch.object(flow.Telegram, "call", return_value=True):
            archive = self.controller.backup(upload=True)
        self.assertTrue(archive.read_bytes().startswith(b"age-encryption.org/v1"))
        self.assertNotIn(FIXTURE_PASSWORD.encode(), archive.read_bytes())
        self.assertEqual(self.controller.history()[-1]["telegram"], "confirmed")
        self.assertEqual(self.controller.history()[-1]["pin"], "confirmed")
        manifest, payload = self.controller.inspect(archive, FIXTURE_PASSWORD)
        self.assertEqual(manifest["format"], 2)
        self.assertEqual(set(payload), flow.ENTRIES)
        self.assertEqual(json.loads(payload[flow.SETTINGS]), settings)
        self.assertNotIn(FIXTURE_PASSWORD.encode(), b"".join(payload.values()))
        with self.assertRaises(old.BackupError):
            self.controller.inspect(archive, "incorrect long fixture password")
        damaged = self.root / "damaged.tar.gz.age"
        damaged.write_bytes(archive.read_bytes()[:-32])
        with self.assertRaises(old.BackupError):
            self.controller.inspect(damaged, FIXTURE_PASSWORD)
        request = {"source": "local", "archive": str(archive),
                   "password": FIXTURE_PASSWORD, "confirm": "RESTORE"}
        self.assertIn("verified", self.controller.verify_or_restore(request))
        for mode, selector in (("telegram-latest", "latest"), ("telegram-forward", "forward")):
            destination = flow.Controller(fixture(self.root / mode))
            telegram_request = {**request, "source": mode,
                                "bot_token": CONFIG["bot_token"],
                                "chat_id": CONFIG["chat_id"], "owner_id": CONFIG["owner_id"]}
            with mock.patch.object(flow.Telegram, selector, return_value={"fixture": True}), \
                 mock.patch.object(flow.Telegram, "download", return_value=archive):
                self.assertIn("Restore successful",
                              destination.verify_or_restore(telegram_request, restore=True))
            self.assertEqual(destination.settings(), settings)
        recovered_paths = fixture(self.root / "recovered")
        recovered = flow.Controller(recovered_paths)
        self.assertIn("Restore successful", recovered.verify_or_restore(request, restore=True))
        for name in old.FILES:
            self.assertEqual(recovered_paths.target(name).read_bytes(), self.paths.target(name).read_bytes())
        self.assertEqual(recovered.settings(), settings)
        self.assertEqual(recovered.secret(), FIXTURE_PASSWORD)
        self.assertIn("Host canary", (recovered_paths.home / ".ssh/config").read_text())
        self.assertIn("canary.example.invalid", (recovered_paths.home / ".ssh/config").read_text())
        with self.assertRaisesRegex(old.BackupError, "empty destinations"):
            recovered.verify_or_restore(request, restore=True)
        with mock.patch.object(flow.Telegram, "upload", side_effect=old.BackupError("fixture failure")):
            with self.assertRaises(old.BackupError):
                self.controller.backup(upload=True)
        self.assertEqual(self.controller.history()[-1]["telegram"], "failed")
        self.assertEqual(len(list(self.paths.archives.glob("*.tar.gz.age"))), 2)
        with mock.patch.object(flow.Controller, "systemctl", return_value=(1, "disabled")):
            status = self.controller.status()
        self.assertEqual(status["last_backup"]["result"], "failed")
        self.assertNotIn(settings["bot_token"], json.dumps(status))
        self.assertNotIn(FIXTURE_PASSWORD, json.dumps(status))

    def test_telegram_latest_forward_authorization_and_download(self):
        api = flow.Telegram(CONFIG["bot_token"])
        name = "ansible-controller-20261202T165744Z-1234abcd.tar.gz.age"
        data = b"encrypted fixture bytes"
        doc = {"file_name": name, "file_id": "fixture-file", "file_size": len(data)}
        with mock.patch.object(api, "call", return_value={"id": -10012345, "pinned_message": {"document": doc}}):
            self.assertEqual(api.latest("-10012345"), doc)
        current = int(time.time())
        unauthorized = {"update_id": 1, "message": {"date": current,
                       "chat": {"type": "private", "id": 999}, "from": {"id": 999},
                       "document": doc}}
        authorized = {"update_id": 2, "message": {"date": current,
                     "chat": {"type": "private", "id": 12345}, "from": {"id": 12345},
                     "document": doc}}
        with mock.patch.object(api, "call", side_effect=[[unauthorized], [authorized]]) as calls, \
             mock.patch.object(flow.time, "time", return_value=current):
            self.assertEqual(api.forward("12345"), doc)
            self.assertEqual(calls.call_args_list[1].kwargs["offset"], 2)
        with mock.patch.object(api, "call", return_value=[]):
            with self.assertRaisesRegex(old.BackupError, "authorized"):
                api.forward("12345", timeout=0)
        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.status = 200
        response.read.return_value = data
        with mock.patch.object(api, "call", return_value={"file_path": "documents/file_1.age"}), \
             mock.patch.object(flow.urllib.request, "urlopen", return_value=response):
            target = api.download(doc, self.root)
            self.assertEqual(target.read_bytes(), data)
        with mock.patch.object(api, "call", return_value={"file_path": "../bad"}):
            with self.assertRaisesRegex(old.BackupError, "unsafe"):
                api.download(doc, self.root)
        with self.assertRaises(old.BackupError):
            api.document({"document": {**doc, "file_name": "../bad.age"}})

    @unittest.skipUnless(tools_available(), "real age and Ansible required")
    def test_semantically_invalid_archive_does_not_restore(self):
        create_fresh(self.paths)
        with mock.patch.object(flow.Controller, "systemctl", return_value=(1, "disabled")):
            self.controller.setup(CONFIG)
        self.paths.target("credentials/vault_pass").write_text("wrong fixture password")
        with self.assertRaises(old.BackupError):
            self.controller.backup(upload=False)
        # Build a cryptographically intact but semantically invalid archive to
        # prove that restore independently rejects it before writing targets.
        plain = self.root / "invalid-payload.tar.gz"
        archive = self.root / "invalid-backup.tar.gz.age"
        self.controller.manifest(plain, self.controller.settings())
        flow.age_crypt(plain, archive, FIXTURE_PASSWORD)
        target = flow.Controller(fixture(self.root / "invalid-target"))
        with self.assertRaises(old.BackupError):
            target.verify_or_restore({"source": "local", "archive": str(archive),
                                      "password": FIXTURE_PASSWORD, "confirm": "RESTORE"}, restore=True)
        self.assertTrue(all(not target.paths.target(name).exists() for name in old.FILES))
        self.assertFalse(target.settings_file.exists())
        self.assertEqual(target.history()[-1]["result"], "failed")

    def test_timer_enable_disable_idempotency_and_schedule(self):
        directory = self.root / "systemd"
        directory.mkdir()
        state = {"enabled": False, "active": False}

        def systemctl(*args, **kwargs):
            if args[0] == "is-enabled":
                return 0, "enabled" if state["enabled"] else "disabled"
            if args[0] == "is-active":
                return 0, "active" if state["active"] else "inactive"
            if args[0] == "enable":
                state.update(enabled=True, active=True)
            if args[0] == "disable":
                state.update(enabled=False, active=False)
            return 0, ""

        with mock.patch.object(flow, "SYSTEMD", directory), \
             mock.patch.object(flow.Controller, "systemctl", side_effect=systemctl):
            self.controller.setup(CONFIG)
            with self.assertRaisesRegex(old.BackupError, "verified"):
                self.controller.enable()
            self.controller.record(operation="backup", result="success", verified=True,
                                   telegram="confirmed", revision=self.controller.settings()["revision"])
            self.assertEqual(self.controller.enable(), "changed")
            self.assertEqual(self.controller.enable(), "unchanged")
            self.assertIn("23:59:00 UTC", (directory / (self.controller.unit + ".timer")).read_text())
            self.assertIn("controller_workflow.py", (directory / (self.controller.unit + ".service")).read_text())
            self.assertNotIn(FIXTURE_PASSWORD, (directory / (self.controller.unit + ".service")).read_text())
            self.assertEqual(self.controller.disable(), "changed")
            self.assertEqual(self.controller.disable(), "unchanged")

    def test_lock_rejects_concurrent_operation(self):
        with self.controller.lock():
            with self.assertRaisesRegex(old.BackupError, "Another"):
                with self.controller.lock():
                    self.fail("overlapping operation entered")


if __name__ == "__main__":
    unittest.main()
