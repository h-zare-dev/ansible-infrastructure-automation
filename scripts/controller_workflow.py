#!/usr/bin/env python3
"""Local-only password-protected controller backup management.

Public operator entrypoints are Ansible playbooks. Never pass secrets in argv.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import datetime as dt
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import uuid

import controller_manager as old
import controller_inventory_backup as inventory_backup
from inventory_manager import inventory_lock

CODE = Path(__file__).resolve().parents[1]
MAX_ARCHIVE = 48 * 1024 * 1024
TELEGRAM_MAX = 19 * 1024 * 1024
NAME = re.compile(r"ansible-controller-\d{8}T\d{6}Z-[a-f0-9]{8}\.tar\.gz\.age")
SETTINGS = "backup/settings.json"
ENTRIES = set(old.FILES) | {SETTINGS}
SYSTEMD = Path("/etc/systemd/system")


def fail(message):
    raise old.BackupError(message)


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def regular(path, limit=old.MAX_FILE, private=False):
    if path.is_symlink() or not path.is_file():
        fail("Missing or unsafe file: " + path.name)
    info = path.stat()
    if info.st_nlink != 1 or info.st_size > limit:
        fail("Unsafe file size or link count: " + path.name)
    if private and (info.st_mode & 0o077 or info.st_uid != os.geteuid()):
        fail("Private file must be owned by the operator and mode 0600: " + path.name)
    return path.read_bytes()


def password(value):
    # PTY input must be printable and fit safely in the terminal line buffer.
    if not isinstance(value, str) or not 12 <= len(value) <= 256:
        fail("Recovery password must contain at least 12 characters (maximum 256).")
    if not value.strip() or not value.isprintable() or len(value.encode()) > 1024:
        fail("Recovery password contains unsupported control characters.")
    return value


def validate_settings(value):
    if not isinstance(value, dict) or set(value) != {
        "bot_token", "chat_id", "owner_id", "schedule", "revision"
    }:
        fail("Invalid backup configuration.")
    if not all(isinstance(v, str) for v in value.values()):
        fail("Invalid backup configuration values.")
    if any(value[key] for key in ("bot_token", "chat_id", "owner_id")):
        if not re.fullmatch(r"\d{4,20}:[A-Za-z0-9_-]{20,128}", value["bot_token"]):
            fail("Invalid Telegram bot token format.")
        if not re.fullmatch(r"-?[1-9]\d{0,19}", value["chat_id"]):
            fail("Telegram chat ID must be numeric.")
        if not re.fullmatch(r"[1-9]\d{0,19}", value["owner_id"]):
            fail("Authorized Telegram user ID must be positive and numeric.")
    if not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", value["schedule"]):
        fail("Backup schedule must be HH:MM UTC.")
    if not re.fullmatch(r"[a-f0-9]{32}", value["revision"]):
        fail("Invalid configuration revision.")
    return value


def age_crypt(source, dest, secret, *, decrypt=False):
    # age 1.2 reads passphrases from a controlling TTY. A private PTY
    # supplies the password without arguments, environment variables or logs.
    import pexpect

    password(secret)
    args = ["-d" if decrypt else "-p", "-o", str(dest), str(source)]
    env = {key: value for key, value in os.environ.items() if not key.startswith("AGE_")}
    env["LC_ALL"] = "C"
    child = pexpect.spawn(old.executable("age"), args, encoding="utf-8",
                          timeout=120, echo=False, env=env)
    try:
        child.expect(r"Enter passphrase[^\r\n]*:")
        if not child.waitnoecho(timeout=10):
            fail("age did not disable terminal echo.")
        child.sendline(secret)
        if not decrypt:
            child.expect(r"Confirm passphrase:")
            if not child.waitnoecho(timeout=10):
                fail("age did not disable terminal echo.")
            child.sendline(secret)
        child.expect(pexpect.EOF)
        child.close()
        if child.exitstatus != 0:
            fail("age decryption failed (wrong password or damaged archive)." if decrypt
                 else "age encryption failed.")
        dest.chmod(0o600)
    except (pexpect.ExceptionPexpect, OSError):
        fail("age operation failed or timed out; check password and archive.")
    finally:
        if not child.closed:
            child.close(force=True)


class Controller:
    def __init__(self, paths=None, *, code=CODE, unit="ansible-controller-backup"):
        self.paths = paths or old.Paths()
        self.code = Path(code)
        self.unit = unit
        self.settings_file = self.paths.config / "settings.json"
        self.password_file = self.paths.config / "recovery-password"
        self.history_file = self.paths.state / "history.json"
        self.recovery = self.paths.repository / "recovery"

    def guard(self):
        old.git_version(self.paths)

    @contextmanager
    def lock(self):
        old.ensure_private_dir(self.paths.state)
        fd = os.open(self.paths.state / "operation.lock",
                     os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                fail("Another controller backup operation is running.")
            yield
        finally:
            os.close(fd)

    def settings(self):
        return validate_settings(json.loads(regular(self.settings_file, private=True)))

    def secret(self):
        return password(regular(self.password_file, private=True).decode("utf-8"))

    def history(self):
        if not self.history_file.exists():
            return []
        rows = json.loads(regular(self.history_file, private=True))
        if not isinstance(rows, list):
            fail("Invalid backup history.")
        return rows

    def record(self, **row):
        rows = self.history()
        rows.append({"utc": now(), **row})
        old.atomic_bytes(self.history_file, json.dumps(rows[-50:]).encode(), 0o600)

    def configured(self):
        return self.settings_file.is_file() and self.password_file.is_file()

    def setup(self, request):
        self.guard()
        with self.lock():
            previous = self.settings() if self.settings_file.exists() else {}
            previous_secret = self.secret() if self.password_file.exists() else ""
            chosen = request.get("password", "")
            if chosen and chosen != request.get("confirm"):
                fail("Recovery passwords do not match.")
            secret = password(chosen or previous_secret)
            values = {}
            for key in ("bot_token", "chat_id", "owner_id", "schedule"):
                values[key] = str(request.get(key) or previous.get(key) or
                                  ("03:00" if key == "schedule" else ""))
            if not values["owner_id"] and values["chat_id"].isdigit():
                values["owner_id"] = values["chat_id"]
            unchanged = (all(previous.get(k) == v for k, v in values.items())
                         and secret == previous_secret)
            values["revision"] = previous.get("revision") if unchanged else uuid.uuid4().hex
            validate_settings(values)
            if not unchanged and (
                self.systemctl("is-enabled", self.unit + ".timer")[1] in ("enabled", "enabled-runtime")
                or self.systemctl("is-active", self.unit + ".timer")[1] == "active"
            ):
                fail("Disable automatic backup before changing settings; enable it again afterward.")
            if not unchanged:
                old.atomic_bytes(self.settings_file, json.dumps(values).encode(), 0o600)
                old.atomic_bytes(self.password_file, secret.encode(), 0o600)
            old.ensure_private_dir(self.recovery)
        if request.get("initial_backup", True):
            self.backup(upload=bool(values["bot_token"]))
        return "Backup configuration saved; password is never included in an archive."

    def manifest(self, dest, settings):
        data = {}
        for name in old.FILES:
            source = self.paths.target(name)
            data[name] = regular(source, private=name in {
                "inventory/group_vars/all/vault.yml", "credentials/vault_pass",
                "ssh/ansible_ssh_key"})
            if not data[name]:
                fail("Required file is empty: " + name)
        # Snapshot manager state under the same lock used by interactive writes.
        with inventory_lock(self.paths.repository / "inventory", shared=True):
            extras = inventory_backup.collect(self.paths)
            for name in sorted(extras):
                data[name] = inventory_backup.read_extra(self.paths, name)
        data[SETTINGS] = json.dumps(settings, sort_keys=True).encode()
        manifest = {
            "format": 3 if extras else 2, "created_utc": now(),
            "repository": "h-zare-dev/ansible-infrastructure-automation",
            "git_commit": old.git_version(self.paths),
            "files": {name: {"sha256": hashlib.sha256(blob).hexdigest(),
                             "size": len(blob)} for name, blob in data.items()},
        }
        with tarfile.open(dest, "w:gz") as archive:
            for name, blob in [("manifest.json", json.dumps(manifest).encode())] + [
                ("payload/" + name, blob) for name, blob in data.items()
            ]:
                info = tarfile.TarInfo(name)
                info.size, info.mode = len(blob), 0o600
                archive.addfile(info, io.BytesIO(blob))
        dest.chmod(0o600)
        return manifest

    def inspect(self, source, secret):
        regular(source, MAX_ARCHIVE)
        with tempfile.TemporaryDirectory(prefix="controller-read-", dir=self.paths.work_dir) as tmp:
            plain = Path(tmp) / "payload.tar.gz"
            age_crypt(source, plain, secret, decrypt=True)
            result = {}
            expected = {"manifest.json"} | {"payload/" + name for name in ENTRIES}
            # Iterate rather than extract; stop immediately on an unknown member.
            with tarfile.open(plain, "r|gz") as archive:
                for member in archive:
                    if ((member.name not in expected and
                         not (member.name.startswith("payload/") and inventory_backup.allowed(member.name[8:]))) or
                            member.name in result or not member.isfile() or not 0 <= member.size <= old.MAX_FILE or
                            len(result) >= 1031 or sum(map(len, result.values())) + member.size > MAX_ARCHIVE):
                        fail("Unexpected, duplicate or unsafe archive entry.")
                    data = archive.extractfile(member).read(old.MAX_FILE + 1)
                    if len(data) != member.size:
                        fail("Truncated archive entry.")
                    result[member.name] = data
            if not expected <= set(result):
                fail("Archive is missing required files.")
            manifest = json.loads(result.pop("manifest.json"))
            extras = {name[8:] for name in result} - ENTRIES
            inventory_backup.check_names(extras)
            if (manifest.get("format") != (3 if extras else 2) or
                    manifest.get("repository") != "h-zare-dev/ansible-infrastructure-automation" or
                    not re.fullmatch(r"[a-f0-9]{40,64}", manifest.get("git_commit", "")) or
                    set(manifest.get("files", {})) != ENTRIES | extras):
                fail("Unsupported archive manifest.")
            payload = {name: result["payload/" + name] for name in ENTRIES | extras}
            for name, blob in payload.items():
                if manifest["files"][name] != {
                    "size": len(blob), "sha256": hashlib.sha256(blob).hexdigest()
                }:
                    fail("Archive checksum mismatch.")
            validate_settings(json.loads(payload[SETTINGS]))
            return manifest, payload

    def backup(self, *, upload=True):
        self.guard()
        with self.lock():
            archive = None
            verified = False
            delivered = "not requested"
            pinned = "not requested"
            revision = None
            try:
                settings = self.settings()
                revision = settings["revision"]
                secret = self.secret()
                old.ensure_private_dir(self.paths.archives)
                with tempfile.TemporaryDirectory(prefix="controller-write-", dir=self.paths.work_dir) as tmp:
                    plain = Path(tmp) / "payload.tar.gz"
                    self.manifest(plain, settings)
                    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                    name = "ansible-controller-" + stamp + "-" + uuid.uuid4().hex[:8] + ".tar.gz.age"
                    partial = self.paths.archives / (name + ".partial")
                    try:
                        age_crypt(plain, partial, secret)
                        _, payload = self.inspect(partial, secret)
                        with self.validated(payload):
                            pass
                        verified = True
                        archive = self.paths.archives / name
                        os.replace(partial, archive)
                    finally:
                        partial.unlink(missing_ok=True)
                if upload:
                    delivered = "failed"
                    if not settings["bot_token"]:
                        fail("Telegram is not configured; encrypted local backup retained.")
                    if archive.stat().st_size > TELEGRAM_MAX:
                        fail("Archive exceeds Telegram download limit; encrypted local backup retained.")
                    api = Telegram(settings["bot_token"])
                    msg = api.upload(settings["chat_id"], archive)
                    delivered = "confirmed"
                    try:
                        if api.call("pinChatMessage", chat_id=settings["chat_id"],
                                    message_id=msg["message_id"], disable_notification=True) is not True:
                            fail("Telegram did not confirm pinning.")
                        pinned = "confirmed"
                    except old.BackupError:
                        pinned = "failed"
                self.record(operation="backup", result="success", archive=archive.name,
                            verified=verified, telegram=delivered, pin=pinned, revision=revision)
                print("Archive integrity: verified; Telegram: " + delivered + "; latest pin: " + pinned)
                return archive
            except Exception:
                self.record(operation="backup", result="failed",
                            archive=archive.name if archive else None, verified=verified,
                            telegram=delivered, pin=pinned, revision=revision)
                raise

    def list_local(self):
        roots = (self.recovery, self.paths.archives)
        result = []
        for root in roots:
            if root.is_dir() and not root.is_symlink():
                result.extend(str(p) for p in root.glob("*.tar.gz.age")
                              if p.is_file() and not p.is_symlink())
        return sorted(result, key=lambda p: (Path(p).name, p), reverse=True)

    def source(self, request):
        mode = request.get("source", "local")
        if mode == "local":
            available = self.list_local()
            choice = str(request.get("archive", "")).strip()
            if not choice:
                if not available:
                    fail("No local backup found in recovery/ or local archives.")
                return Path(available[0])
            if choice.isdigit() and 1 <= int(choice) <= len(available):
                return Path(available[int(choice) - 1])
            file = Path(choice)
            if not file.is_absolute():
                file = self.recovery / file
            return file
        if mode not in ("telegram-latest", "telegram-forward"):
            fail("Unknown restore source.")
        token = request.get("bot_token", "")
        chat = str(request.get("chat_id", ""))
        owner = str(request.get("owner_id", ""))
        if self.settings_file.exists():
            settings = self.settings()
            token = token or settings["bot_token"]
            chat = chat or settings["chat_id"]
            owner = owner or settings["owner_id"]
        if not re.fullmatch(r"\d{4,20}:[A-Za-z0-9_-]{20,128}", token):
            fail("A valid Telegram bot token is required.")
        api = Telegram(token)
        if mode == "telegram-latest":
            if not re.fullmatch(r"-?[1-9]\d{0,19}", chat):
                fail("Numeric backup chat ID required.")
            document = api.latest(chat)
        else:
            if not re.fullmatch(r"[1-9]\d{0,19}", owner):
                fail("Authorized Telegram user ID required.")
            document = api.forward(owner)
        old.ensure_private_dir(self.recovery)
        return api.download(document, self.recovery)

    @contextmanager
    def validated(self, payload, *, preserve_existing=False):
        """Check the real restored Vault, SSH keypair and aliases in tmpfs first."""
        with tempfile.TemporaryDirectory(prefix="controller-validate-", dir=self.paths.work_dir) as tmp:
            work = Path(tmp)
            stage = old.Paths(repository=work / "repo", home=work / "home", work_dir=work)
            for name in old.FILES:
                old.atomic_bytes(stage.target(name), payload[name], old.FILES[name][2])
            extras = set(payload) - ENTRIES
            for name in extras:
                old.atomic_bytes(inventory_backup.path_for(stage, name), payload[name], 0o600)
            old.repair(stage, vault_binary=old.executable("ansible-vault"))
            inventory_backup.validate_stage(stage, extras)
            original = self.paths.home / ".ssh/config"
            existing = (regular(original, private=True)
                        if preserve_existing and (original.exists() or original.is_symlink()) else None)
            target = stage.home / ".ssh/config"
            if existing is not None:
                # Preserve unmanaged directives; the role validates managed markers and aliases.
                text = existing
                if b"IdentityFile ~/.ssh/ansible_ssh_key" not in text:
                    text += b"\nHost *\n  IdentityFile ~/.ssh/ansible_ssh_key\n"
                old.atomic_bytes(target, text, 0o600)
            group = stage.repository / "inventory/group_vars/all"
            shutil.copyfile(self.code / "inventory/group_vars/all/vars.yml", group / "vars.yml")
            shutil.copyfile(self.code / "inventory/group_vars/ssh_ubuntu.yml",
                            group.parent / "ssh_ubuntu.yml")
            cfg = work / "ansible.cfg"
            cfg.write_text("[defaults]\n", encoding="utf-8")
            env = {k: v for k, v in os.environ.items() if not k.startswith("ANSIBLE_")}
            env.update(ANSIBLE_CONFIG=str(cfg), ANSIBLE_ROLES_PATH=str(self.code / "roles"))
            old.run_checked([old.executable("ansible-playbook"),
                             "-i", str(stage.repository / "inventory/hosts.managed.yml" if "inventory/.manager/active" in extras else stage.target("inventory/hosts.ini")),
                             "--vault-password-file", str(stage.target("credentials/vault_pass")),
                             str(self.code / "scripts/controller-aliases.yml"),
                             "-e", json.dumps({
                                 "controller_ssh_config_path": str(target),
                                 "controller_recovery_vars": str(group),
                             })], env=env)
            yield target.read_bytes(), existing

    def verify_or_restore(self, request, *, restore=False):
        self.guard()
        with self.lock():
            try:
                source = self.source(request)
                secret = password(request.get("password", ""))
                manifest, payload = self.inspect(source, secret)
                with inventory_lock(self.paths.repository / "inventory"), self.validated(payload, preserve_existing=restore) as (aliases, original_config):
                    if restore:
                        if request.get("confirm") != "RESTORE":
                            fail("Restore was not explicitly confirmed.")
                        targets = [(self.paths.target(name), payload[name], old.FILES[name][2])
                                   for name in old.FILES]
                        targets += [(inventory_backup.path_for(self.paths, name), payload[name], 0o600)
                                    for name in sorted(set(payload) - ENTRIES)]
                        targets += [(self.settings_file, payload[SETTINGS], 0o600),
                                    (self.password_file, secret.encode(), 0o600)]
                        if any(p.exists() or p.is_symlink() for p, _, _ in targets):
                            fail("Restore requires empty destinations; existing files were not overwritten.")
                        config = self.paths.home / ".ssh/config"
                        created = []
                        try:
                            for path, data, mode in targets:
                                old.ensure_private_dir(path.parent)
                                # Hard-link a staged file atomically, never replace an existing target.
                                with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
                                    temp = Path(handle.name)
                                    try:
                                        handle.write(data)
                                        handle.flush()
                                        os.fsync(handle.fileno())
                                        os.fchmod(handle.fileno(), mode)
                                        os.link(temp, path)
                                        created.append(path)
                                    finally:
                                        temp.unlink(missing_ok=True)
                            current = regular(config, private=True) if config.exists() or config.is_symlink() else None
                            if current != original_config:
                                fail("SSH config changed during restore.")
                            old.atomic_bytes(config, aliases, 0o600)
                        except Exception:
                            for path in created:
                                path.unlink(missing_ok=True)
                            raise
                self.record(operation="restore" if restore else "verify", result="success",
                            archive=source.name, verified=True,
                            revision=json.loads(payload[SETTINGS])["revision"])
                return ("Restore successful; SSH shortcuts rebuilt; automatic backup not enabled."
                        if restore else "Backup verified: manifest, SHA-256, Vault and SSH keypair.")
            except Exception:
                self.record(operation="restore" if restore else "verify", result="failed",
                            verified=False)
                raise


    @staticmethod
    def systemctl(*args, check=False):
        result = subprocess.run(["systemctl", *args], capture_output=True, text=True, check=False)
        if check and result.returncode:
            fail("Systemd operation failed: " + args[0])
        return result.returncode, result.stdout.strip()

    def units(self, schedule, lab=None, *, upload=True):
        paths = [sys.executable, str(self.code / "scripts/controller_workflow.py")]
        if lab:
            paths += ["--lab", str(lab)]
        paths += ["backup" if upload else "backup-local"]
        if not all(re.fullmatch(r"[A-Za-z0-9_./-]+", value) for value in paths):
            fail("Unsafe systemd execution path.")
        service = (
            "[Unit]\nDescription=Encrypted Ansible controller backup\n"
            "After=network-online.target\nWants=network-online.target\n\n"
            "[Service]\nType=oneshot\nUser=root\nWorkingDirectory=" + str(self.code) +
            "\nEnvironment=PATH=/opt/ansible-controller-venv/bin:/usr/local/bin:/usr/bin:/bin\n"
            "ExecStart=" + " ".join(paths) +
            "\nUMask=0077\nNoNewPrivileges=true\nPrivateTmp=true\n"
        )
        timer = ("[Unit]\nDescription=Daily encrypted Ansible controller backup\n\n"
                 "[Timer]\nOnCalendar=*-*-* " + schedule + ":00 UTC\n"
                 "Persistent=true\nRandomizedDelaySec=600\nUnit=" + self.unit +
                 ".service\n\n[Install]\nWantedBy=timers.target\n")
        return service, timer

    def enable(self, lab=None):
        self.guard()
        with self.lock():
            settings = self.settings()
            self.secret()
            history = self.history()
            if not any(row.get("result") == "success" and row.get("verified") and
                       row.get("revision") == settings["revision"] and
                       (row.get("telegram") == "confirmed" or row.get("operation") == "restore"
                        or (not settings["bot_token"] and row.get("operation") == "backup"))
                       for row in history):
                fail("Complete a verified backup or restore with current settings first.")
            service, timer = self.units(settings["schedule"], lab, upload=bool(settings["bot_token"]))
            # Do not chmod /etc/systemd/system through the private-directory helper.
            changed = False
            for suffix, content in ((".service", service), (".timer", timer)):
                path = SYSTEMD / (self.unit + suffix)
                if path.is_symlink():
                    fail("Unsafe systemd unit destination.")
                if not path.exists() or path.read_text() != content:
                    with tempfile.NamedTemporaryFile(dir=SYSTEMD, delete=False) as handle:
                        temp = Path(handle.name)
                        try:
                            handle.write(content.encode())
                            handle.flush()
                            os.fchmod(handle.fileno(), 0o644)
                            os.replace(temp, path)
                            changed = True
                        finally:
                            temp.unlink(missing_ok=True)
            self.systemctl("daemon-reload", check=True)
            enabled = self.systemctl("is-enabled", self.unit + ".timer")[1] == "enabled"
            active = self.systemctl("is-active", self.unit + ".timer")[1] == "active"
            if not enabled or not active:
                self.systemctl("enable", "--now", self.unit + ".timer", check=True)
                changed = True
            elif changed:
                self.systemctl("restart", self.unit + ".timer", check=True)
            return "changed" if changed else "unchanged"

    def disable(self):
        self.guard()
        with self.lock():
            timer = self.unit + ".timer"
            if (self.systemctl("is-enabled", timer)[1] != "enabled" and
                    self.systemctl("is-active", timer)[1] != "active"):
                return "unchanged"
            self.systemctl("disable", "--now", timer, check=True)
            return "changed"

    def status(self):
        try:
            settings = self.settings()
            self.secret()
            configured = True
        except (old.BackupError, OSError, ValueError):
            settings = None
            configured = False
        rows = self.history()
        files = sorted(self.paths.archives.glob("*.tar.gz.age")) if self.paths.archives.is_dir() else []
        last = next((r for r in reversed(rows) if r.get("operation") == "backup"), None)
        last_verify = next((r for r in reversed(rows) if r.get("verified")), None)
        required = sum(self.paths.target(name).is_file() and
                       not self.paths.target(name).is_symlink() for name in old.FILES)
        return {
            "configured": configured,
            "telegram_configured": bool(settings and settings["bot_token"]),
            "encryption": "age passphrase",
            "schedule_utc": settings["schedule"] if settings else None,
            "timer_enabled": self.systemctl("is-enabled", self.unit + ".timer")[1] or "not installed",
            "timer_active": self.systemctl("is-active", self.unit + ".timer")[1] or "inactive",
            "next_run": self.systemctl("show", self.unit + ".timer",
                                       "--property=NextElapseUSecRealtime", "--value")[1] or None,
            "last_backup": last, "last_verified": last_verify,
            "required_controller_files": str(required) + "/5",
            "local_archives": len(files), "local_bytes": sum(p.stat().st_size for p in files),
            "recent_history": rows[-10:],
        }


class Telegram:
    def __init__(self, token):
        self.token = token

    def call(self, method, **params):
        body = json.dumps(params).encode()
        return self.request(method, body, "application/json")

    def request(self, method, body, content_type):
        try:
            request = urllib.request.Request(
                "https://api.telegram.org/bot" + self.token + "/" + method,
                data=body, headers={"Content-Type": content_type}, method="POST")
            with urllib.request.urlopen(request, timeout=45) as response:
                reply = json.loads(response.read(2 * 1024 * 1024))
                if response.status != 200 or reply.get("ok") is not True:
                    fail("Telegram API rejected " + method + ".")
                return reply["result"]
        except Exception:
            fail("Telegram API failed: " + method + ". Check token, chat and bot access.")

    def upload(self, chat, archive):
        marker = uuid.uuid4().hex
        body = (
            f"--{marker}\r\nContent-Disposition: form-data; name=\"chat_id\"\r\n\r\n{chat}\r\n"
            f"--{marker}\r\nContent-Disposition: form-data; name=\"document\"; "
            f"filename=\"{archive.name}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        ).encode() + regular(archive, TELEGRAM_MAX) + f"\r\n--{marker}--\r\n".encode()
        message = self.request("sendDocument", body, "multipart/form-data; boundary=" + marker)
        if (not isinstance(message, dict) or not isinstance(message.get("message_id"), int) or
                str(message.get("chat", {}).get("id")) != chat):
            fail("Telegram did not confirm delivery to the configured chat.")
        document = self.document(message)
        if document["file_name"] != archive.name or document["file_size"] != archive.stat().st_size:
            fail("Telegram confirmed a different document.")
        return message

    @staticmethod
    def document(message):
        doc = message.get("document") if isinstance(message, dict) else None
        if (not isinstance(doc, dict) or not NAME.fullmatch(str(doc.get("file_name", ""))) or
                not isinstance(doc.get("file_id"), str) or
                not isinstance(doc.get("file_size"), int) or
                not 0 < doc["file_size"] <= TELEGRAM_MAX):
            fail("Telegram message does not contain a supported backup document.")
        return doc

    def latest(self, chat):
        result = self.call("getChat", chat_id=chat)
        if str(result.get("id")) != chat:
            fail("Telegram returned the wrong backup chat.")
        return self.document(result.get("pinned_message"))

    def forward(self, owner, timeout=180):
        # Dedicated bot only: do not remove webhooks or consume messages from
        # shared production bots. Accept a fresh private document from owner.
        start = int(time.time()) - 5
        deadline = time.monotonic() + timeout
        offset = 0
        while time.monotonic() < deadline:
            updates = self.call("getUpdates", offset=offset, timeout=10,
                                allowed_updates=["message"])
            for update in updates:
                offset = max(offset, int(update["update_id"]) + 1)
                msg = update.get("message", {})
                if (msg.get("date", 0) >= start and msg.get("chat", {}).get("type") == "private" and
                        str(msg.get("chat", {}).get("id")) == owner and
                        str(msg.get("from", {}).get("id")) == owner):
                    try:
                        return self.document(msg)
                    except old.BackupError:
                        continue
        fail("No authorized backup document received before timeout.")

    def download(self, document, directory):
        doc = self.document({"document": document})
        info = self.call("getFile", file_id=doc["file_id"])
        path = info.get("file_path", "")
        if (not isinstance(path, str) or not re.fullmatch(r"[A-Za-z0-9_./-]+", path) or
                any(part in ("", ".", "..") for part in path.split("/"))):
            fail("Telegram returned an unsafe download path.")
        try:
            url = "https://api.telegram.org/file/bot" + self.token + "/" + path
            with urllib.request.urlopen(url, timeout=45) as response:
                data = response.read(TELEGRAM_MAX + 1)
                if response.status != 200 or len(data) != doc["file_size"]:
                    fail("Incomplete Telegram download.")
        except Exception:
            fail("Telegram download failed or file is incomplete.")
        target = directory / doc["file_name"]
        if target.exists() or target.is_symlink():
            if regular(target, TELEGRAM_MAX) != data:
                fail("Local recovery file already exists with different content.")
        else:
            old.atomic_bytes(target, data, 0o600)
        return target


def production_or_lab(lab):
    if os.geteuid() != 0:
        fail("Run controller backup playbooks as root.")
    if not lab:
        if CODE != old.DEFAULT_REPO:
            fail("Production backup operations require /root/ansible-project on main.")
        return Controller()
    lab = Path(lab)
    if (lab.parent != Path("/root") or not re.fullmatch(r"ansible-backup-lab\.[A-Za-z0-9]+", lab.name)
            or lab.is_symlink() or not lab.is_dir() or lab.stat().st_uid != 0
            or lab.stat().st_mode & 0o077):
        fail("Use a root-only /root/ansible-backup-lab.XXXXXX test directory.")
    for name in ("repo", "home", "state", "config"):
        if (lab / name).is_symlink():
            fail("Unsafe lab directory.")
    return Controller(old.Paths(repository=lab / "repo", home=lab / "home",
                                state=lab / "state", config=lab / "config"),
                      unit="ansible-controller-backup-lab-" + lab.name.split(".")[-1])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lab")
    parser.add_argument("--development", action="store_true")
    parser.add_argument("command", choices=["setup", "backup", "backup-local", "verify", "restore",
                                           "status", "list", "enable", "disable", "fresh"])
    args = parser.parse_args()
    if args.development:
        home = Path("/root/.ansible-controller-development")
        if (os.geteuid() != 0 or args.lab or args.command != "fresh"
                or CODE != Path("/root/ansible-project-development")
                or Path.home() != home or home.is_symlink() or home.stat().st_mode & 0o077
                or old.run_checked(["git", "-C", str(CODE), "branch", "--show-current"]).strip() != b"development"):
            fail("Use the development installer for isolated fresh setup.")
        for path in (CODE / "inventory", CODE / "inventory/group_vars", CODE / "inventory/group_vars/all",
                     home / ".ssh", home / ".ansible"):
            if path.is_symlink():
                fail("Unsafe development controller directory.")
        old.fresh(old.Paths(repository=CODE, home=home), vault_binary=old.executable("ansible-vault"), development=True)
        return
    controller = production_or_lab(args.lab)
    request = json.load(sys.stdin) if args.command in ("setup", "verify", "restore") else {}
    if args.command == "setup":
        print(controller.setup(request))
    elif args.command in ("backup", "backup-local"):
        print("Encrypted backup: " + controller.backup(upload=args.command == "backup").name)
    elif args.command in ("verify", "restore"):
        print(controller.verify_or_restore(request, restore=args.command == "restore"))
    elif args.command == "status":
        print(json.dumps(controller.status(), indent=2))
    elif args.command == "list":
        for index, name in enumerate(controller.list_local(), 1):
            print(str(index) + ") " + name)
    elif args.command == "enable":
        print(controller.enable(args.lab))
    elif args.command == "disable":
        print(controller.disable())
    elif args.command == "fresh":
        controller.guard()
        old.fresh(controller.paths, vault_binary=old.executable("ansible-vault"))


if __name__ == "__main__":
    try:
        main()
    except old.BackupError as exc:
        # All BackupError strings are constructed without credentials.
        print("ERROR: " + str(exc), file=sys.stderr)
        sys.exit(1)
    except Exception:
        print("ERROR: Controller backup operation failed; sensitive details suppressed.", file=sys.stderr)
        sys.exit(1)
