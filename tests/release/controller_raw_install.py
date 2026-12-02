#!/usr/bin/env python3
"""Drive the real installer in a disposable Ubuntu container."""
from pathlib import Path
import shutil
import pexpect

child = pexpect.spawn("bash", ["/fixture/install-controller.sh"], encoding="utf-8",
                      timeout=900, echo=False)
try:
    child.expect(r"Choose \[1/2/3\]:")
    target = Path("/root/ansible-project/recovery/fixture.tar.gz.age")
    shutil.copyfile("/fixture/backup.tar.gz.age", target)
    target.chmod(0o600)
    child.sendline("2")
    child.expect_exact("Choose recovery source [1]")
    child.sendline("1")
    child.expect("Choose archive number or path")
    child.sendline("1")
    child.expect("Recovery password")
    child.sendline("fixture-only passphrase words")
    child.expect("Type RESTORE to authorize")
    child.sendline("RESTORE")
    child.expect("Enable automatic daily backup")
    child.sendline("")
    child.expect(pexpect.EOF)
    assert "bool" + " filter coerced invalid value" not in child.before
    child.close()
    assert child.exitstatus == 0, "Installer failed"
finally:
    if not child.closed:
        child.close(force=True)

assert "Canary" in Path("/root/ansible-project/inventory/hosts.ini").read_text()
assert "Host canary" in Path("/root/.ssh/config").read_text()
assert Path("/root/.ansible/vault_pass").stat().st_mode & 0o777 == 0o600
assert Path("/etc/ansible-controller-backup/recovery-password").stat().st_mode & 0o777 == 0o600
assert not Path("/etc/systemd/system/ansible-controller-backup.timer").exists()
print("Real installer and interactive recovery on raw Ubuntu: PASS")
