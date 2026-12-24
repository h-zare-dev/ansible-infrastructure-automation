# Production controller: password-protected backup and disaster recovery

Managed inventory adds optional format-3 archives; see [Infrastructure Foundation recovery](infrastructure-foundation.md#a1--ssh-trust-and-credentials). Existing format-2 archives remain compatible.

The seven public playbooks in **playbooks/backup/** run locally only. The
production target remains /root/ansible-project on main. Never use these
commands to modify /opt/sql_backup or managed servers.

## Install from a raw Ubuntu controller

    apt-get update
    apt-get install -y git
    git clone -b main https://github.com/h-zare-dev/ansible-infrastructure-automation.git /root/ansible-project
    cd /root/ansible-project
    bash install.sh

Alternatively download scripts/install-controller.sh directly from the
reviewed main branch and run it as root. The installer installs the pinned
Ansible Core, collections, age, OpenSSH and the PTY helper before showing
Fresh / Restore / Exit. It refuses dirty or unexpected production checkouts.
Recovery files inside recovery/ are ignored by Git. The installer does not
run any remote provisioning playbook.

## Commands (run from project root as root)

    ansible-playbook playbooks/backup/setup.yml
    ansible-playbook playbooks/backup/backup.yml
    ansible-playbook playbooks/backup/backup.yml -e controller_backup_upload=false
    ansible-playbook playbooks/backup/verify.yml
    ansible-playbook playbooks/backup/restore.yml
    ansible-playbook playbooks/backup/auto-backup-enable.yml
    ansible-playbook playbooks/backup/auto-backup-disable.yml
    ansible-playbook playbooks/backup/status.yml

Setup prompts for a recovery password (at least 12 characters, preferably
six or more randomly chosen words), confirmation, a dedicated Telegram bot
token, numeric chat ID, authorized private user ID and daily UTC time
(default 03:00). Blank fields keep existing values; on first setup all three
Telegram fields can be blank for local-only backup and automatic local backup.
Disable the timer before
changing settings and re-enable after confirming a new backup. Setup offers
the first encrypted, verified backup (upload when Telegram is configured);
the timer is enabled separately.

The recovery password is different from the Ansible Vault password. No
private age identity is required for new backups. The password is stored
in /etc/ansible-controller-backup/recovery-password (root-owned 0600) because
unattended encryption requires it. It is never in the archive, Telegram,
command arguments or logs. Keep a strong independent copy in a password
manager. Root compromise still exposes credentials on the controller.
Losing the recovery password means losing access to its backups. Changing
it only affects future backups; retain old passwords securely as needed.
The age command uses its standard passphrase mode with a private PTY.

The local archive directory is /var/lib/ansible-controller-backup/archives/.
Every new backup is decrypted and checked (including Vault and SSH) before
upload. Encrypted archive upload must be confirmed by Telegram. The local archive
is retained on failure. No automatic deletion is performed. Backups and
restores are serialized with a local lock.

## Restore on a clean controller

For local restore, put the downloaded .tar.gz.age archive into
/root/ansible-project/recovery/ (create it with mode 0700 if needed before
running install.sh). The installer sets the restored Vault password path for
new root login sessions; for the current shell it prints the export command.
The installer or restore.yml lists local archives and
accepts a number, custom path or blank for newest. No recovery key file is
needed. Restore and Verify share a numbered source menu: 1 = local (default),
2 = latest pinned Telegram backup, 3 = forwarded Telegram backup. The
existing source names remain accepted, including the noninteractive
controller_recovery_source extra variable. Pressing Enter at the automatic
backup question leaves the timer disabled. Pasted routing values and tokens
are normalized; recovery password whitespace is preserved.

For Telegram restore choose:

- telegram-latest: supply bot token and backup chat ID; fetch the latest
  pinned backup document in the dedicated chat. The bot tries to pin each
  successful upload; it needs the appropriate pin permission. If the pin
  fails, status records it separately and forwarding still works.
- telegram-forward: supply bot token and your authorized numeric Telegram
  user ID; forward the desired backup document in a private chat with the
  bot after the prompt. Only a fresh document sent by that user is accepted.
  Use a dedicated bot without a webhook or another getUpdates consumer.
  The Bot API cannot search arbitrary chat history.

Telegram restore needs the token (and chat or user ID) even on a new
controller; keep them accessible separately. The password is entered only
in the server terminal. Download is limited to 19 MiB conservatively under
the standard Bot API 20 MB limit. Larger backups remain local and report
upload failure; use local restore for them. The program does not unpin
unrelated messages or remove webhooks. Never upload plaintext credentials.

Before writing any restored files the program checks age authentication,
archive entry types, exact member set, size bounds and SHA-256, decrypts
the Vault with the backed-up password, checks the SSH pair and regenerates
managed aliases in a temporary directory. It refuses existing destination
credentials and preserves unrelated SSH config directives. A successful
restore also restores the backup settings and securely persists the supplied
recovery password. The operator chooses whether to enable the daily timer;
it is not silently activated. Validate access to managed hosts manually
after disaster recovery.

## Archive contents and status

Format 2 has six required payload entries:
- inventory/hosts.ini
- inventory/group_vars/all/vault.yml
- credentials/vault_pass
- ssh/ansible_ssh_key
- ssh/ansible_ssh_key.pub
- backup/settings.json (bot token, chat ID, authorized user, schedule)

The manifest has the source Git SHA and hashes. The SSH configuration is
rebuilt from Inventory, not copied. The recovery password itself is never
inside its own archive. Source code is public on GitHub. Legacy format-1
key-encrypted archives require their original age identity and legacy
recovery tooling; a new password cannot open them.

Status displays timer enablement, next run, archive count and storage,
required-file presence, configuration, latest backup result, Telegram
confirmation and pin state, verification evidence and the last ten
operation records. It never prints secrets. A successful local backup
does not imply confirmed Telegram delivery. The timer runs in UTC with up
to ten minutes random delay; it uses Persistent=true.

## Development validation

Use explicit root-only /root/ansible-backup-lab.XXXXXX fixtures with
-e controller_backup_lab=/root/ansible-backup-lab.XXXXXX; the backend refuses
non-production paths unless a lab is explicitly selected. Each lab has its
own repo, home, state, config and uniquely named timer. The source fixture
repo uses a local main branch, not the real production repository.
CI uses real age, real Vault/SSH, simulated Telegram Bot API responses and
the seven Ansible entrypoints, including a real timer on a disposable runner.
The recovery CI job uses the same pinned Ansible version as the production
installer, on Python 3.13. The pinned installer is also exercised interactively
in a raw Ubuntu 26.04 container using a dummy encrypted archive and the tested
PR snapshot. Only unrelated development PRs on the conservative path allowlist
skip this raw installer smoke test; all recovery fixtures, seven public
playbooks and the isolated timer still run. Protected-branch pushes, promotion
PRs, manual runs and controller-related or unknown changes retain the raw test.
Live Telegram credentials and end-to-end provisioning on an actual new
production controller remain operator-only.
