#!/usr/bin/env bash
# Run only on a disposable GitHub runner. Fixtures and unit names are isolated.
set -euo pipefail
export ANSIBLE_CONFIG="$PWD/ansible.cfg"
unset ANSIBLE_VAULT_PASSWORD_FILE ANSIBLE_VAULT_IDENTITY_LIST ANSIBLE_VAULT_ENCRYPT_IDENTITY
lab=$(sudo mktemp -d /root/ansible-backup-lab.XXXXXX)
restored=$(sudo mktemp -d /root/ansible-backup-lab.XXXXXX)
unit="ansible-controller-backup-lab-${restored##*.}"
cleanup() {
  sudo systemctl disable --now "$unit.timer" >/dev/null 2>&1 || true
  sudo rm -f "/etc/systemd/system/$unit.timer" "/etc/systemd/system/$unit.service"
  sudo systemctl daemon-reload || true
  sudo rm -rf -- "$lab" "$restored"
}
trap cleanup EXIT
sudo env "PATH=$PATH" "PYTHONPATH=$PWD/tests/release" python3 - "$lab" "$restored" <<'PY'
from pathlib import Path
import sys
from test_controller_workflow import fixture, create_fresh
create_fresh(fixture(Path(sys.argv[1])))
fixture(Path(sys.argv[2]))
PY
run_play() {
  local target=$1
  local play=$2
  shift 2
  sudo env "PATH=$PATH" "ANSIBLE_CONFIG=$ANSIBLE_CONFIG" HOME=/root \
    ansible-playbook -i localhost, "playbooks/backup/$play.yml" \
    -e "controller_backup_lab=$target" "$@"
}
# Only dummy values are passed as CI extra vars; real operators use hidden prompts.
run_play "$lab" setup \
  -e '{"controller_setup_password":"fixture-only passphrase words","controller_setup_confirm":"fixture-only passphrase words","controller_setup_token":"123456:fixture_fixture_fixture_fixture_","controller_setup_chat":"-10012345","controller_setup_owner":"12345","controller_setup_schedule":"23:59","controller_setup_send":"no"}'
run_play "$lab" backup -e controller_backup_upload=false
backup=$(sudo find "$lab/state/archives" -type f -name '*.tar.gz.age' -print -quit)
test -n "$backup"
run_play "$lab" verify -e "controller_recovery_archive=$backup" \
  -e '{"controller_recovery_source":"local","controller_recovery_password":"fixture-only passphrase words"}'
run_play "$restored" restore -e "controller_recovery_archive=$backup" \
  -e '{"controller_recovery_source":"local","controller_recovery_password":"fixture-only passphrase words","controller_restore_confirmation":"RESTORE","controller_enable_after_restore":false}'
sudo cmp "$lab/repo/inventory/hosts.ini" "$restored/repo/inventory/hosts.ini"
sudo cmp "$lab/home/.ansible/vault_pass" "$restored/home/.ansible/vault_pass"
sudo grep -q 'Host canary' "$restored/home/.ssh/config"
run_play "$restored" auto-backup-enable
sudo systemctl is-enabled "$unit.timer"
sudo systemctl is-active "$unit.timer"
sudo systemd-analyze verify "/etc/systemd/system/$unit.service" "/etc/systemd/system/$unit.timer"
run_play "$restored" auto-backup-enable
run_play "$restored" status
run_play "$restored" auto-backup-disable
run_play "$restored" auto-backup-disable
if sudo systemctl is-enabled --quiet "$unit.timer"; then
  echo "ERROR: timer remains enabled" >&2
  exit 1
fi
echo "All seven public backup playbooks exercised with disposable fixtures."
if [[ "${CONTROLLER_RAW_INSTALL:-false}" == "true" ]]; then
  raw=$(mktemp -d)
  git init --bare -q "$raw/repo.git"
  git push -q "$raw/repo.git" HEAD:refs/heads/main
  # The raw container receives only public source and a dummy encrypted backup.
  # Rewrite the public Git URL inside the disposable container to the tested
  # PR snapshot; never pull real main or contact production infrastructure.
  docker run --rm \
    -v "$raw/repo.git:/fixture/repo.git:ro" \
    -v "$backup:/fixture/backup.tar.gz.age:ro" \
    -v "$PWD/scripts/install-controller.sh:/fixture/install-controller.sh:ro" \
    -v "$PWD/tests/release/controller_raw_install.py:/fixture/drive.py:ro" \
    ubuntu:26.04 bash -ec '
      apt-get update
      apt-get install -y --no-install-recommends git ca-certificates python3-pexpect
      git config --global --add safe.directory /fixture/repo.git
      git config --global url.file:///fixture/repo.git.insteadOf https://github.com/h-zare-dev/ansible-infrastructure-automation.git
      python3 /fixture/drive.py
    '
  rm -rf -- "$raw"
fi
