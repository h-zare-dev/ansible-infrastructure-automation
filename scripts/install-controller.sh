#!/usr/bin/env bash
# Bootstrap an Ansible controller on a new Ubuntu installation.
# NEVER run a playbook against remote inventory hosts from this installer.
set -euo pipefail

repository_url="https://github.com/h-zare-dev/ansible-infrastructure-automation.git"
repository_dir="/root/ansible-project"
venv="/opt/ansible-controller-venv"

branch=main
if [[ $# == 1 && $1 == --development ]]; then
  branch=development
  repository_dir=/root/ansible-project-development
  venv=/opt/ansible-controller-development-venv
elif [[ $# != 0 && ( $# != 1 || $1 != --production ) ]]; then
  echo "Usage: bash install.sh [--production|--development]" >&2
  exit 1
elif [[ $# == 0 && "$(cd -- "$(dirname -- "$0")/.." && pwd -P)" == /root/ansible-project-development ]]; then
  echo "Choose --development or --production explicitly from the development checkout." >&2
  exit 1
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: Run as root." >&2
  exit 1
fi
if [[ ! -f /etc/os-release ]]; then
  echo "ERROR: Cannot identify operating system." >&2
  exit 1
fi
# shellcheck source=/dev/null
source /etc/os-release
if [[ "$ID" != "ubuntu" ]]; then
  echo "ERROR: This installer supports Ubuntu only." >&2
  exit 1
fi

if [[ "$branch" == development ]]; then
  export HOME=/root/.ansible-controller-development
  for path in "$HOME" "$HOME/bin" "$HOME/.ssh" "$HOME/.ansible" "$repository_dir" "$venv" \
              "$repository_dir/inventory" "$repository_dir/inventory/hosts.ini" \
              "$repository_dir/inventory/group_vars" "$repository_dir/inventory/group_vars/all" \
              "$repository_dir/inventory/group_vars/all/vault.yml"; do
    if [[ -L "$path" ]]; then echo "Refusing development symlink: $path" >&2; exit 1; fi
  done
  install -d -m 0700 "$HOME" "$HOME/bin"
  # OpenSSH normally resolves the real login home even with a different HOME.
  for client in ssh sftp scp; do
    if [[ -L "$HOME/bin/$client" ]]; then echo "Refusing SSH wrapper symlink." >&2; exit 1; fi
    printf '#!/bin/sh\nexec /usr/bin/%s -F /dev/null -o IdentitiesOnly=yes "$@"\n' "$client" > "$HOME/bin/$client"
    chmod 0700 "$HOME/bin/$client"
  done
  for setting in "${!ANSIBLE_@}"; do unset "$setting"; done
  unset SSH_AUTH_SOCK
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
  git python3 python3-venv python3-pip openssh-client age python3-pexpect ca-certificates

if [[ ! -e "$repository_dir" ]]; then
  git clone --branch "$branch" --single-branch "$repository_url" "$repository_dir"
else
  if [[ ! -d "$repository_dir/.git" ]]; then
    echo "ERROR: Existing target directory is not a Git repository." >&2
    exit 1
  fi
  remote="$(git -C "$repository_dir" remote get-url origin)"
  if [[ "$remote" != "$repository_url" && "$remote" != "https://github.com/h-zare-dev/ansible-infrastructure-automation" ]]; then
    echo "ERROR: Unexpected origin remote; refusing to replace it." >&2
    exit 1
  fi
  if [[ "$(git -C "$repository_dir" branch --show-current)" != "$branch" ]]; then
    echo "ERROR: Controller must be on branch $branch." >&2
    exit 1
  fi
  if [[ -n "$(git -C "$repository_dir" status --porcelain --untracked-files=normal)" ]]; then
    echo "ERROR: Local Git changes detected; review them before running installer." >&2
    exit 1
  fi
  git -C "$repository_dir" pull --ff-only origin "$branch"
fi

if [[ ! -x "$venv/bin/python" ]]; then
  python3 -m venv "$venv"
fi
"$venv/bin/python" -m pip install --disable-pip-version-check "ansible-core==2.21.5"
if [[ "$branch" == development ]]; then
  "$venv/bin/python" "$repository_dir/scripts/controller_collections.py" "$venv/bin/ansible-galaxy"
else
  "$venv/bin/ansible-galaxy" collection install -r "$repository_dir/requirements.yml"
fi

if [[ "$branch" == development ]]; then
  cd "$repository_dir"
  echo "Development controller. Production profiles, backups and command links are unchanged."
  echo "1) Fresh lab credentials and empty inventory"
  echo "2) Verify existing lab credentials"
  echo "3) Finish install/update without changing credentials"
  read -r -p "Choose [1/2/3]: " choice
  case "$choice" in
    1) bash scripts/development.sh python3 scripts/controller_workflow.py --development fresh ;;
    2) bash scripts/development.sh python3 scripts/controller_manager.py --repository "$repository_dir" --home "$HOME" repair ;;
    3) ;;
    *) echo "Invalid option." >&2; exit 1 ;;
  esac
  echo "Enter the isolated shell with bash /root/ansible-project-development/scripts/development.sh"
  exit 0
fi

# Make the ordinary ansible-playbook command work in new login sessions.
# Never overwrite an administrator-provided executable or existing link.
for program in ansible-playbook ansible-vault ansible-galaxy ansible-inventory; do
  if [[ ! -e "/usr/local/bin/$program" && ! -L "/usr/local/bin/$program" ]]; then
    ln -s "$venv/bin/$program" "/usr/local/bin/$program"
  fi
done

export PATH="$venv/bin:$PATH"
# Restore must work before the Vault password file exists.
unset ANSIBLE_VAULT_PASSWORD_FILE ANSIBLE_VAULT_IDENTITY_LIST ANSIBLE_VAULT_ENCRYPT_IDENTITY
export ANSIBLE_CONFIG="$repository_dir/ansible.cfg"
cd "$repository_dir"
install -d -m 0700 recovery
echo "Ansible Controller Installer"
echo "1) Fresh installation"
echo "2) Restore from local backup or Telegram"
echo "3) Exit"
read -r -p "Choose [1/2/3]: " choice
case "$choice" in
  1)
    /usr/bin/python3 scripts/controller_workflow.py fresh
    read -r -p "Configure encrypted backups now? [y/N]: " configure
    if [[ "$configure" == y || "$configure" == Y ]]; then
      ansible-playbook -i localhost, playbooks/backup/setup.yml
    fi
    ;;
  2) ansible-playbook -i localhost, playbooks/backup/restore.yml ;;
  3) exit 0 ;;
  *) echo "Invalid option." >&2; exit 1 ;;
esac
# New login sessions get the restored Vault path without re-entering secrets.
# Preserve any existing administrator-provided profile fragment.
profile=/etc/profile.d/ansible-controller-vault.sh
if [[ ! -e "$profile" && ! -L "$profile" ]]; then
  (umask 022; set -o noclobber; cat > "$profile" <<'PROFILE'
if [ "$(id -u)" -eq 0 ] && [ -f /root/.ansible/vault_pass ] && [ -z "${ANSIBLE_VAULT_PASSWORD_FILE:-}" ]; then
    export ANSIBLE_VAULT_PASSWORD_FILE=/root/.ansible/vault_pass
fi
PROFILE
  )
fi
echo "Controller ready. Use the playbooks/backup/ commands for backup management."
echo "For the current shell, if needed: export ANSIBLE_VAULT_PASSWORD_FILE=/root/.ansible/vault_pass"
