#!/usr/bin/env bash
# Enter the development controller without inheriting production Ansible settings.
set -euo pipefail
repo=/root/ansible-project-development
home=/root/.ansible-controller-development
venv=/opt/ansible-controller-development-venv
if [[ $EUID != 0 || "$(cd -- "$(dirname -- "$0")/.." && pwd -P)" != "$repo" ||
      ! -x "$venv/bin/python" || ! -d "$home" || -L "$home" ||
      "$(stat -c '%u:%a' "$home")" != 0:700 ]]; then
  echo "Install the isolated controller with bash install.sh --development first." >&2
  exit 1
fi
cd "$repo"
[[ "$(git branch --show-current)" == development ]] || exit 1
settings=("HOME=$home" "PATH=$home/bin:$venv/bin:/usr/sbin:/usr/bin:/sbin:/bin"
          "ANSIBLE_CONFIG=$repo/ansible.cfg" "TERM=${TERM:-xterm}" "LANG=C.UTF-8")
if [[ -f "$home/.ansible/vault_pass" ]]; then
  settings+=("ANSIBLE_VAULT_PASSWORD_FILE=$home/.ansible/vault_pass")
fi
if [[ $# == 0 ]]; then
  set -- bash --noprofile --norc -i
  settings+=('PS1=(development) \w # ')
fi
exec env -i "${settings[@]}" "$@"
