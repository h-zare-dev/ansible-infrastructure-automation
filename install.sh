#!/usr/bin/env bash
# Run after cloning the public main repository into /root/ansible-project.
set -euo pipefail
repo_dir="$(cd -- "$(dirname -- "$0")" && pwd)"
exec bash "$repo_dir/scripts/install-controller.sh" "$@"
