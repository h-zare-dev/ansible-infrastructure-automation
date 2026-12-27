#!/usr/bin/env bash
# Use --development for the isolated development controller.
set -euo pipefail
repo_dir="$(cd -- "$(dirname -- "$0")" && pwd)"
exec bash "$repo_dir/scripts/install-controller.sh" "$@"
