#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

requirements_file="${ANSIBLE_COLLECTION_REQUIREMENTS:-requirements.yml}"
if [[ ! -f "$requirements_file" ]]; then
  echo "ERROR: Ansible collection requirements not found: $requirements_file" >&2
  exit 1
fi

# Prefer the normal Galaxy distribution path, but do not make CI availability
# depend on Galaxy's API. Retry transient outages before using official,
# version-pinned upstream Git tags as the independent fallback.
for attempt in 1 2 3; do
  echo "==> Installing Ansible collections from Galaxy (attempt $attempt/3)"
  if ansible-galaxy collection install -r "$requirements_file" --timeout 30; then
    echo "Collections installed through Ansible Galaxy."
    exit 0
  fi

  if [[ "$attempt" -lt 3 ]]; then
    delay=$((attempt * 5))
    echo "Galaxy installation failed; retrying in ${delay}s." >&2
    sleep "$delay"
  fi
done

echo "==> Galaxy unavailable; installing pinned collections from official GitHub repositories"
echo "The fallback disables dependency resolution to prevent implicit Galaxy API calls."

install_git_collection() {
  local repository="$1"
  local version="$2"
  local source="git+https://github.com/${repository}.git,${version}"

  echo "Installing ${repository} at immutable release tag ${version}"
  ansible-galaxy collection install --no-deps --force "$source"
}

# community.docker 5.3.0 declares community.library_inventory_filtering_v1
# as a runtime dependency. Install it explicitly because --no-deps is
# intentional: the fallback must never query Galaxy for transitive packages.
install_git_collection "ansible-collections/ansible.posix" "2.2.2"
install_git_collection "ansible-collections/community.general" "12.1.0"
install_git_collection "ansible-collections/community.library_inventory_filtering" "1.1.5"
install_git_collection "ansible-collections/community.docker" "5.3.0"

echo "==> Verifying the exact required collection versions"
installed="$(ansible-galaxy collection list)"
for expected in \
  "ansible.posix 2.2.2" \
  "community.general 12.1.0" \
  "community.library_inventory_filtering_v1 1.1.5" \
  "community.docker 5.3.0"; do
  if ! grep -Fq "$expected" <<<"$installed"; then
    echo "ERROR: expected collection is missing after fallback: $expected" >&2
    printf '%s\n' "$installed" >&2
    exit 1
  fi
done

echo "All pinned Ansible collections are installed."
