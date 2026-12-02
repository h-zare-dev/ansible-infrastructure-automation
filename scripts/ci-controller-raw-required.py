#!/usr/bin/env python3
"""Skip only the expensive raw installer smoke test for unrelated development PRs."""
from __future__ import annotations

import os
import subprocess
import sys

# These paths cannot alter the fresh controller installer, Vault/SSH recovery,
# backup entrypoints or its runtime dependencies. Everything else fails closed.
UNRELATED_PREFIXES = (
    "docs/",
    "molecule/",
    "roles/abuse_firewall/",
    "roles/floatip_manager/",
    "roles/monitoring/",
    "roles/optimization/",
    "roles/pasarguard/",
    "roles/pasarguard_watchdog/",
    "roles/port_forward_manager/",
    "roles/speedtest_cli/",
)
UNRELATED_FILES = {"README.md", "CHANGELOG.md"}


def raw_required(event: str, base_ref: str, paths: list[str]) -> bool:
    if event != "pull_request" or base_ref != "development" or not paths:
        return True
    return any(
        path not in UNRELATED_FILES and not path.startswith(UNRELATED_PREFIXES)
        for path in paths
    )


def main() -> None:
    event = os.environ.get("GITHUB_EVENT_NAME", "")
    base_ref = os.environ.get("GITHUB_BASE_REF", "")
    base_sha = os.environ.get("CI_BASE_SHA", "")
    required = True
    if event == "pull_request" and base_ref == "development" and base_sha:
        try:
            # Compare the base against the checked-out PR merge snapshot.
            # Disabling rename detection includes both old and new paths.
            changed = subprocess.check_output(
                ["git", "diff", "--name-only", "--no-renames", "-z", base_sha, "HEAD"]
            )
            paths = [os.fsdecode(path) for path in changed.split(b"\0") if path]
            required = raw_required(event, base_ref, paths)
        except (OSError, subprocess.CalledProcessError):
            print("Cannot determine changed paths; running raw installer.", file=sys.stderr)
    print("true" if required else "false")


if __name__ == "__main__":
    main()
