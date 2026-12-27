# Ansible Infrastructure Automation

[Controller roadmap and delivery status](docs/controller-roadmap.md) · [Optional Prometheus discovery contract](docs/discovery-v1.md) · [Coordinated operations](docs/coordinated-operations.md)

[Infrastructure Foundation (v1.6.0)](docs/infrastructure-foundation.md) — read-only Audit, staged SSH trust and encrypted recovery. · [Inventory Manager — complete user guide](#inventory-manager).

Production-oriented Ansible project for provisioning, securing, monitoring, and operating a multi-node Linux infrastructure.

This repository uses focused Ansible roles for SSH access, DNS and baseline Linux setup, pinned operational tooling, Docker, Prometheus monitoring, PasarGuard nodes, watchdog automation, firewall controls, Port Forward Manager installation, native network tuning, and controlled maintenance.

The project is designed around two distinct workflows:

1. **Initial server onboarding** — establish SSH access, create a Cloudflare DNS record, update controller SSH shortcuts, and run the controlled system update last. Baseline operational tooling is installed by `site.yml`.
2. **Ongoing desired-state management** — repeatedly apply configuration safely and idempotently.

Ongoing fleet system upgrades, security-update policy, ICMP control, and optimization remain explicit operational actions. Bootstrap is the intentional exception for system updates: it runs `system_update` once during onboarding with reboot-on-required enabled.

---

## Controller backup and disaster recovery

All controller backup commands are under [playbooks/backup](playbooks/backup).
Use [the recovery guide](docs/controller-recovery.md) for password-protected
backups, local or Telegram restore, setup, status and automatic scheduling.
A fresh Ubuntu controller can be installed from the repository with
`bash install.sh`. No remote provisioning is triggered by recovery.

For an isolated development controller use `bash install.sh --development` and
[enter its dedicated shell](docs/coordinated-operations.md#development-controller).
Fresh development setup defaults to DNS disabled and private test credentials.
After the first verified install, updates reuse intact pinned collections.
See [collection verification](docs/coordinated-operations.md#installing-collections).

## Highlights

- Secure first-time SSH bootstrap using credentials stored in Ansible Vault
- Public-key SSH authentication and hardened SSH configuration
- Idempotent SSH policy enforcement on every normal deployment
- Cloudflare DNS records managed by the same role during bootstrap and normal deployment
- Inventory-derived SSH shortcuts on the Ansible controller
- Centralized inventory and functional host grouping
- Automated hostname and DNS configuration
- Baseline packages, including `cron` for the watchdog
- Docker Engine installation from the official Docker repository
- Prometheus Node Exporter deployment
- Dynamic Prometheus target generation directly from Ansible inventory
- Prometheus target directory management compatible with Docker directory mounts
- Application-node provisioning and configuration
- Memory watchdog deployment and cron scheduling
- Firewall automation for selected host groups
- Controlled rolling system upgrades with automatic reboot detection
- Automatic security patching with `unattended-upgrades`
- Automatic reboot disabled for unattended security updates
- Independent operational playbooks for system updates, security updates, ping control, certificate inspection, and native network optimization; Port Forward Manager is managed by `site.yml`
- Pinned Ookla Speedtest CLI installation on supported hosts
- Latest stable `floatip-manager` GitHub Release installation on detected Hetzner hosts, with a pinned fallback until the first release
- Dedicated `port_forward_nodes` group for latest-stable native nftables v2 forwarding, DNS refresh service/timer installation, and legacy-safe coexistence
- RAM-aware, non-regressive BBR/conntrack/TCP tuning with Ansible check-mode support
- Ansible Vault integration for secrets and environment-specific values
- Public repository sanitization for safe portfolio use
- GitHub Actions CI with pinned validation tooling and sanitized example inventory

---

## Repository Structure

```text
ansible-infrastructure-automation/
├── .ansible-lint
├── .ansible-lint-ignore
├── .yamllint
├── AGENTS.md
├── ansible.cfg
├── install.sh
├── callback_plugins/
│   ├── pasarguard_certificate_output.py
│   └── quiet_bootstrap_auth.py
├── requirements-dev.txt
├── requirements.yml
├── docs/
│   ├── native-vpn-optimization.md
│   ├── auto-bootstrap.md
│   ├── operational-hardening.md
│   └── controller-recovery.md
├── inventory/
│   ├── hosts.example.ini
│   └── group_vars/
│       ├── all/
│       │   ├── vars.yml
│       │   └── vault.yml.example
│       └── ssh_ubuntu.yml
├── playbooks/
│   ├── bootstrap.yml
│   ├── bootstrap-auto.yml
│   ├── deploy.yml
│   ├── site.yml
│   ├── backup/                 # Seven public local backup playbooks
│   ├── vars/
│   └── operations/
│       ├── audit.yml
│       ├── deploy-preflight.yml
│       ├── monitoring-targets.yml
│       ├── reconcile-node-key.yml
│       ├── verify-service.yml
│       ├── optimize.yml
│       ├── ping-control.yml
│       ├── show-pasarguard-certificate.yml
│       ├── security-updates.yml
│       └── system-update.yml
├── .github/workflows/
│   ├── ci.yml
│   └── release.yml
├── CHANGELOG.md
├── molecule/
│   ├── core_roles/
│   └── release_system/
├── scripts/
│   ├── ci-controller-raw-required.py
│   ├── controller_manager.py
│   ├── controller_workflow.py
│   ├── controller-aliases.yml
│   ├── deploy.py
│   ├── development.sh
│   ├── inventory_manager.py
│   ├── noc_bridge.py
│   ├── rollout.py
│   ├── install-controller.sh
│   ├── extract-release-notes.py
│   ├── full-release-qualification.sh
│   └── validate.sh
├── tests/
│   └── release/
└── roles/
    ├── abuse_firewall/
    ├── base_packages/
    ├── cloudflare_dns/
    ├── controller_backup/
    ├── controller_known_hosts/
    ├── controller_ssh_config/
    ├── dns_resolver/
    ├── docker/
    ├── floatip_manager/
    ├── hostname/
    ├── monitoring/
    ├── optimization/
    ├── pasarguard/
    ├── pasarguard_watchdog/
    ├── port_forward_manager/
    ├── security_updates/
    ├── speedtest_cli/
    ├── ssh_security/
    └── system_update/
```

Production inventory, Vault data, Vault password files, private keys, and credentials are excluded from version control.

---

## Port Forward Manager host group — native nftables v2

The optional `port_forward_nodes` inventory group installs the native
**nftables** engine from the independent
[`iptables-forward-manager`](https://github.com/h-zare-dev/iptables-forward-manager)
repository. The upstream repository name is historical; **Ansible does not
install the legacy iptables engine** on fresh hosts.

At each playbook run, the controller queries GitHub's latest published,
stable Release and downloads artifacts from that release tag. Thus new releases
do **not** require edits to Ansible variables, commits, or PRs. GitHub must
be reachable from the controller to resolve the tag. The tag selected for a
single playbook execution is consistent across all forwarding hosts.
The role downloads exactly these native manager artifacts, without
executing either upstream installer:

- `/usr/local/bin/portfw-nft` — native nftables v2 CLI (version selected from latest stable GitHub Release)
- `/etc/systemd/system/portfw-nft.service` — boot-time rule restoration
- `/etc/systemd/system/portfw-dns-refresh.service` — DNS destination refresh
- `/etc/systemd/system/portfw-dns-refresh.timer` — configurable refresh schedule

The role also installs minimal system packages including `python3`,
`nftables`, `iproute2`, `util-linux`, and `libc-bin`. It does **not**
download the legacy `portfw` CLI, install
`iptables-forward-manager.service`, or install `portfw-migrate`.
The state directory remains named `/etc/iptables-forward-manager` for
upstream compatibility; the directory name **does not mean that legacy
iptables forwarding is being installed**.

When using managed YAML, choose `port_forward_nodes` in the Inventory Manager's
Add/Edit or bulk group membership menu. In Classic mode, add desired hosts to
your private `inventory/hosts.ini` (never commit production inventory):

```ini
[port_forward_nodes]
forward-de01
forward-tr01
```

The role is included in the third play of `playbooks/site.yml` for group
members. Run the normal desired-state deployment to install or update it:

```bash
ansible-playbook playbooks/site.yml --limit Test-DE
```

This runs all applicable `site.yml` roles for the selected host, not just
Port Forward Manager. The redundant standalone Port Forward Manager playbook
was retired; the role is still active.

**Installation and updates do not activate forwarding.** Ansible fetches the latest stable release on every run, creates
`rules.db` only if absent, preserves existing rules and state, installs
the CLI and units, and reloads systemd unit definitions. It does not
start/stop/enable/disable the forwarding service or DNS timer, and does
not apply, reload, or remove any live NAT rules. As a consequence,
pre-existing enabled/active service states are *preserved*, not reset.

**Fresh servers:** only the native manager is installed. After you add a
forwarding rule with `sudo portfw-nft`, the upstream CLI applies that rule
and enables `portfw-nft.service` for boot restoration. It does **not** automatically start the oneshot unit. In v2.1.0, adding or editing a domain rule can automatically enable the DNS scheduler; this is upstream CLI behavior, not an Ansible action. Consequently,
the native service may show `enabled / inactive` while the managed
`ip ifm_portfw` table and forwarding rules are already present in the
kernel. This is not, by itself, an error; `enabled` describes future
boot activation rather than current service activity. A successful
post-reboot restore and end-to-end forwarding require separate testing.

**Existing legacy servers:** Ansible installs the same native files
**side by side** and does not touch the old `portfw` executable,
`iptables-forward-manager.service`, or active legacy rules. It does
not perform or install migration. Because both implementations share
`rules.db` and can conflict in NAT hooks, **do not activate or apply
native forwarding on a legacy-active server** without a separately planned
and validated cutover. The role also does not uninstall either engine when
a host is removed from `port_forward_nodes`.

### Destination DNS refresh

Adding a native rule with a domain destination resolves IPv4 A records
at the time of addition. In v2.1.0, the native Add/Edit workflow provides
per-rule DNS refresh and optional Timed Rotation or Per-Connection Round Robin;
it can automatically enable the shared scheduler for domain rules.
Ansible installs the DNS refresh service/timer but never activates them
itself. For older rules or explicit scheduler administration, the CLI can
inspect or configure the timer:

```bash
sudo portfw-nft timer --minutes 5 --enable

# Read-only service and timer checks
systemctl is-enabled portfw-dns-refresh.timer || true
systemctl is-active portfw-dns-refresh.timer || true
journalctl -u portfw-dns-refresh.service --since "1 hour ago" --no-pager

# Opt out later
sudo portfw-nft timer --disable
```

Supported intervals are 1, 2, 3, 5, 10, 15, 20, 30, 45, and 60
minutes. A normal `DNS: unchanged; firewall untouched` log entry
indicates a successful check without any required map update; it does
not prove behavior under a real DNS address change. On a host still
forwarding only through legacy iptables, leave native DNS refresh
disabled until the cutover has been verified.

### Verifying Ansible installation and idempotency

```bash
ansible-playbook playbooks/site.yml --limit Test-DE
ansible-playbook playbooks/site.yml --limit Test-DE
```

The second run should report `changed=0` if the latest Release, files, and packages
remain unchanged. When a new stable Release is published, the next normal
`site.yml` run downloads its
native artifacts on all targeted hosts. This upgrades the files **without**
restarting running units, reapplying kernel rules, or guaranteeing that the
new binary has taken effect for an already active service/timer. Check
release notes before invoking the playbook on production. On the managed host, `portfw-nft --version`,
`portfw-nft check`, and `portfw-nft list` are safe basic checks.
`nft list table ip ifm_portfw` shows whether native rules currently
exist in the kernel. These checks do not, by themselves, prove
end-to-end TCP/UDP connectivity, successful DNS address rotation, or
boot-time restoration. Avoid `portfw-nft apply`, `reload`, or
service restarts merely to verify a live legacy installation.

Port Forward Manager remains independent of `floatip-manager`.

---

# Deployment Model

## Fresh Server Onboarding

A newly created server may initially allow only password-based SSH access.

In that state, `site.yml` cannot be expected to work immediately because normal Ansible access is configured for key-based authentication. Existing managed hosts already have completion markers from the finished one-time migration.

The correct onboarding sequence is:

```text
Fresh server
  → add host to inventory
  → bootstrap.yml
      → controller_known_hosts (empty ALL controller-user known_hosts fingerprints)
      → ssh_security
      → cloudflare_dns
      → controller_ssh_config
      → flush pending SSH handlers
      → reset SSH connection and verify reconnect
      → system_update (FINAL; reboot when required)
  → site.yml
      → focused desired-state role orchestration
```

### Step 1 — Add the host to inventory

Add the new server to the appropriate inventory group.

Example:

```ini
[pasarguard_nodes]
node-01 ansible_host=192.0.2.10
```

Use the correct connection variables for the environment.

### Step 2 — Bootstrap the server and controller access

**New: inventory-wide Auto Bootstrap (no new group required).** Add fresh
servers to their functional groups in the [Inventory Manager](#inventory-manager)
when using managed YAML, or directly in private `inventory/hosts.ini` in Classic mode. Previously managed servers have already been marked;
use a single command to discover and bootstrap only
positively identified fresh machines, including preauthorized SSH-key-only hosts whose official Ansible public key matches their authorized key:

```bash
ansible-playbook playbooks/bootstrap-auto.yml
```

Auto Bootstrap discovers and bootstraps **all eligible new hosts together**
(no fixed serial batch cap), like `site.yml`. Standard Ansible `forks`
still controls task workers; use `-f 20` to request more concurrent workers
when needed. Manual `bootstrap.yml` remains sequential.
See [Auto Bootstrap details](docs/auto-bootstrap.md#how-discovery-works).

Use `-e bootstrap_auto_discover_only=true` for a read-only preview;
`--limit HOST1,HOST2` restricts canary testing. Unmarked hardened hosts,
bad markers, and inaccessible hosts are **not** auto-bootstrapped.
The one-time Marker adoption utility was retired after the existing fleet
migration; an interrupted/partial Bootstrap requires explicit operator recovery.
See [Automatic Bootstrap](docs/auto-bootstrap.md) for failure handling
and SSH identity risks.

For explicit/manual single-host Bootstrap, run:

```bash
ansible-playbook playbooks/bootstrap.yml \
  -e bootstrap_host=node-01
```

`bootstrap.yml` targets `bootstrap_host`. Its first play disables fact gathering and runs `controller_known_hosts` entirely on localhost, before any SSH connection to the server. **Every legacy manual bootstrap clears the complete contents** of `controller_known_hosts_path` (by default the Ansible controller process user's `~/.ssh/known_hosts`) with mode `0600`. Managed inventory with automatic or verified SSH trust skips this reset; see [SSH trust migration](docs/infrastructure-foundation.md). This includes all hostnames, IPs, ports and hashed entries, including fingerprints for unrelated servers. If the file does not exist, the role creates an empty file and the private `~/.ssh` directory as necessary. It does not delete the controller's SSH config, private keys, or any server's authorized keys.

**Security tradeoff:** Emptying `known_hosts` discards prior host-key trust for *every* connection made by that controller user. Verify newly presented server host-key fingerprints through an independent trusted channel before accepting them. The `ansible.cfg` currently disables Ansible's `host_key_checking`, which further reduces its ability to detect impersonation; this reset does not restore that protection. Running Ansible as root resets `/root/.ssh/known_hosts`, not `/home/hossein/.ssh/known_hosts`. Use an explicit `controller_known_hosts_path` only if a different controller-user file is intended.

The remote bootstrap play uses Vault-provided SSH and privilege-escalation passwords. Its role order is `ssh_security`, `cloudflare_dns`, `controller_ssh_config`, then a flush of pending SSH handlers, an SSH reconnect check, and as the final task, `system_update`:

- `ssh_security` installs managed SSH public keys, deploys SSH hardening and notifies a service-restart handler on changes.
- `cloudflare_dns` creates or updates the host's Cloudflare A record.
- `controller_ssh_config` updates all inventory SSH shortcuts on the controller.
- **Before the final update:** Ansible flushes pending SSH hardening handlers, resets its SSH session and verifies that it can reconnect. This prevents starting a rebooting OS upgrade when hardened SSH access has become unusable.
- **Final operational action:** `system_update` performs the OS package upgrade and optional reboot, after a BIOS GRUB preflight. Only after that succeeds, Bootstrap creates the completion Marker at `/var/lib/ansible-bootstrap-complete`. If it fails, the Marker is not written even if prior actions partially succeeded.

**GRUB safety:** Debian-family systems using BIOS + `grub-pc` are inspected **read-only** before APT changes. Existing valid whole-disk GRUB selections are preserved. An absent or stale target is repaired via Debconf only if the firmware boot disk selection is unambiguous (single disk with a compatible partition layout). UEFI and non-`grub-pc` hosts are left untouched. Multi-disk, unknown or unsupported arrangements fail safely before the upgrade. The role never calls `grub-install` directly or answers "Continue without installing GRUB?" with Yes. Subsequent APT package scripts may install GRUB on the selected disk, so ensure backup and provider recovery console access before upgrading.

`system_update_grub_preflight_enabled` defaults to `true`. Turning it off bypasses preflight, but does not solve GRUB prompts.

**Avoiding duplicate first-run utility installs:** Bootstrap intentionally does not install `speedtest_cli` or `floatip_manager`. Both remain in the all-host play of `site.yml` and install only when relevant. `ssh_security`, `cloudflare_dns` and `controller_ssh_config` run in both workflows on purpose: Bootstrap establishes first access and DNS, while later Site runs reconcile security keys, host records and inventory aliases if they drift. No separate TLS/SSL certificate role exists in either workflow.

### Step 3 — Run the main deployment

After bootstrap succeeds:

```bash
ansible-playbook playbooks/site.yml \
  --limit node-01
```

At this point key-based SSH authentication, the DNS record, and the controller shortcut are in place for normal desired-state deployment.

---

# Why SSH Security Exists in Both Bootstrap and Site

The `ssh_security` role intentionally appears in both workflows.

### In `bootstrap.yml`

Its purpose is to establish trusted SSH access for the first time.

### In `site.yml`

Its purpose is to continuously enforce the desired SSH security policy.

This is intentional and not duplicate work.

Because the role is idempotent, a correctly configured server should normally produce `ok` instead of unnecessary changes on later runs.

This supports both cases:

- a fresh password-only server can be onboarded safely
- an already managed server remains compliant if SSH configuration is changed manually later

---

# Cloudflare DNS Reuse

`cloudflare_dns` is the same role in `bootstrap.yml` and `site.yml`. It manages each host's Cloudflare A record from its lowercase inventory name and `ansible_host`, with the zone supplied by `domain_suffix`. The DNS task is delegated to the controller; neither playbook duplicates its logic. API credentials remain in Vault-backed variables.

---

# Main Playbook

## `site.yml`

`site.yml` is the primary desired-state configuration entry point. It has three logical plays with separate, single-responsibility roles:

1. **All managed servers** — gathers facts once, then runs `ssh_security`, `controller_ssh_config`, `cloudflare_dns`, `hostname`, `dns_resolver`, `base_packages`, `speedtest_cli`, `floatip_manager`, `monitoring`, `ping_control` and `iran_ip_block` in that order. `floatip_manager` is conditional on Hetzner detection. Controller SSH shortcuts are generated locally. Monitoring publication follows the selected destination.
2. **`pasarguard_nodes`** — sets `gather_facts: false` and runs `docker`, `pasarguard`, and `pasarguard_watchdog`, followed by `abuse_firewall` only for hosts also in `abuse_protected`.
3. **`port_forward_nodes`** — gathers facts and runs only `port_forward_manager` on group members. It installs the forwarding CLI and units without enabling or starting them or applying forwarding rules; existing service states are preserved.

An inventory host runs only the plays whose host groups include it. `all` includes inventory hosts without requiring an explicit `[all]` section. DNS resolver configuration belongs to `dns_resolver`; the native `optimization` role deliberately leaves DNS untouched.

Run on all applicable managed hosts:

```bash
ansible-playbook playbooks/site.yml
```

Run on only one host:

```bash
ansible-playbook playbooks/site.yml \
  --limit SERVER_NAME
```

Optimization, full system upgrades, ICMP policy changes, and security-update policy rollout remain separate operational actions.

---

# Other Playbooks

## `bootstrap.yml`

Initial SSH, Cloudflare DNS and controller shortcut onboarding for a new or rebuilt server. Bootstrap empties the controller-user known_hosts file, establishes managed SSH/DNS/controller access, then performs the system update **last** (including a reboot when required). Ookla Speedtest and FloatIP Manager installation are deferred to `site.yml`; `site.yml` does not run the host-key cleanup or the system-update operation.

```bash
ansible-playbook playbooks/bootstrap.yml \
  -e bootstrap_host=SERVER_NAME
```

Use this before `site.yml` when the server does not yet accept the managed SSH key.

---

---

# Playbook Quick Reference

All tracked playbooks and their invocation contracts are summarized below. Host names in examples are inventory aliases, not DNS names.

| Playbook | Target | Purpose | Important input |
| --- | --- | --- | --- |
| `playbooks/bootstrap.yml` | `bootstrap_host` | Manual onboarding with completion Marker; may reboot | **Required** `-e bootstrap_host=SERVER_NAME` |
| `playbooks/bootstrap-auto.yml` | `all` (ephemeral eligible set) | Inventory-wide discovery and automatic onboarding | Optional `-e bootstrap_auto_discover_only=true` |
| `playbooks/site.yml` | `all`, `pasarguard_nodes`, `port_forward_nodes` | Reconcile the normal desired state | Optional `--limit SERVER_NAME` |
| `playbooks/operations/system-update.yml` | `all` | Rolling full package upgrade, reboot if required | Optional `--limit SERVER_NAME` |
| `playbooks/operations/security-updates.yml` | `all` | Configure unattended security updates | Optional `--limit SERVER_NAME` |
| `playbooks/operations/optimize.yml` | `common` by default | Explicit host network optimization | `-e optimize_hosts=GROUP_OR_HOST`; check-mode `--check --diff` |
| `playbooks/operations/ping-control.yml` | `all` | Control IPv4 Ping replies | **Explicitly specify** `-e ping_action=block` or `allow` |
| `playbooks/operations/show-pasarguard-certificate.yml` | `pasarguard_nodes` | Display primary inventory IPv4, X.509 certificate and validity directly from a node | `--limit SERVER_NAME` |

`--limit` narrows eligible hosts; it does not add a server to a functional group.
The forwarding tool continues to be managed by the `port_forward_manager`
role inside `site.yml` on `port_forward_nodes`. Production inventory remains private.

---

# Operational Playbooks

System upgrades, security-update policy, ping control, optimization and read-only
PasarGuard certificate inspection have standalone operational entry points.
Port Forward Manager and SSH security are managed by `site.yml`.

```text
playbooks/operations/
├── optimize.yml
├── ping-control.yml
├── show-pasarguard-certificate.yml
├── security-updates.yml
└── system-update.yml
```

Keeping these operations separate avoids adding them to ordinary configuration runs.

Port Forward Manager installation and upgrades occur in the
`port_forward_manager` role of `site.yml` on `port_forward_nodes`. For
a single forwarding host run `ansible-playbook playbooks/site.yml --limit HOST`.
That runs the other applicable site roles too, while preserving existing
forwarding rules and activation state.

## Controlled System Updates

`playbooks/operations/system-update.yml` performs controlled package maintenance on all inventory hosts (`all`). The underlying `system_update` role supports Debian-family hosts only.

It refreshes APT metadata, performs a distribution upgrade, removes unused
dependencies, cleans obsolete package files, and checks
`/var/run/reboot-required`. Reboot occurs only when the role reports it is
required. Unsupported OS families fail explicitly before package changes.

The playbook uses:

```yaml
serial: 1
```

This means servers are processed one at a time.

That behavior reduces the risk of taking multiple production nodes offline simultaneously.

Run:

```bash
ansible-playbook playbooks/operations/system-update.yml
```

To test on one host first:

```bash
ansible-playbook playbooks/operations/system-update.yml \
  --limit SERVER_NAME
```

This playbook is intentionally **not** part of `site.yml`. All inventory hosts are eligible; the separate `--limit` option can narrow that set. It performs a rolling update (`serial: 1`) and may reboot a host when required.

## Automatic Security Updates

`playbooks/operations/security-updates.yml` applies the `security_updates` role to all inventory hosts (`all`), one host at a time.

It configures Debian-family hosts for automatic security patching using `unattended-upgrades` and manages `needrestart` explicitly.

The role:

- installs `unattended-upgrades`, `apt-listchanges`, and `needrestart`
- enables periodic package-list refreshes
- enables unattended security updates
- limits automatic installation to security updates
- disables automatic rebooting by default
- keeps `needrestart` in automatic mode for ordinary services by default
- prevents `systemd-networkd.service`, `networking.service`, and `NetworkManager.service` from being restarted automatically
- supports `security_updates_needrestart_mode: "l"` when every service restart should be deferred to a maintenance window

Ubuntu 24.04 and later can automatically restart affected services after APT transactions. The network-service exclusions are intentional: restarting the active network manager can interrupt connectivity and can remove runtime-only secondary or floating addresses until their persistent configuration is reapplied.

The default policy therefore keeps security packages installing automatically while deferring critical network-manager restarts. Other affected services can still be restarted automatically so patched libraries take effect promptly.

Automatic reboot remains disabled. Reboots and any deferred critical-service restarts are controlled maintenance actions and can be coordinated with `system-update.yml`.

Run on one canary first:

```bash
ansible-playbook playbooks/operations/security-updates.yml \
  --limit SERVER_NAME
```

Then roll out to the fleet:

```bash
ansible-playbook playbooks/operations/security-updates.yml
```

This playbook is intentionally separate from `site.yml`. It targets every inventory host (`all`) and configures unattended security updates on Debian-family hosts; non-Debian hosts fail the role's platform assertion. Automatic reboot remains disabled.

## Optimization

Optimization is run only through `playbooks/operations/optimize.yml`; it is not applied by `site.yml`. The playbook defaults to the `common` inventory group and accepts an explicit `optimize_hosts` host-pattern override.

```bash
ansible-playbook playbooks/operations/optimize.yml

# Preview without applying changes
ansible-playbook playbooks/operations/optimize.yml --check --diff

# Override the play target for a canary that is outside `common`
ansible-playbook playbooks/operations/optimize.yml \
  -e optimize_hosts=Test-DE
```

The repository now owns the complete `optimization` role; it no longer downloads or executes ServerTools. The role selects RAM-aware S/M/L/XL capacity tiers, preserves already-higher kernel capacity values, can incorporate `optimization_expected_users`, configures supported BBR/qdisc settings, manages file-descriptor and optional CPU/NIC tuning, caps journald, enables NTP when available, and optionally retires conflicting files from the former ServerTools integration. Normal runs use batched sysctl probes and one final safety verification; legacy migration and network-counter deltas are opt-in via `optimization_migrate_servertools=true` and `optimization_report_network_counters=true`.

Before and after tuning it verifies critical live sysctls and checks that the default route, interface IPv4 address set, resolver file, live qdisc (unless explicitly opted in), and running Docker container set were not unexpectedly changed. Normal repeat runs are designed to be idempotent; check mode uses read-only probes and predicts supported kernel modules without loading them.

For opt-in workload/hardware-aware socket and conntrack tuning, use
`optimization_mode=report` first, then explicitly select `apply` for a reviewed
canary. Adaptive mode preserves active qdiscs, application settings and the
existing role-owned sysctl file, and supports a private rollback snapshot.
See [adaptive optimization and rollout](docs/adaptive-optimization.md).
Existing inventories keep the legacy default until opted in.

See [`docs/native-vpn-optimization.md`](docs/native-vpn-optimization.md) for the exact scope, safety boundaries, capacity tiers, check-mode behavior, and validation workflow.

## Iran IP blocking

`site.yml` enables Iran destination IP blocking only on members of
`pasarguard_nodes` or `port_forward_nodes` when `iran_ip_block_enabled` is true.
Hosts outside both groups automatically disable any previously installed
Iran IP block table and update timer. Set `iran_ip_block_enabled: false`
in host-specific inventory variables to exempt a host in either group,
including an Iran-based server or GRE endpoint. Ping Control is independent.

## ICMP / Ping Control

`playbooks/operations/ping-control.yml` manages **IPv4 ICMP Echo Request (Ping) replies** on inventory hosts. This operation is independent of `site.yml` and does not disable SSH or all ICMP traffic.

**Block Ping on all inventory hosts:**

```bash
ansible-playbook playbooks/operations/ping-control.yml \
  -e "ping_action=block"
```

**Allow Ping again on all inventory hosts:**

```bash
ansible-playbook playbooks/operations/ping-control.yml \
  -e "ping_action=allow"
```

**Block Ping on one host only** (use its exact inventory name):

```bash
ansible-playbook playbooks/operations/ping-control.yml \
  --limit Test-DE \
  -e "ping_action=block"
```

**Verify the current setting on all hosts:**

```bash
ansible all -b -m ansible.builtin.command \
  -a "sysctl net.ipv4.icmp_echo_ignore_all"
```

A value of `1` means IPv4 Echo replies are disabled; `0` means they are enabled at the kernel setting. External Ping can also be blocked by other firewall/network rules. The playbook uses `ansible.posix.sysctl` with persistent configuration, so its setting survives reboots.

**Important:** The default `ping_action` is `allow`. Running the playbook **without** `-e "ping_action=block"` allows IPv4 Ping replies. Always specify the desired action explicitly when performing operational maintenance.

This playbook is intentionally excluded from `site.yml`.

---

# Role Responsibilities

The former `common` role was split into focused responsibilities. Current roles are:

| Role | Responsibility |
| --- | --- |
| `ssh_security` | Install the managed SSH public key and enforce server SSH policy. |
| `controller_known_hosts` | Clear the entire controller user's `known_hosts` file before initial connection (all stored fingerprints). |
| `controller_ssh_config` | Maintain inventory-derived SSH shortcuts on the controller. |
| `cloudflare_dns` | Manage the host's Cloudflare A record from inventory. |
| `hostname` | Set the lowercase inventory name as the system hostname. |
| `dns_resolver` | Configure systemd-resolved DNS and restart it when needed. |
| `base_packages` | Install the baseline APT packages. |
| `speedtest_cli` | Install pinned Ookla Speedtest CLI 1.2.0; currently validates `x86_64`. |
| `floatip_manager` | Install the latest stable `floatip` GitHub Release on detected Hetzner hosts, falling back to a reviewed pinned commit while no Release exists; never changes addresses during installation. |
| `monitoring` | Install Node Exporter and generate inventory-driven Prometheus targets. |
| `docker` | Install and start Docker Engine and its plugins. |
| `pasarguard` | Install and configure the PasarGuard node. |
| `pasarguard_watchdog` | Deploy the memory watchdog and schedule it with cron. |
| `abuse_firewall` | Deploy selected-host firewall updates and a daily refresh job. |
| `optimization` | Apply repository-owned native network-host tuning and verification. |
| `security_updates` | Configure unattended security updates through its operational playbook. |
| `system_update` | Perform platform-aware package maintenance and optional reboot handling. |

`base_packages` installs exactly:

```text
btop
curl
cron
```

`cron` is a baseline dependency because the watchdog role uses the `crontab` executable.

The first `site.yml` play runs `base_packages` before the watchdog role in the second play.

---

# Controller SSH Shortcuts

`controller_ssh_config` maintains SSH shortcuts in the SSH config under the Ansible controller user's `HOME`. It runs once on the controller. It renders every host in `groups['all'] | sort`, including hosts outside the current bootstrap target, so each inventory host appears once in a deterministic order.

Aliases and DNS hostnames use lowercase inventory names. For example, inventory name `Node-01` produces the shortcut `ssh node-01` and a `HostName` of `node-01.<domain_suffix>`. The `User` entry comes from `hostvars[host].ansible_user`, falling back to `root` if it is undefined. The `ssh_ubuntu` inventory group supplies `ubuntu` for its members.

The role safely handles a missing SSH config in both normal and check-mode runs. A normal run creates the file before reading and managing it; check mode validates the missing-file case without requiring the file to be written. It owns one clearly marked block in the config, placing it after global directives and before the first `Host` or `Match` section so inventory-specific values can precede generic options such as `Host *`. It does not rewrite unrelated manual entries, `Include` directives, comments, or formatting. A manually defined alias that conflicts case-insensitively with an inventory alias causes a clear failure; the role does not overwrite it. It also rejects inventory names that would produce duplicate lowercase aliases.

Adding or removing inventory hosts, or changing their `ansible_user`, updates only the managed block. Repeating the same run leaves it unchanged. The role does not manage private keys or SSH server configuration; bootstrap host-key cleanup belongs to the separate `controller_known_hosts` role.

The managed block also does not own a controller `IdentityFile`. If the controller uses the project convention of `~/.ssh/ansible_ssh_key`, keep that setting outside the Ansible-managed inventory block, for example:

```ssh
Host *
  IdentityFile ~/.ssh/ansible_ssh_key
```

The public half is read from the controller path referenced by `vault_ssh_public_key_path` and copied into the remote user's `authorized_keys`. Renaming the controller key files therefore requires updating the local SSH `IdentityFile` for the private key and the Vault path for the `.pub` file; remote servers do not store or depend on the controller-side filename.

---

# Operational Tools Installed on Managed Hosts

## Ookla Speedtest CLI

`speedtest_cli` installs Ookla Speedtest CLI version `1.2.0` at `/usr/local/bin/speedtest` from the pinned role defaults. The archive is cached at `/var/cache/ookla-speedtest/ookla-speedtest-<version>-linux-x86_64.tgz` and extracted into `/var/cache/ookla-speedtest/<version>/`. The role accepts the vendor build suffix (for example `1.2.0.84`) and skips all cache and network operations when the installed version matches. Otherwise, a matching SHA-256 permits offline cache reuse; missing or invalid archives are downloaded with TLS and checksum verification. The extracted version is verified before installation. Supply the corresponding `speedtest_cli_archive_sha256` when pinning a different release or custom archive. The current role intentionally validates `x86_64`; unsupported architectures fail clearly instead of silently installing the wrong binary.

## Floating IP Manager

`floatip_manager` installs **only** the upstream `floatip` executable as `/usr/local/sbin/floatip` on hosts whose detected `system_vendor` includes `hetzner`. The controller checks the newest **published, non-draft, non-prerelease** GitHub Release using `https://api.github.com/repos/h-zare-dev/floatip-manager/releases/latest` once per Ansible play. It accepts stable tags of the form `vMAJOR.MINOR.PATCH` and downloads `https://raw.githubusercontent.com/h-zare-dev/floatip-manager/<tag>/floatip`. The same tag is used for all Hetzner hosts in that play. If the latest-release API returns 404 (no published stable Release), the role logs that it is using the pinned fallback commit `e541e59816647df25c771630e35c63eca532bde7` (including the November 2026 networkd race fix). Other GitHub API failures and malformed release metadata are errors, not silently treated as a missing release. As of 2026-11-01, the published stable Release is `v1.0.1`, so it is selected instead of fallback. A new commit on `main` alone **does not** trigger an update; publish a new stable GitHub Release. The role records the installed tag/commit in `/usr/local/sbin/.floatip-manager-installed-ref` and forces a fresh binary download whenever the selected Release changes, without altering idempotence on repeat runs.

The role uses `get_url` to update the CLI **only when `site.yml` is run**; it is not a background updater. Downloading and Bash syntax validation do not run the tool, execute upstream `install.sh`, invoke `netplan` / `networkctl` / `ip addr`, change live addresses, or restart networking. The CLI remains owner `root`, mode `0755`. When there are no Hetzner hosts in the Ansible play, the GitHub request is skipped. Overrides `floatip_manager_latest_release_url`, `floatip_manager_raw_base_url`, and `floatip_manager_release_delegate` exist for tests or explicit deployments.

---

# Monitoring

The `monitoring` role installs and starts Prometheus Node Exporter on managed hosts.

It also generates Prometheus file-service-discovery targets dynamically from the Ansible inventory.

With active managed YAML, open **5 — Inventory Tools → 4 — Monitoring destination**
once. Choose **Same server** or **Separate server** to publish the complete
list immediately and after each confirmed server change. Use the normal Add
Server action once. **Standalone / Off** leaves monitoring independent.
The destination is the Prometheus host, even if Grafana runs elsewhere.
Check the [directory, SSH and retry requirements](docs/discovery-v1.md#automatic-file-discovery-on-save)
before confirming replacement of an existing targets file. Without a choice
the existing playbook settings apply.

In managed YAML, independently administered servers can be registered as
[monitoring-only records](#monitoring-only-servers).
They remain in the Inventory Manager and Prometheus targets, but are never
Ansible execution hosts and do not require SSH credentials or pins. Select the numbered monitoring group alone in the normal Add/Edit wizard (or bulk group membership). Manual pins are optional for managed YAML; otherwise OpenSSH records the first observed identity and rejects unexpected key changes. For an optional manual refresh without provisioning monitored nodes, run the following playbook. Remote publication uses SSH only to the Prometheus host.

```bash
# First select and verify the inventory as shown in the Inventory Manager guide.
ansible-playbook playbooks/operations/monitoring-targets.yml
```

Select managed YAML first and use your usual Vault option if necessary. The
external server must already expose its exporter.

## Prometheus Target Path

By default, the generated target file is stored on the controller at:

```text
/opt/monitoring/targets/targets.json
```

The monitoring role ensures that the parent directory exists before generating the file. Set `monitoring_targets_dir` in normal group vars to change the controller output directory; the filename remains `targets.json`.

Example directory structure:

```text
/opt/monitoring/
├── docker-compose.yml
├── prometheus.yml
└── targets/
    └── targets.json
```

The Prometheus Docker Compose configuration mounts the entire target directory:

```yaml
volumes:
  - ./prometheus.yml:/etc/prometheus/prometheus.yml:ro
  - ./targets:/etc/prometheus/targets:ro
```

Prometheus then reads:

```text
/etc/prometheus/targets/targets.json
```

Example Prometheus configuration:

```yaml
scrape_configs:
  - job_name: 'marzban_nodes'
    file_sd_configs:
      - files:
          - '/etc/prometheus/targets/targets.json'
```

### Why a Directory Mount Is Used

The target directory is mounted instead of bind-mounting a single generated file.

Ansible's template module updates files atomically. With a direct single-file Docker bind mount, a container can continue referencing the previous inode after the host file is replaced.

Mounting the parent directory avoids this issue and allows Prometheus to observe the updated target file correctly.

As a result, adding a new inventory host and running the monitoring role updates the correct file without requiring Grafana to be restarted.

Grafana reads metrics from Prometheus and does not need direct access to the target file.

---

# Docker Provisioning

The `docker` role:

- installs required dependencies
- creates the Docker keyring directory
- installs the Docker GPG key
- configures the official Docker repository
- installs Docker Engine
- installs Docker Buildx
- installs the Docker Compose plugin
- enables and starts Docker

Docker provisioning is applied to application nodes rather than every inventory host.

---

# Application Node Provisioning

The `pasarguard` role handles node installation and configuration.

The workflow includes:

- installer execution
- API configuration
- SAN/certificate configuration
- service protocol enforcement
- service restart when configuration changes
- certificate generation and storage on the node by its upstream installer (not fetched to the controller)

The installer task includes an API key, so only that task uses `no_log: true`
to protect its command and output. Normal installation/configuration tasks
remain visible, and state checks prevent repeated installation.

**Show the certificate directly from a node** (primary inventory IPv4, public PEM,
dates and SHA256 fingerprint; no controller-side file is created):

```bash
ansible-playbook playbooks/operations/show-pasarguard-certificate.yml \
  --limit SERVER_NAME
```

The displayed primary IPv4 is the node's configured `ansible_host` (the same
address used by the Cloudflare A record). Secondary addresses and IPv6 are not
enumerated. If `ansible_host` is not an IPv4 literal, the output reports it as
unavailable rather than guessing or resolving another address.

The default remote path, shared with the PasarGuard role, is
`/var/lib/pg-node/certs/ssl_cert.pem`. If a node uses another location,
override it with `-e pasarguard_cert_path=/actual/path/cert.pem`.
OpenSSL extracts only the public X.509 certificate—even if the input file
also contains a private key. The operation is read-only and reports expiry
information; **it does not issue or renew certificates**. The result is
displayed as a **copy-ready, real multi-line PEM block**: copy the lines
from `-----BEGIN CERTIFICATE-----` through `-----END CERTIFICATE-----`.
No \n text or JSON quotes need to be removed. A dedicated aggregate
callback prints the original public X.509 PEM without altering the default
Ansible output for other tasks. Multiple nodes each get a separate block,
with no interactive pauses.

Previous `site.yml` versions may have left stale `*_cert.pem` copies
under `/opt/pasarguard/certs` on the controller. New runs will not update
or remove those old files. Review any consumers before deleting old local
copies manually. Shell/terminal history and captured playbook logs can still
retain certificate output; do not share it indiscriminately.

---

# Memory Watchdog

The `pasarguard_watchdog` role deploys a memory-watchdog script and schedules it through cron.

Because minimal servers may not include `crontab` by default, `base_packages` installs `cron` before the watchdog role runs in `site.yml`.

---

# Firewall Automation

Firewall rules are applied only to hosts in the dedicated inventory group:

```text
abuse_protected
```

In the second `site.yml` play, `abuse_firewall` runs after Docker, PasarGuard, and the watchdog only when a `pasarguard_nodes` host also belongs to that group.

This allows security controls to be enabled selectively without applying the same network policy to every managed node.

---

# Inventory Design

The public example inventory demonstrates functional host grouping.

Current groups include:

- `all` — every inventory host; Ansible provides this group without an explicit `[all]` section
- `common` — default target group for the standalone native optimization playbook
- `pasarguard_nodes` — application nodes managed by the main deployment
- `ssh_ubuntu` — hosts accessed through an `ubuntu` user with privilege escalation
- `abuse_protected` — hosts receiving additional firewall protection
- `port_forward_nodes` — hosts receiving the independent native nftables Port Forward Manager installer; a host may also belong to other functional groups

Production inventory values are intentionally excluded from the public repository.

Real provider names, addresses, infrastructure details, and credentials should remain in the ignored local inventory.

## Inventory Manager

The interactive Inventory Manager (v1.6.0) is an optional local interface for
organizing your Ansible inventory. Optional remote publication uses Ansible SSH
only to the chosen Prometheus destination. Inventory edits never install software
or delete provider resources. Classic INI remains supported. Managed
YAML adds structured profiles, named SSH keys, encrypted per-server credentials,
and a monitoring-only catalog. No Telegram bot is required.

### Open the manager

From the repository root on the Ansible controller, with Ansible installed:

```bash
python3 scripts/inventory_manager.py menu
```

To use a separate inventory directory (including an existing staged migration),
set the paths below once per shell. Use the actual directory containing your
private `hosts.ini`, adjacent variables and existing managed YAML, not a new
empty directory. The Vault password file is optional for inventories that do
not require encrypted variables; change its path if your controller uses a
non-default location.

```bash
INVENTORY_DIR="$PWD/inventory"  # or /path/to/existing/migration
VAULT_PASSWORD_FILE="$HOME/.ansible/vault_pass"
inventory_manager() {
  python3 scripts/inventory_manager.py \
    --inventory-dir "$INVENTORY_DIR" \
    --vault-password-file "$VAULT_PASSWORD_FILE" "$@"
}
inventory_manager menu
```

### Migrate from INI to YAML

1. Verify a recent encrypted controller backup using the existing
   [backup workflow](#playbook-quick-reference). Stop other inventory edits and
   deployments during migration.
2. Open **5 — Inventory Tools > 2 — Migration & Compatibility > 1 — Migrate INI to YAML**.
   Confirm with `y` to create `hosts.managed.yml`. The wizard checks equivalent
   Ansible host/group variables, leaves the original INI unchanged, validates
   the candidate, and shows the server list and groups. If staged YAML already
   exists, the menu offers **Resume YAML migration** instead; it does not import
   again. Keep the same inventory directory and all associated private files
   and manager state.
3. Review the candidate. To change metadata, credentials or group memberships,
   decline activation (`n` or Enter), return to **Manage servers > Edit server / IP**,
   and select `monitoring` alone for independently administered servers that
   must not be SSH targets. Resume migration after reviewing the changes.
4. Approve activation with `y` only when ready. Existing verified identities are
   retained; all other managed hosts use automatic first-use SSH trust. Manual
   verification is optional; even a completely unpinned inventory may activate.
   Existing invalid/conflicting trust settings and other validation errors must
   still be resolved. Monitoring-only hosts need no SSH trust at all.
5. Enable **5 — Inventory Tools > 3 — Automatic Inventory Selection** once
   to make the selected mode the default for ordinary Ansible commands.
   The migration menu only offers **Switch to Classic** after activation.

### Select the active inventory in Ansible

From the repository root, open the Inventory Manager:

```bash
python3 scripts/inventory_manager.py menu
```

Choose **5 — Inventory Tools > 3 — Automatic Inventory Selection**, then confirm
with `y`. This saves a private local setting, not a change to your shell startup
files or tracked configuration. The repository's native inventory plugin
follows the current Classic/Managed YAML selection on every invocation, so
new SSH sessions and restarts do not require another export. If you previously
exported an inventory override, remove it once in that shell:

```bash
unset ANSIBLE_INVENTORY
ansible-inventory --graph
ansible-playbook playbooks/site.yml --list-hosts
```

For encrypted inventories, retain your usual Vault configuration or
`--vault-password-file` argument. The selector records only the path used for
local validation when a non-default Vault password file was specified.

The dashboard reports whether automatic selection is enabled and warns if
`ANSIBLE_INVENTORY` overrides it. The setting is per checkout and is included in
encrypted controller backups. It is not enabled automatically for existing
Classic installations. When enabled, invalid selected managed inventory stops
execution rather than falling back to INI. Explicit `-i` and environment
inventory overrides remain supported, including `-i localhost,` for recovery.
The repository's `ansible.cfg` must be in use; the selector does not change
system-wide Ansible settings.

To return to Classic while keeping automatic selection, use
**5 — Inventory Tools > 2 — Migration & Compatibility > 1 — Switch to Classic**.
To disable automatic selection, use **5 > 3** again. Both choices require
confirmation. Classic does not receive managed YAML changes and has no
monitoring-only exclusion. Do not select Classic to bypass an SSH identity
mismatch or edit the frozen source INI during managed operation.

For a separate private inventory directory or a one-off manual selection,
use the existing manager function from [Open the manager](#open-the-manager):

```bash
selected_inventory="$(inventory_manager path)" &&
  test -n "$selected_inventory" &&
  ansible-inventory -i "$selected_inventory" --vault-password-file "$VAULT_PASSWORD_FILE" --graph
```

Omit the Vault flag if it is unnecessary. Use the same explicit `-i` for
subsequent playbooks, or export `ANSIBLE_INVENTORY` intentionally. A migration
staging directory does not change the default of another checkout.

### Main menu reference

| Menu | Submenus and purpose |
| --- | --- |
| **1 — List / search servers** | View server metadata, groups, address and port separately; enter a number or name for details, `/` to search. |
| **2 — Manage servers** | 1 Add server; 2 Bulk import servers (CSV); 3 Edit server / IP; 4 Rename server; 5 Replace server; 6 Remove server. |
| **3 — Groups & profiles** | 1 Browse groups; 2 Manage profiles; 3 Bulk group membership. |
| **4 — SSH & credentials** | 1 SSH Key Management; 2 SSH Trust Management. |
| **5 — Inventory Tools** | 1 Validate Inventory; 2 Migration & Compatibility (state-aware one-time migration, resume staged YAML, or switch to Classic); 3 Automatic Inventory Selection (persistent default), 4 Monitoring destination (sync on save or standalone). |
| **0 — Back / Exit** | Return to the parent menu or exit from the main menu. |

Use the displayed numbers. Server and group selections support comma-separated
numbers where prompted, for example `1,3,5`. Changes are previewed; `y` commits,
while `n` or Enter cancels (`[y/N]`). Invalid fields are re-prompted immediately.
Ctrl-C cancels unsaved work. The dashboard shows local controller information,
project source version separately from Ansible core, and inventory status;
it does not indicate live server health. `NO_COLOR=1` disables colors.

### Add and edit servers

Open **2 — Manage servers > 1 — Add server** (or **3 — Edit server / IP**).
Follow the numbered selections at each step:

1. Enter a unique server name and address (IP or DNS), then select the provider.
2. Accept or change country (`DE` by default), location (`Germany` when country
   is DE), and type (`VPS` by default). Use a two-letter ISO country such as
   `FR` or `IR`, not a calling code. Existing entries keep their values.
3. Choose environment and select deployment, performance and maintenance
   profiles from the numbered lists. Choose at most one per profile category;
   omitted categories keep their defaults.
4. Select functional groups by comma-separated numbers or names. Accept the
   suggested/current groups with Enter; use `:none` to clear them. The
   deployment profile suggests groups, but the selected memberships determine
   playbook targeting. Provider alone does not determine SSH user or role.
5. Optionally enter hardware description and pool. For SSH-managed entries,
   enter SSH port (default 22), login user or inherited default, and select
   authentication. Monitoring-only entries skip these SSH questions.
6. Review the summary and confirm with `y`.

| Field | Purpose / examples |
| --- | --- |
| Provider | SSH username suggestions, e.g. `hetzner`, `aws`, `ovh`; no live auto-detection. |
| Deployment | Intended server function; `pasarguard_node` suggests `common,pasarguard_nodes,abuse_protected`, `port_forward` suggests `common,port_forward_nodes`. Review these before accepting. |
| Performance | Workload label such as `balanced`, `forwarding`, or `tunnel`; does not apply Optimize settings by itself. |
| Maintenance | A selection label such as `batch_1`, `batch_2`, `manual`; does not schedule or run maintenance. |
| Environment | `production`, `development`, `staging`, `test`, or a custom label. |
| Pool | Optional logical traffic/capacity cluster, e.g. `pool-1`. |
| Hardware | Optional description, e.g. `8 cores / 16 GB`. |

Managed inventory checks ISO country codes (when present), address syntax,
port range and normalized endpoint uniqueness before saving. Register custom
profiles before assigning them. Existing free-form maintenance and environment
labels can stay unchanged. A validation error leaves the saved file untouched.

Edit IP and Rename preserve the stable server ID. Use **Replace server** for a
rebuilt or genuinely replaced machine; this starts a new logical identity and
requires reviewing credentials and trust. Use **Remove server** to remove its
inventory record, not to delete the actual server.

### Groups and profiles

Use **3 — Groups & profiles** to browse groups, create custom profiles or edit
deployment group suggestions. Editing a profile does not silently change
existing group memberships. For multiple entries choose **Bulk group membership**,
select server numbers, choose Add or Remove, select group numbers, and confirm.
Derived `meta_provider_*`, `meta_country_*`, `meta_location_*`, `meta_kind_*`,
`meta_deployment_*`, `meta_performance_*`, `meta_env_*`, `meta_pool_*` and
`meta_maintenance_*` groups support Ansible targeting and are reserved by the
manager; they are not manually assigned functional groups.

### SSH authentication and keys

Choose authentication during Add/Edit, not in a separate server credential menu:

- **Password:** press Enter at the hidden password prompt to use the shared
  Vault credential, or enter the server-specific password. Select the sudo
  credential separately if needed for a non-root/inherited user. Server-specific
  credentials are encrypted in Vault, never written in plaintext to YAML.
- **SSH key:** choose the shared controller key/configuration or a saved named
  key. Auto Bootstrap does not use a password fallback for this selection.
  Select passwordless sudo explicitly if appropriate.
- **Edit:** accept the existing authentication to preserve it unchanged.

Register reusable keys in **4 — SSH & credentials > 1 — SSH Key Management**:

| Option | Action |
| --- | --- |
| 1 — Import SSH Key | Enter a reusable label and path to an existing private login key on the controller, not its `.pub` file. The supported key is operator-owned and usable without a passphrase; the registered copy is stored privately with mode 0600. |
| 2 — Rename SSH Key | Change the label and its managed assignments without changing the key. |
| 3 — Replace SSH Key | After authorizing the new public key on the affected servers and backing up the old key, replace the local copy. Does not grant remote access or test the new key. |
| 4 — Remove SSH Key | Remove an unused registered copy; an assigned or referenced key cannot be removed. The original source file is untouched. |

Keep private keys, real inventory, and Vault files out of Git. Use format-3
encrypted backups for managed inventory and registered key copies. The shared
controller login key remains separate from this named registry.

### SSH trust and rebuilt servers

**4 — SSH & credentials > 2 — SSH Trust Management** contains:

- **1 — Automatic Trust (Default):** read-only policy and status view. Automatic
  trust records the first host identity seen by SSH and rejects unexpected
  changes afterward. The first observation is not independently authenticated.
- **2 — Manual Verification (Advanced):** optional **Verify Single Server**
  with a provider-console verified public host key, or **Import Verified Host
  Keys** from an independently trusted OpenSSH known_hosts file. Do not treat
  an unverified scan as a verified identity.

`AUTOMATIC` means the managed first-use policy is set; `VERIFIED` means a manually
verified identity is recorded; `PENDING` is a staged entry without a managed
trust policy; `MONITORING` means the entry has no SSH target. None of these
statuses is a live connectivity test. Login keys prove who you are to the
server; host keys prove the server's identity to you.

If a known identity changes unexpectedly, stop and verify why. For a known
rebuild/replacement, select **Replace server** after independently confirming
the replacement and review the credentials. Do not delete the entire known_hosts
file or bypass a mismatch. A mere IP edit keeps the identity and existing trust.
See [technical SSH trust details](docs/infrastructure-foundation.md).

### Monitoring-only servers

In the normal Add/Edit flow select the **`monitoring` functional group alone**,
not just the deployment profile named monitoring. This stores the record in the
managed YAML catalog rather than in the Ansible host graph. It needs no SSH
credentials or pin and is excluded even from `all` Ansible executions. It is
still visible in the Inventory Manager and included in Prometheus discovery.
To return it to managed status, Edit the server, choose execution groups, and
review its authentication. If a legacy real group already uses the name
`monitoring`, resolve that conflict before using the reserved catalog group.

For manual publication only, select and verify the managed inventory in your shell and refresh the Prometheus targets with the following playbook.

```bash
ansible-playbook --vault-password-file "$VAULT_PASSWORD_FILE" \
  playbooks/operations/monitoring-targets.yml
```

The independent server must already expose Node Exporter (default port 9100)
to Prometheus. This playbook does not configure it or change its firewall.
Classic INI does not apply the monitoring-only exclusion.

### Bulk CSV import and noninteractive commands

Use **2 — Manage servers > 2 — Bulk import servers (CSV)** with a local CSV containing
exactly the following columns. Use semicolons between functional groups:

```csv
name,ip,port,provider,country,groups
node-demo,192.0.2.40,22,hetzner,DE,common;pasarguard_nodes
external-demo,192.0.2.41,22,custom,DE,monitoring
```

CSV contains non-secret metadata only. An invalid row rejects the entire batch;
review authentication and metadata afterward. The CLI works independently of the
interactive interface using the shell function defined above:

```bash
inventory_manager import    # one-time INI migration only
inventory_manager validate  # local validation
inventory_manager path      # print selected inventory path
inventory_manager menu      # interactive interface
```

For remote operations, use standard Ansible commands after verifying inventory
selection. Review the [Playbook Quick Reference](#playbook-quick-reference) for
Bootstrap, Site, Optimize, Audit, firewall controls, updates and backup/recovery.
The [Infrastructure Foundation technical guide](docs/infrastructure-foundation.md)
explains validation, trust, migration and recovery internals.

---

# Secrets and Ansible Vault

Environment-specific and sensitive values are referenced through Ansible Vault.

Examples include:

- bootstrap passwords
- privilege-escalation credentials
- API credentials
- domain configuration
- controller-side SSH public-key path
- external provider tokens

The public repository contains only a safe example:

```text
inventory/group_vars/all/vault.yml.example
```

The example follows the controller key naming convention:

```yaml
vault_ssh_public_key_path: "/root/.ssh/ansible_ssh_key.pub"
```

This variable is a controller-side file path, not a filename that must exist on managed servers.

Create a local production copy:

```bash
cp inventory/group_vars/all/vault.yml.example \
  inventory/group_vars/all/vault.yml
```

Encrypt it:

```bash
ansible-vault encrypt \
  inventory/group_vars/all/vault.yml
```

Production Vault files and Vault password files must not be committed. Keep API credentials and tokens in the ignored Vault data, never in tracked files.

---

# Public Repository Safety

This repository is sanitized for portfolio use.

Public files:

```text
inventory/hosts.example.ini
inventory/group_vars/all/vault.yml.example
```

Local production inventory, Vault data, Vault password files, and SSH private-key patterns are excluded through `.gitignore`. Repository validation uses only sanitized example data. Production deployment and testing are manual, operator-controlled actions.

Never commit:

- real production inventory
- Vault passwords
- decrypted secrets
- private SSH keys
- API tokens
- real infrastructure credentials
- sensitive domains or internal configuration
- command output containing credentials

---

# GitHub Release and Versioning

The repository has a curated `CHANGELOG.md` and a manual publication workflow in `.github/workflows/release.yml`. Releases are **not** deployments to production hosts.

To publish a version, first update `CHANGELOG.md` with a matching header such as `## [1.2.0] - YYYY-MM-DD`, review/merge the change through `development`, and promote it to `main` after Full Release Qualification succeeds. Wait for the CI run on the merged `main` commit to pass as well. Then, in GitHub **Actions → Release → Run workflow**, select **main** and provide the version (for example `v1.2.0`). The workflow extracts that changelog entry, checks for an existing release, and creates the tag and release from `main`. Keep `main` unchanged between qualification and publication.

Do not rerun publication for an existing tag/version expecting to overwrite it, and do not run it from `development`. Published tags such as `v1.0.0` and `v1.1.0` remain fixed even when newer changes reach `main`. The nftables-only installer was merged after `v1.1.0`; it does not retroactively change that release.

---

# CI and Validation

The mandatory **Secret Scan** job runs Gitleaks (pinned to a reviewed action commit) against Git history. It joins Repository Validation and Molecule Integration in the `CI Gate` dependency list. A detected secret fails the gate; the owner must treat a leaked credential as compromised and rotate/revoke it, not merely delete it from a later commit. No production credentials or hosts are supplied to CI.

**Operational-failure contracts** enforce bounded APT lock waits during system/security maintenance, the existing SSH reconnect-before-upgrade policy, configured reboot timeouts, and fail-closed release metadata checks. These are isolated policy/negative-case unit tests, not production fault-injection tests. See [Operational hardening and remaining test gaps](docs/operational-hardening.md).

**Artifact integrity gap:** FloatIP Manager and Port Forward Manager upstream GitHub Releases currently expose no signed assets or checksum manifests. The current download path uses HTTPS, validated stable tags and syntax checks but **does not** cryptographically authenticate an artifact against an independently trusted digest. A future upstream manifest/signature and verified pin are needed before claiming checksum enforcement.

GitHub Actions is the authoritative validation environment for pull requests and protected branches. The Ansible controller does not need Python development packages, `ansible-lint`, `yamllint`, or Galaxy validation dependencies installed merely to validate repository changes.

The workflow is defined in:

```text
.github/workflows/ci.yml
```

It runs for pull requests targeting `development` or `main`, for pushes to those protected branches, and by manual workflow dispatch.

The CI workflow has a stable final status named `CI Gate`.

1. **Repository Validation**
   - checks out the full repository history without persisting GitHub credentials
   - uses Ubuntu 24.04 with Python 3.13
   - installs the exact versions pinned in `requirements-dev.txt`
   - installs the exact Ansible collections pinned in `requirements.yml`
   - runs `./scripts/validate.sh`
   - validates the sanitized example inventory structure
   - renders and syntax-checks the managed `needrestart` configuration
2. **Molecule Integration**
   - creates disposable Docker targets for Ubuntu 24.04 and Ubuntu 26.04
   - applies the CI-safe `base_packages` and `security_updates` roles
   - reruns convergence and fails if the second run changes state
   - verifies installed packages and generated security-update configuration
   - destroys the test containers after the scenario
3. **Full Release Qualification**
   - runs on `development`, `main`, and pull requests targeting `main`
   - uses disposable privileged systemd containers for Ubuntu 24.04 and Ubuntu 26.04
   - exercises controller-side SSH configuration and known-host cleanup against sandbox files
   - exercises hostname, resolver, SSH hardening, monitoring, FloatIP installer, native nftables Port Forward Manager installer and DNS refresh units (fixture-based, no rule apply), Speedtest installer, PasarGuard with a mock installer, watchdog, Abuse Firewall, and Debian system-update behavior
   - runs Molecule idempotency across the release-system scenario
   - contract-tests Cloudflare, Docker, FloatIP separation, optimization non-goals, and branch/playbook topology without contacting provider APIs
   - exercises optimization tier/capacity calculations with synthetic host facts
   - renders optimization, firewall, and watchdog artifacts and validates them with Bash syntax checks, ShellCheck, and `systemd-analyze verify`

The additional **Secret Scan** and **Controller Recovery** jobs are required for all pull requests and protected-branch pushes; `CI Gate` fails when either does not succeed. Controller Recovery runs the real age/Vault/SSH fixture tests and all seven public backup playbooks with the same Ansible pin as the production installer and the Python 3.13 CI toolchain. Repository Validation does not repeat those tests in CI; local `scripts/validate.sh` still runs them by default. The raw Ubuntu controller installer smoke test is additionally required on protected-branch pushes, promotion PRs, manual runs and any development PR that touches controller-related or unclassified paths. Only narrowly allowlisted, unrelated development PR changes skip the raw installer smoke test; the remainder of Controller Recovery always runs. The raw Ubuntu 26.04 container still exercises the operating system's native Python when that test is required.

For normal feature/fix PRs targeting `development`, Full Release Qualification is skipped to keep feedback fast. It becomes mandatory on the protected promotion path to `main`. The final `CI Gate` fails whenever a mandatory release qualification run does not succeed.

The Python validation and integration-test toolchain is pinned for reproducibility:

```text
ansible-core==2.21.5
ansible-lint==26.9.0
yamllint==1.38.0
molecule==26.9.0
molecule-plugins[docker]==26.7.15
docker==7.2.0
```

The Galaxy collections are also version-pinned in `requirements.yml`, including `community.docker` for the Molecule Docker driver.

`scripts/validate.sh` checks PR diff formatting, YAML lint, Ansible lint, syntax-checks every playbook using an isolated copy of the sanitized example inventory, verifies required operational playbooks, and rejects accidentally tracked production inventory, Vault data, private-key-style filenames, and private-key material.

CI uses no production SSH keys, Vault passwords, Cloudflare tokens, or production inventory and does not contact production hosts. Molecule and Full Release Qualification operate only on disposable containers, generated fixtures, and sandbox controller paths inside the GitHub-hosted runner.

Local validation remains available only as an optional developer convenience. If desired, create a disposable local virtual environment and install the same pinned dependencies, but local validation is not required before opening or merging a PR.

A few existing task-specific ansible-lint findings remain narrowly ignored to preserve production behavior. The existing Docker `apt_repository` deprecation warning remains outside this CI phase.

Production connectivity, deployment, application behavior, and reboot/network verification remain manual operator responsibilities after the repository CI gate passes.

---

# Reliability and Idempotency

Repeated runs should normally report `ok` for already-correct SSH security, Cloudflare DNS records, hostname, resolver settings, baseline packages, controller SSH shortcuts, and monitoring target generation. Ubuntu SSH-user detection is safe in Ansible check mode. GitHub Actions enforces Molecule idempotency for `base_packages` and `security_updates`, and Full Release Qualification expands idempotency coverage across the release-system scenario on disposable Ubuntu 24.04 and 26.04 containers.

The native `optimization` operation is also designed for idempotent normal runs and supports `--check --diff`. An explicit migration run can legitimately report changes while it installs repository-owned tuning files and retires old ServerTools artifacts; once converged, repeated normal runs should report no changes unless the host state or desired variables changed. Local linting and syntax checks validate repository structure; the operator must still verify actual access, DNS, monitoring, networking, and reboot behavior in the production environment.

---

# Recommended New-Server Workflow

For Managed YAML, register the new host and review the plan first.
The [coordinated workflow](docs/coordinated-operations.md) checks DNS before
changing SSH, then runs Auto Bootstrap, Site and service verification.

```bash
python3 scripts/deploy.py deploy --limit NEW_SERVER
python3 scripts/deploy.py deploy --limit NEW_SERVER --execute
```

For a Classic inventory on a newly provisioned password-only server:

```bash
# 1. Add the server to inventory

# 2. Bootstrap SSH/DNS access, then update the OS LAST
ansible-playbook playbooks/bootstrap.yml \
  -e bootstrap_host=NEW_SERVER

# 3. Apply normal desired state
ansible-playbook playbooks/site.yml \
  --limit NEW_SERVER

# 4. Configure unattended security patching
ansible-playbook playbooks/operations/security-updates.yml \
  --limit NEW_SERVER

# 5. Run standalone optimization explicitly if needed
ansible-playbook playbooks/operations/optimize.yml \
  --limit NEW_SERVER
```

Full system upgrades remain a separate maintenance decision:

```bash
ansible-playbook playbooks/operations/system-update.yml \
  --limit NEW_SERVER
```

---

# Skills Demonstrated

This project demonstrates hands-on experience with:

- Ansible
- Infrastructure as Code
- Linux server provisioning
- SSH bootstrap and hardening
- Ansible Vault
- privilege escalation
- inventory design
- group-based configuration
- idempotent role design
- package management
- systemd
- DNS automation
- Docker Engine
- Docker Compose
- Prometheus
- Node Exporter
- Grafana integration
- file-based service discovery
- cron automation
- firewall automation
- native BBR/TCP/conntrack capacity tuning
- Ansible check-mode and idempotency validation
- Molecule integration testing on Ubuntu 24.04 and 26.04
- floating/secondary IP tooling
- pinned operational CLI deployment
- controlled rolling maintenance
- automatic security patching
- reboot management
- operational playbook separation
- Git-based infrastructure workflows
- production-safe repository sanitization

---

# Roadmap

The Infrastructure Foundation milestones A0–A2 are consolidated in v1.6.0.
Coordinated Tune requires at least 10 TCP RTT observations, 1 Mbps and 100 packets/s.
An idle host stops before applying settings. Use representative test traffic.

A3–A5 are available together for development qualification. See [usage and safety limits](docs/coordinated-operations.md).

| Version | Phase | Status |
| --- | --- | --- |
| v1.6.0 | A0–A2: Audit, trust/recovery, Inventory Manager and YAML selection | Implemented; see [Releases](https://github.com/h-zare-dev/ansible-infrastructure-automation/releases) for publication status |
| v1.7.0 | A3: Onboarding and coordinated deployment | Development qualification |
| v1.8.0 | A4: Measured optimization and controlled rollout | Development qualification |
| v1.9.0 | A5: Optional monitoring integration | Development qualification |
| v2.0.0 | A6: Enhanced Controller | Planned |
| v2.1.0 | A7: Optional Telegram interface | Planned |

Classic stays independently usable. Enhanced does not require Telegram,
and optional monitoring does not require any particular Grafana installation.
See the [full roadmap and phase acceptance criteria](docs/controller-roadmap.md)
for delivery details, and the [changelog](CHANGELOG.md) for version history.
Remaining safety gaps include upstream artifact authenticity, isolated
provider-backed role coverage and coordination of concurrent controller writes.

---

# Design Principles

### Bootstrap is separate from normal deployment

Initial trust establishment is different from ongoing configuration management.

### Desired state is repeatable

Normal playbooks should be safe to execute repeatedly.

### Operational maintenance is explicit

System optimization, system upgrades, and other maintenance operations are explicit and separate from `site.yml`.

### Reboots are controlled

Automatic security patching does not automatically reboot production nodes.

### Monitoring follows inventory

Prometheus targets are generated from Ansible inventory instead of being maintained separately.

### Host groups determine responsibility

Application deployment and firewall behavior are applied only where appropriate.

### Secrets stay out of Git

Public repository examples are sanitized and production secrets remain local and encrypted.
