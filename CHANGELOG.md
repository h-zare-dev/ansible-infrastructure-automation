# Changelog

All notable changes to this project are documented in this file.

The project follows Semantic Versioning for published releases.

## [Unreleased]

### Monitoring

- Choose local, separate SSH or standalone monitoring once in Inventory Tools. Integrated managed inventories publish Prometheus file discovery automatically on server saves and retry pending changes at the next launch or save.

### Development qualification fixes

- Scope SSH pipelining and bounded transport retries to direct Site and Optimize plays.
- Validate managed metadata, normalized endpoints and new profile assignments.
- Verify Compose project ownership before key repair and restore prior state on failure when safe.
- Block coordinated tuning on sparse samples or idle traffic and report RTT trends.
- Reuse verified development collections and refresh changed pins or damaged installs.

- Check exact PasarGuard image, state and API key drift. Add separate single-node repair.
- Preflight Cloudflare before coordinated deployment and support explicit DNS policies.
- Isolate development installs and improve SSH transport resilience and Docker APT setup.

### Coordinated operations (v1.7–v1.9 milestones)

- Add explicit deployment plans, verified completion, opt-in expired password handling, receipts and decommission previews.
- Add a report-only watch, measured canary tuning and transaction-bound rollback.
- Add optional local, delegated and TLS discovery, snapshot validation and a separate annotation worker.
- See [setup and qualification limits](docs/coordinated-operations.md). No release tag or automatic rollout is implied.

## [1.6.0] - 2026-12-26

Combined A0/A1/A2 Infrastructure Foundation (planned 1.4, 1.5 and 1.6
milestones), including adaptive Optimize and Inventory Manager refinements.

### Added

- Opt-in Automatic Inventory Selection under Inventory Tools: ordinary Ansible
  commands use the selected Classic or managed YAML inventory across new
  sessions. Validate managed state before execution, preserve explicit
  inventory overrides, and include the private selector setting in encrypted
  controller backups. No shell startup changes or recurring exports.
- Read-only Linux Audit with bounded counter sampling, per-core CPU,
  memory/PSI, TCP, conntrack, network error deltas, service and exporter
  coverage, optional private reports and explicit unreachable outcomes.
- Interactive inventory manager with stable server IDs, provider/deployment/
  performance profiles, multiple group memberships, bulk CSV import and
  shadow INI-to-YAML migration with effective-variable parity checks.
- Automatic SSH identity trust on first use for managed YAML, optional independently verified manual pins,
  per-host encrypted initial/sudo credentials and imported private login keys.
  Preserve emergency authorized keys and verify key-only privileged access
  before managed SSH hardening.
- Optional format-3 encrypted controller backup with managed inventory,
  trust, per-host Vault, profiles and overrides; retain format-2 recovery.


- Opt-in adaptive Optimize report/apply/rollback modes with hardware and
  workload-aware TCP/socket and conntrack sizing, conservative conflict
  detection, targeted verification and private last-transaction rollback.
  Existing inventories retain legacy defaults; live qdisc and CPU steering
  changes are excluded from this phase.
- Select the monitoring functional group in Add/Edit (or numbered bulk membership): keep independent exporter targets in
  the managed YAML catalog and Inventory Manager without exposing them as
  Ansible execution hosts or requiring SSH pins/credentials. Refresh Prometheus
  targets with the controller-only monitoring-targets playbook.
- Numbered multi-select bulk group membership; no manual group-name entry.
  Preserve SSH identities on address changes; confirmed Replace starts a new identity.

- Move bulk CSV import to Manage servers; replace Import & migration with
  Inventory Tools and a state-aware INI-to-YAML migration wizard. Resume staged
  YAML without re-import, preview local validation, optionally activate using
  automatic SSH trust for unpinned hosts, or switch explicitly to Classic.
- Removed the redundant terminal Help menu; the README is the complete
  operator guide, including migration, activation, credentials and examples.
- Simplified SSH menus: named login-key management (type and assignment
  counts, import, transactional rename, explicit local replacement, and
  protected removal) and automatic trust status with optional advanced
  manual verification. Authentication remains in Add/Edit Server.
  Existing SSH trust and login-key references remain intact on upgrade.
- Bulk import independently verified public SSH host keys from a selected
  OpenSSH known_hosts file and view per-server trust status. Match exact
  endpoints (including hashed names and custom ports), report missing,
  conflicting, revoked or unsupported records, preview fingerprints and
  commit eligible pins together only after explicit trust confirmation.
  Preserve existing pins and require review of existing-pin conflicts.

- Choose shared or per-server Vault password versus reusable SSH login key during
  Add/Edit/Replace, with explicit sudo credential selection and encrypted
  transactional updates. Register named private keys once and use them across
  hosts; include them in optional encrypted format-3 controller backups.
- Numbered multi-selection of deployment, performance, maintenance and
  functional groups, environment presets, editable deployment suggestions and
  optional advanced hardware/pool metadata. Existing SSH trust and deployment
  gates remain in force.

### Changed

- Use default-No `[y/N]` inventory confirmations; new server forms prefill DE,
  Germany (for country DE) and VPS without relabeling existing inventory.
- Show operational metadata and functional group memberships (including parent
  groups) in the server list, with separate copy-ready IP/DNS and SSH port columns.
  Use the available terminal width and retain every field on narrower screens.
  Clarify the host-key verification prompts without altering the trust policy.
- Redesign the interactive Inventory Manager with a controller dashboard,
  project/Ansible versions, colored hierarchical menus, searchable server
  tables, details, numbered selections and contextual workflow help. Existing
  migration, trust and explicit commit/activation safeguards remain intact.
- Normalize group member ordering before managed inventory round-trip validation
  so rename and multi-server edits do not fail solely because of list order.

### Fixed

- Use the actual host page size in explicit legacy TCP memory sizing.
- Retry invalid Inventory Manager inputs in place, including ISO country codes,
  endpoints, usernames, profile selections and groups; preserve earlier answers
  and retain final transactional validation. Clarify shared SSH/Vault defaults
  versus per-server credentials and server-identity pins.

### Validation

- Main promotion of PR #127 passed repository validation, controller recovery,
  Secret Scan, Molecule integration and Full Release Qualification.
- Operator verified migration and activation of the managed YAML inventory,
  enabled persistent automatic selection and confirmed the selected groups and
  Site target list with ordinary Ansible commands. These were local inventory
  checks, not a new fleet deployment or performance qualification.

## [1.3.0] - 2026-12-15

Minor release introducing inventory-scoped network policies and faster
native network optimization.

### Added

- Manage persistent IPv4 and supported IPv6 ICMP echo-response policies
  through a reusable `ping_control` role in Site, preserving the standalone
  operation and inventory `ping_action` configuration.
- Add an independent Iran destination IP blocking role using a dedicated
  nftables output table, validated IPv4/IPv6 lists, daily refresh and cached
  boot restoration. Preserve reply traffic and existing forwarding and
  Abuse Firewall configuration.
- Support automatic policy reconciliation on Site and explicit per-host
  opt-outs with `iran_ip_block_enabled: false`.

### Fixed

- Enable Iran IP blocking only on `pasarguard_nodes` and
  `port_forward_nodes` when the policy is enabled. Stop and disable the
  managed services and timer and remove the owned table on excluded hosts.
  Iran-based hosts in either eligible group still need an explicit opt-out.

### Performance

- Batch 17 scalar/TCP sysctl probes into one request and 18 verification
  reads into one request; perform one final verification in normal runs.
- Make former ServerTools migration and network-counter delta sampling
  opt-in, retaining before/after verification for explicit migration.
- Preserve tuning targets, conntrack utilization warnings and network,
  Docker and SSH safety checks.

### Validation

- Add offline network policy, group-scope, cleanup and optimization execution
  contracts to normal CI and Full Release Qualification.
- Main promotion of PR #111 passed all six CI jobs, including Full Release
  Qualification and Secret Scan.
- Operator Site validation on main: 16 reachable hosts completed without
  failed tasks; both Iran hosts and Fair-Bots had the old block removed and
  remained excluded on a repeat run. One host refused SSH.
- Operator optimization validation on development: 15 of 17 hosts completed
  with no changes; one Docker container-set guard failed on Fair-Bots
  (operator reported no service issue), and one host refused SSH. No
  measured wall-clock speedup or post-reboot GRE validation is claimed.

## [1.2.2] - 2026-12-05

Patch release fixing conntrack exhaustion on low-memory network forwarders.

### Fixed

- Raise the small-host conntrack target to 262,144 entries, with RAM-budgeted
  sizing based on live connection counts and optional expected user demand.
- Preserve higher existing limits, restore drifted conntrack settings, verify
  live hash buckets when writable, and warn at 70% utilization.
- Correct the interface transmit-drop counter in optimization reports.

### Validation

- Exercise ten capacity cases, including the saturated 927 MiB forwarder,
  stable reruns, memory-budget constraints and higher existing limits.
- Run the capacity and interface-counter regressions in regular PR CI.
- Operator validation: Optimize completed on 13 reachable hosts with zero
  failed tasks; one existing SSH-unreachable host was excluded from tuning.
  The affected forwarder's live limit and bucket count were verified at
  262,144 and 65,536 respectively.

## [1.2.1] - 2026-12-05

Patch release fixing Auto Bootstrap discovery reporting for offline hosts.

### Fixed
- Report unreachable discovery hosts as `FAIL (unreachable; skipped)`
  without failing successful Bootstrap operations on other inventory hosts.
- Keep the SSH key-to-password fallback informational and report the failed
  password probe at final host classification rather than as a duplicate error.
- Preserve actual provisioning failures, security and adoption assertions,
  the manual Bootstrap workflow, and the final-only completion Marker.

### Validation
- Cover unreachable discovery in both preview and normal runs with isolated
  CI fixtures; verify zero exit status, no provisioning, and no fatal output.
- Operator validation: 14 hosts, 11 already managed, one newly bootstrapped
  successfully through reboot and completion Marker, and two unreachable
  hosts skipped; final assertions passed and every recap row had zero failures.

## [1.2.0] - 2026-12-02

Adds encrypted controller disaster recovery, safer automatic fleet onboarding,
native nftables tooling, offline-safe Speedtest installation and streamlined CI.

### Native forwarding and FloatIP tooling
- Install only the native nftables v2 CLI and units on fresh forwarding hosts;
  preserve existing legacy iptables tooling and live rules on legacy hosts.
- Resolve the latest stable Port Forward Manager release consistently per play;
  install DNS refresh service and timer without activating forwarding or timers.
- Resolve the latest stable FloatIP Manager release once per play for detected
  Hetzner hosts, with a pinned fallback only if no stable release exists.
  Replace the executable when its selected reference changes, without invoking
  the tool or modifying live networking.

### Bootstrap and maintenance safety
- Add inventory-wide automatic Bootstrap discovery with completion markers,
  key-first authentication, verified partial-host recovery and parallel onboarding.
- Run system updates last during Bootstrap, after flushing SSH handlers and
  verifying reconnection; clear the controller known_hosts file at Bootstrap start
  as documented, with the associated host-trust tradeoff.
- Add conservative BIOS GRUB target preflight before Debian APT upgrades;
  refuse ambiguous boot-device repairs and retain bounded APT lock waits.
- Require Gitleaks and preserve the protected-branch CI Gate.

### Speedtest and CI
- Skip all archive and network work when the pinned Ookla version is installed.
  Reuse verified SHA-256 cache archives offline; enforce checksum and TLS
  validation on required downloads and verify the extracted version.
- Standardize recovery CI on Ansible Core 2.21.5 and Python 3.13, remove duplicate
  recovery fixture runs, cache Python downloads and conditionally skip only the
  raw Ubuntu installer smoke test for allowlisted unrelated development PRs.
  Keep seven backup playbooks, real recovery fixtures, timer checks, secret scan
  and core Molecule mandatory; preserve full qualification on main promotions.

### Production controller encrypted backup and disaster recovery
- Lower the recovery password minimum to 12 characters; retain age encryption,
  all other password checks and the recommendation for a strong passphrase.
- Add a numbered Restore/Verify source menu, normalize terminal paste delimiters
  without trimming recovery passwords, and make the default no-timer choice
  explicit without deprecated boolean coercion. Exercise prompt paths in CI.
- Consolidate management into seven public backup playbooks, with interactive
  setup, unified status/history and explicit automatic-backup enable/disable.
- Use standard age passphrase encryption for format-2 backups, including
  backup settings but never the recovery password. Restore locally or from
  Telegram (pinned latest or authorized private forwarded document).
- Validate Vault/SSH and rebuild managed shortcuts in a private staging
  area before restoring absent files; add a root installer entrypoint,
  ignored recovery directory and isolated lab timer integration tests.
- Isolate Fresh and Repair Vault commands from ambient Ansible config and
  Vault identities; verify the intended password in real CLI regressions.
- Add a standalone Ubuntu controller installer with Fresh and Restore choices,
  pinned Ansible Core and Galaxy collections, and clean-main checkout safety.
- Back up six required format-2 payload entries (including Vault password and
  backup settings) with manifest verification, optional confirmed Telegram
  delivery and a daily systemd timer.
- Keep the recovery password outside the archive, refuse destructive restores,
  and regenerate SSH aliases locally from Inventory. Legacy key-encrypted
  backups still require their original recovery identity and tooling.
- Add isolated real-age cryptographic restore tests. No Production host
  access, remote updates or modifications to the PasarGuard SQL backup.


### Unreachable hosts in sequential security and system-update runs
- Probe all inventory hosts before entering single-host serial batches for
  both security-update and full system-update operations; skip unreachable
  servers while preserving one-at-a-time maintenance for connected hosts.
- Recheck connectivity just before each host's update, and report skipped
  hosts only after the rest have been processed. Keep genuine update failures
  visible and maintain a non-success fleet summary when hosts were skipped.
- Add isolated real-Ansible regressions for both operations with an offline
  loopback target between two local canaries; never run production updates
  in CI. Preserve system-update reboot, GRUB and package role behavior.

### Automatic Auto Bootstrap recovery
- Plain `ansible-playbook playbooks/bootstrap-auto.yml` now automatically
  retries marker-absent hosts with recognized managed SSH Hardening and
  a verified authorized official Ansible key, without resume-specific
  parameters.
- Keep unknown hardening, invalid Markers and unverified key states
  fail-closed. Preserve all standard roles, OS updates, reboot behavior,
  and final-only completion Marker writing.

### Auto Bootstrap output
- Show neutral fallback messages for optional SSH key, password and key
  verification probes that cannot connect; suppress the misleading red
  UNREACHABLE/ignored noise for those probes only.
- Keep real Bootstrap failures, final discovery assertions, and the ordinary
  stdout output visible through an extension of Ansible's default callback.

### Certificate display
- Show exactly one primary inventory IPv4 (`ansible_host`) alongside the public
  certificate; never enumerate secondary addresses. Non-IPv4 inventory values
  are reported as unavailable. Preserve read-only, copy-ready PEM output.
- Render on-demand PasarGuard X.509 certificates as verbatim, copy-ready,
  multi-line PEM instead of a JSON debug string containing escaped \n.
  Use a narrowly scoped aggregate callback rather than an interactive
  pause or a global stdout format change. Keep remote-only extraction and
  private-key safety guarantees.

### Cleanup and operational improvements
- Retired the completed one-time Bootstrap Marker adoption utility and two
  redundant standalone playbooks (SSH security and Port Forward Manager).
  Their active roles remain in the standard Bootstrap/Site workflows.
- Kept existing automatic Bootstrap Marker safety checks and made the
  probe use the shared Marker and SSH hardening paths.
- Removed unsupported RedHat package-maintenance code; Debian-family
  system updates remain in place.
- Stopped copying PasarGuard SSL certificates to the Ansible controller;
  added read-only `show-pasarguard-certificate.yml` for direct public X.509
  PEM, fingerprint and validity inspection on selected nodes.
- Protected the credential-bearing PasarGuard installer task output while
  retaining normal operational logging and current controller `known_hosts`
  clearing behavior.
- Reused the Abuse Defender script path default in deployment, cron and
  handler, and removed obsolete migration documentation and CI checks.

## [1.1.0] - 2026-10-22

Adds group-based, standalone installation and maintenance of iptables Port Forward Manager, improves controller SSH host-key cleanup reliability, and completes operational documentation.

### Added

- `port_forward_manager` role to install pinned Port Forward Manager CLI and systemd unit on supported Debian/Ubuntu hosts.
- `port_forward_nodes` inventory group for targeted installation using `site.yml`, independent of PasarGuard and FloatIP Manager.
- Standalone `playbooks/operations/port-forward-manager.yml` for updating only the forwarding tool on selected group members.
- Release-lab Molecule fixture coverage for Port Forward Manager installation and idempotency on Ubuntu 24.04 and 26.04.

### Fixed

- Serialized controller-side `known_hosts` removals via `throttle: 1` to prevent concurrent delegated writes and intermittent idempotency failures.

### Documentation

- Added explicit Ping `block`/`allow` commands, per-host targeting, and current-state verification; clarified that the default action is `allow`.
- Audited README against all eight playbooks, role inventory, branch workflow, CI, and release process.
- Updated repository structure, third `site.yml` play, `port_forward_nodes` group, and standalone forwarding operations guidance.

### Safety and Validation

- Port Forward Manager installation preserves existing `rules.db` and enables persistence without applying, restarting, or reloading live forwarding rules during Ansible runs.
- Retained required GitHub Actions gates and Full Release Qualification on protected main-branch promotions.
- Operator-reported three-host Port Forward Manager rollout completed with repeat runs showing `changed=0` on `IP-Tun`, `ReyCloud-IR`, and `Test-DE`.
- No production deployments are performed by GitHub Actions.

## [1.0.0] - 2026-10-08

First stable release of the Ansible infrastructure automation project.

### Added

- Production-oriented Ansible architecture for multi-node Linux infrastructure.
- Secure SSH bootstrap, public-key deployment, SSH hardening, and controller-side SSH shortcut management.
- Cloudflare DNS management with unique A-record enforcement.
- Hostname and systemd-resolved configuration.
- Baseline package management and pinned operational tooling.
- Docker Engine installation from the official Docker repository.
- PasarGuard node installation, configuration, certificate retrieval, and memory watchdog automation.
- Prometheus Node Exporter deployment and inventory-driven Prometheus target generation.
- Abuse Firewall automation for selected hosts.
- Pinned Ookla Speedtest CLI installation.
- Pinned FloatIP Manager installation on detected Hetzner hosts, without coupling Ansible to live Floating IP management.
- Independent operational playbooks for system updates, security updates, ICMP control, and native network optimization.
- Native RAM-aware network optimization with BBR, conntrack, TCP buffer, backlog, file-limit, RPS/RFS/XPS, journald, NTP, and swap-aware tuning.
- Ansible check-mode support and non-regressive safety checks for optimization.
- Automatic security patching with `unattended-upgrades`.
- Explicit `needrestart` policy protecting critical network-manager services from unattended restarts.
- GitHub Actions CI with pinned validation dependencies.
- Repository safety checks, YAML linting, Ansible linting, syntax checks, sanitized inventory validation, and generated-configuration validation.
- Molecule integration and idempotency testing on Ubuntu 24.04 and Ubuntu 26.04.
- Full Release Qualification using disposable systemd-enabled containers.
- Release qualification coverage for SSH, resolver, monitoring, FloatIP installer behavior, Speedtest installer behavior, PasarGuard mock installation, watchdog, Abuse Firewall, security updates, and system updates.
- Contract tests for Cloudflare, Docker, FloatIP separation, playbook topology, and optimization non-goals.
- Synthetic optimization capacity tests for S, M, L, and XL memory tiers.
- Rendered artifact validation with Bash syntax checks, ShellCheck, and `systemd-analyze verify`.
- Protected `development` and `main` workflows with required pull requests and required `CI Gate` status checks.
- Public repository sanitization and example inventory/Vault files for safe portfolio use.

### Changed

- Replaced legacy ServerTools-based tuning with repository-owned native Ansible optimization.
- Kept optimization separate from `site.yml` as an explicit operational action.
- Made GitHub Actions the authoritative repository-validation environment; local validation is optional.
- Hardened monitoring target generation to fall back to inventory hostnames when `ansible_host` is not defined.
- Made Abuse Firewall host-file updates compatible with bind-mounted filesystems while retaining normal Ansible behavior elsewhere.
- Improved generated optimization and firewall scripts to pass ShellCheck without changing their intended runtime behavior.

### Security

- Disabled password-based SSH access in normal managed state.
- Preserved automatic security package installation while keeping automatic reboot disabled by default.
- Protected `systemd-networkd.service`, `networking.service`, and `NetworkManager.service` from unattended `needrestart` restarts.
- Prevented production inventory, Vault data, private keys, and credentials from being tracked by repository validation.
- Kept GitHub Actions read-only with no production credentials, provider API tokens, or production host connectivity.
- Blocked force-pushes and protected-branch deletion through repository rulesets.

### Validation

- Native optimization validated on canary hosts and rolled out across the fleet with idempotent reruns.
- Security-update hardening validated on a canary host and rolled out across the fleet with idempotent reruns.
- Full release qualification passed on disposable Ubuntu 24.04 and Ubuntu 26.04 environments.
- Production `site.yml` rollout completed successfully with no failed or unreachable hosts.

### Operational Notes

- Production deployment remains operator-controlled and is intentionally separate from GitHub Actions.
- Cloudflare provider changes and real kernel/network optimization behavior remain production/canary responsibilities rather than CI-side actions.
- FloatIP Manager installation is independent from live Floating IP configuration by design.

[Unreleased]: https://github.com/h-zare-dev/ansible-infrastructure-automation/compare/v1.6.0...HEAD
[1.6.0]: https://github.com/h-zare-dev/ansible-infrastructure-automation/compare/v1.3.0...v1.6.0
[1.3.0]: https://github.com/h-zare-dev/ansible-infrastructure-automation/compare/v1.2.2...v1.3.0
[1.2.2]: https://github.com/h-zare-dev/ansible-infrastructure-automation/compare/v1.2.1...v1.2.2
[1.2.1]: https://github.com/h-zare-dev/ansible-infrastructure-automation/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/h-zare-dev/ansible-infrastructure-automation/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/h-zare-dev/ansible-infrastructure-automation/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/h-zare-dev/ansible-infrastructure-automation/releases/tag/v1.0.0
