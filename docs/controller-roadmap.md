# Independent Ansible controller · architecture and delivery plan

Living roadmap: A0–A2 are implemented; A3–A5 are in development qualification. A6–A7 are planned. Existing playbooks and inventory remain supported during migration. The controller owns host identity, inventory, credentials, lifecycle and remote execution. Telegram is an optional UI. Monitoring is independently deployable. Purchasing servers is outside scope.

## Release roadmap

The previous published baseline is [v1.3.0](https://github.com/h-zare-dev/ansible-infrastructure-automation/releases/tag/v1.3.0) (15 December 2026). Infrastructure Foundation is consolidated into v1.6.0. See the [changelog](../CHANGELOG.md) and [GitHub Releases](https://github.com/h-zare-dev/ansible-infrastructure-automation/releases) for published versions; a version in the source does not itself constitute a published tag.

| Target | Phase | Status | Expected outcome |
| --- | --- | --- | --- |
| `v1.4.0` | A0 | Implemented in v1.6.0 | Audit Linux hosts and establish a read-only performance baseline. |
| `v1.5.0` | A1 | Implemented in v1.6.0 | Automatic SSH trust, optional verified pins and encrypted backup and recovery. |
| `v1.6.0` | A2 | Implemented in v1.6.0 | Interactive inventory, groups and profiles, validated INI migration, optional persistent selection. |
| `v1.7.0` | A3 | Development qualification | Onboard a new host and run Bootstrap, Site, approved tuning and verification in one operation. |
| `v1.8.0` | A4 | Development qualification | Measure tuning results by workload and roll out changes in small batches. |
| `v1.9.0` | A5 | Development qualification | Integrate monitoring optionally while keeping standalone file discovery available. |
| `v2.0.0` | A6 | Planned | Introduce the Enhanced Controller with local jobs, locks, history and audit records. |
| `v2.1.0` | A7 | Planned | Add the optional Telegram interface for approved controller operations. |

Classic remains available throughout the 2.x series. Enhanced works without Telegram, and only Ansible connects to managed hosts. The discovery API's `v1` identifies its own contract and is independent of the Ansible release number.

A0–A2 are delivered together in the v1.6.0 source. The operator verified managed YAML migration, automatic selection and local target resolution, and the feature promotion passed CI. Publication is a separate step on main. See the [operator guide and acceptance criteria](infrastructure-foundation.md). The earlier target versions remain historical milestones; v1.4.0 and v1.5.0 are not separate releases.

See the [combined A3–A5 operations guide](coordinated-operations.md). The existing Auto Bootstrap remains supported; A3 adds provider-aware onboarding, safe first-login password changes and coordinated deployment. Adaptive Optimize report/apply/rollback is already available in v1.6.0; A4 retains measured workload validation and controlled rollout. No full-fleet post-migration deployment, independent live SSH/restore qualification or performance improvement is implied by the local inventory verification.

## Installation contract

| Installation | Required functionality | Must work without |
| --- | --- | --- |
| Classic | Standard playbooks, local inventory wizard, provider and workload profiles, onboarding, audit, deploy, encrypted recovery | Persistent API, job database, bot, external monitoring |
| Enhanced | Classic plus CLI, local jobs, locks, history and optional read-only discovery | Telegram, external NOC |
| Ansible + Telegram | Enhanced plus authenticated management API and separate bot/Mini App | Any specific Grafana deployment |

Keep fresh, restore, update and mode-change separate. Installer runs local tasks only. Offer interactive and unattended selections. Check OS, dependencies, disk and existing versions before mutations. Never recreate inventory or rotate keys on mode changes. Back up, validate and preview. Disable API access and revoke UI sessions when removing Telegram. Downgrade preserves job history for optional later restoration. Test each fresh install, upgrade, downgrade and restore without contacting production.

## A0 · v1.4.0 · Baseline and safety

Map existing roles, targets, delegated writes, handlers, marker semantics and reboot behavior. Add a read-only Linux audit with kernel, CPU modes, queues, memory pressure, OOM, FD limits, interfaces, resolver, conntrack, service status and collector coverage. Separate “unknown” from zero. Redact findings. Use only synthetic inventory in CI. Establish running configuration and workload baseline before changing performance settings.

Exit when repeated lab audits report zero changes, failed hosts remain visible and existing commands pass compatibility checks.

## A1 · v1.5.0 · Trust, backups and recovery

Plan a separately reviewed migration away from global known-host resets. Use automatic trust on first use for managed inventory, with optional independently verified pins per host and port. Treat mismatches as a stop. Preserve authorized emergency keys and verify key-only access and required sudo in a fresh session before restricting existing access. Review supply-chain pinning, restart limits, firewall ownership and delegated writes.

Version the backup manifest before adding new persistent state. Include active inventory, host/group overrides, trusted host identities, custom profiles, encrypted credentials and mode configuration. Validate old and new archives, reject unsafe paths and duplicates, protect decryption material and test isolated restore. Cancel migration if the restored inventory differs or credentials cannot be recovered.

## A2 · v1.6.0 · Interactive inventory before YAML cutover

Ship a local Python wizard in Classic. Support search, preview, multi-select, add, edit, rename, readdress, replace, custom groups, bulk import and removal. Collect name, address, port, provider, country, location, hardware, workload, optional additional roles, environment, pool and maintenance group. Keep secrets out of ordinary files and command arguments. Generate immutable server IDs. Distinguish renaming from replacement.

Provider profiles set suggested usernames and image defaults. Deployment profiles select roles. Performance profiles set independently reviewed options. Preserve multiple memberships. Reject incompatible policies, especially applying geography-specific blocking to excluded hosts. Generate groups from metadata and preserve existing functional group names. Expose a final target list and effective settings before approval.

Import INI in shadow mode. Compare host/group membership, inherited variables, launch targets and SSH users against the old source. Report ambiguous conversions. Lock writes, compare revisions, stage changes, validate with ansible-inventory and replace atomically. Permit one selected source at a time. Never regenerate over manual edits silently. Before activation prove round-trip parity and retain the original INI. Allow explicitly enabled persistent inventory selection, honor explicit overrides and fail closed for invalid managed state.

## A3 · v1.7.0 · Onboarding and one-command deployment

Support key-first access, verified provider-supplied root or ubuntu credentials, approved user override, sudo variants and recognized forced password changes. Prefer provider/image hints. Bound attempts and stop on unknown prompts, MFA or lockout risk. Store any required recovery secret securely before rotation. Keep secrets out of argv, logs, callbacks, history and chat. Interactive CLI and non-interactive callers share status codes including PASSWORD_REQUIRED and HOST_IDENTITY_CHANGED.

Plan deployment around explicit targets. Validate identity, onboard when needed, run existing Bootstrap, apply Site, apply only approved profile tuning, verify service and publish a per-host receipt. Preserve existing independent playbooks. Use a fresh inventory parse between registration and deployment. Maintain marker-last semantics after required OS updates and reboot. Keep automatic fresh-host discovery separate from staged changes on active nodes. Never treat an unreachable skip as full success.

Exit with disposable tests for key-only, password, expiry, failure during rotation, reconnect, failed sudo, partial resume and repeat runs. Verify decommission previews DNS, monitoring, aliases and credentials separately. Never delete a provider resource.

## A4 · v1.8.0 · Operational safety and measured tuning

Separate TCP endpoint, forwarding, tunnel and balanced workloads. Collect comparable pre/post load, latency, throughput, packets, drops, memory, queue and conntrack data. Check actual process limits and container start times. Make watch decisions report-only initially. Require sustained service failure evidence and restart budgets before any future automatic action. Add canary batches separated by redundancy pool. Stop on service degradation, preserve previous config and verify recovery. Test reruns and reboot persistence on disposable hosts.

## A5 · v1.9.0 · Optional monitoring integration

Support off, local or delegated file discovery, and the optional [v1 interface](discovery-v1.md). Make destination, port and labels configurable. Generate from the complete validated inventory even on a limited run. Guard shared files against concurrent changes. No hardcoded local panel. Test a remote Prometheus, missing NOC and stale snapshots. Publish deployment events asynchronously. A failed integration returns a warning and retryable sync result without repeating host changes.

## A6 · v2.0.0 · Enhanced Controller

Provide a typed operation catalog with eligible hosts, parameters, defaults, risk, confirmations and result schema. Validate all inputs on the controller. Add CLI and Runner events, persistent job IDs, per-host outcomes, resource locks, bounded workers and audit retention. Preserve existing output callbacks. Document that unmanaged raw CLI calls cannot be assumed to share scheduling; guard shared writes at their implementation boundary. Test duplicate requests, simultaneous CLI and bot operations, worker restart, cancellation and partial failure. Never retry an unknown destructive result automatically.

## A7 · v2.1.0 · Optional Telegram interface

Only the controller and its Ansible modules initiate server access. The UI requests approved operations and displays sanitized results. No inventory authority, SSH access, Vault keys or arbitrary shell. Validate signed sessions and freshness, restrict identities and permissions, require stronger confirmation for fleet-wide changes, use short-lived direct credential submission to the controller and isolate bot network access. Recheck inventory revision and resolved hosts at execution. Test disabled bot, revoked session, replayed request, invalid parameters, offline monitoring and bot restart with an active job. Remove the bot and prove that local administration still works.

## Release policy

Follow Semantic Versioning. Keep 1.x changes backward compatible and use patch releases for compatible fixes. Before publishing 2.0.0, document any breaking changes, the migration from 1.x and the tested rollback procedure. Review each milestone against its acceptance tests before assigning a release tag.

Use small reviewed PRs against development. Keep feature flags off until the corresponding exit checks pass. Separate changes to SSH trust, firewall, reboot and data migration. Require synthetic fixtures, lint, idempotency, rollback rehearsal and an operator-owned canary for production rollout. No production hostnames, tokens, private keys or monitoring exports in Git.
