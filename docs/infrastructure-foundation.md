# Infrastructure Foundation (v1.6.0)

This delivery groups A0 (1.4), A1 (1.5) and A2 (1.6) into the v1.6.0 release. See GitHub Releases for publication status. Ansible Classic remains usable with the existing INI and playbooks. Inventory selection, trust migration and new security behavior are opt-in. Inventory edits are local unless the operator enables publication to a separate Prometheus host. Automatic username discovery, forced password changes, unified deployment and Telegram control are later milestones.

## A0 · Linux audit

```bash
ansible-playbook playbooks/operations/audit.yml --limit node-01
ansible-playbook playbooks/operations/audit.yml --limit pasarguard_nodes
ansible-playbook playbooks/operations/audit.yml -e audit_sample_seconds=5
ansible-playbook playbooks/operations/audit.yml --limit node-01 --check
ansible-playbook playbooks/operations/audit.yml --limit node-01 \
  -e "audit_report_dir=$PWD/reports/audit/$(date -u +%Y%m%dT%H%M%SZ)"
```

Without a report directory, expected `changed=0` includes check mode. A requested local report writes private JSON files (`summary.json` plus one hash-named file per selected host, with its inventory name inside); these controller writes are reported as changes. Use a new directory per sample. The report is ignored by Git. Back up or delete diagnostic reports according to local retention requirements.

The Linux module samples `/proc` and `/sys`, optionally reads `ip`/`tc` and read-only service status, aggregates container states without environment/config inspection, and checks metric-family availability from the local standard exporter. It does not install dependencies, restart services, modify sysctls, initiate speed tests or query the external NOC. Missing metrics, reset counters and unsupported collectors are `null`/UNKNOWN. Counter deltas use a measured monotonic interval (1–10 seconds). Qdisc counters are cumulative; retransmissions describe local TCP endpoints, not all transit traffic. Guest CPU and interface speed may differ from physical capacity. CPU/RAM 80/95%, conntrack 75/90%, and nonzero error/drop/OOM deltas are diagnostic warning thresholds, not service-level alerts or an instruction to tune. Verify sustained pressure under comparable load. Do not equate an inactive optional service with an outage. A failed/unreachable host remains in fleet output and makes the play incomplete. The structured report is versioned independently from the controller release.

## A1 · SSH trust and credentials

Existing INI commands keep the documented legacy behavior, including `host_key_checking=False` and the manual-bootstrap reset of ordinary `known_hosts`. That legacy path is **not hardened**. Do not use it as a fallback after an unexpected fingerprint mismatch. Managed YAML uses automatic SSH trust by default unless a manual verified pin exists. Automatic trust stores the first observed key in a private `.manager/auto_known_hosts/<server_id>` file using OpenSSH `accept-new` and a stable host-key alias; later key changes are refused. This is trust on first use, not independent identity verification: a malicious first connection can be trusted. Manual verified pins remain optional and use a separate `.manager/known_hosts` file with strict checking; it disables multiplexing so an old connection cannot hide an identity change. The normal controller SSH shortcuts remain independent and do not inherit this dedicated trust file automatically.

1. Import the INI in shadow mode (see A2). Keep a verified backup and console access.
2. Optionally, in the manager, choose **SSH & credentials > SSH Trust Management > Manual Verification > Verify Single Server**. On the server's independently trusted provider console, run
   `awk '{print $1, $2}' /etc/ssh/ssh_host_ed25519_key.pub` to obtain the two fields and
   `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` to obtain the SHA256 fingerprint.
   The server's host key is different from the controller's SSH login key. Obtain the public host key and its SHA256 fingerprint through an independently trusted provider console or server provisioning channel; never trust an unauthenticated network scan as the sole source. Supply the key and independently obtained fingerprint. Mismatches and conflicting effective SSH options are rejected.
3. Activate the managed inventory explicitly; unpinned managed hosts receive automatic trust, while existing verified pins are preserved. Monitoring-only records are excluded from SSH. Test a read-only Audit on a disposable host first. An unexpected host-key mismatch requires independent investigation. Removal removes the matching active pin, never the provider resource or unrelated OpenSSH trust.
4. Managed Bootstrap skips the global known-hosts reset. SSH hardening preserves other authorized keys, stages the official key and verifies key-only login with effective root privilege using a new session before writing sshd configuration. Existing SSH handler validation/reconnect and marker ordering remain. Review the real SSH server's effective config, emergency access and sudo policy on a canary before rolling out. This is a staged migration, not a guarantee of reconnect if an external provider/firewall or sshd policy changes concurrently.


### Bulk host-key migration

Open **SSH & credentials > SSH Trust Management > Manual Verification > Import Verified Host Keys**. Supply the path to a
regular, operator/root-owned OpenSSH `known_hosts` file that contains public host keys
whose identities were independently verified through provider consoles, trusted
provisioning records or an already independently verified trust store. The manager
does not automatically trust the ordinary legacy `~/.ssh/known_hosts`, nor does
it run SSH or `ssh-keyscan`: the legacy Ansible configuration disables host-key
checking, and an unauthenticated scan cannot establish identity.

The source format is the standard OpenSSH record, for example (substitute the actual
verified public key; the placeholders are not valid keys):

```text
192.0.2.10 ssh-ed25519 VERIFIED_PUBLIC_KEY_BASE64
[192.0.2.11]:2222 ssh-ed25519 VERIFIED_PUBLIC_KEY_BASE64
```

The manager matches the actual effective IP/DNS and port, including hashed
known_hosts entries, without guessing aliases. Duplicate identical records are
deduplicated; multiple verified algorithms are supported (prefer Ed25519, then
supported ECDSA/RSA). Conflicting same-algorithm keys, wildcard/negated records,
revocations, certificate authorities, unsupported types and ambiguous endpoints
require independent review. It reports READY, VERIFIED, MISSING and REVIEW and shows
only SHA256 fingerprints, not raw key material. Existing pins are never replaced
by bulk import, and a conflict with a previously pinned host blocks the entire
batch. The source is not modified or retained.

Review the list and answer `y` only if all READY keys were independently
verified. Only READY hosts are changed; the existing transactional pin/inventory
write and effective-variable validation apply. Cancellation writes nothing.
The **Automatic Trust (Default)** view shows the current policy and identity status; verify ambiguous identities using the Manual Verification submenu and a trusted provider console or verified source. Viewing automatic trust is read-only and does not clear a verified identity. Bulk import never activates managed YAML. Manual pins are optional; use the existing explicit Activate action even when some or all managed SSH hosts are not pinned. Do not infer identity merely from
successful SSH login using an Ansible key.

The Add/Edit wizard is the single interactive location for selecting server authentication. Password input is hidden. Enter under Password inherits the existing shared Vault password; a non-empty password is an encrypted server-specific override. Explicit SSH key selection records an empty SSH password (key-only, no password fallback in Auto Bootstrap). For non-root or inherited users, the sudo credential selector offers shared Vault, a custom encrypted sudo password, or passwordless sudo. Per-server overrides are stored in `inventory/group_vars/all/host_credentials.yml`, indexed by immutable server ID. No plaintext password is stored in managed YAML, command arguments, or normal output. The credential update is prepared as ciphertext only after confirmation and rolled back on a failed inventory commit. Existing per-server login-key references remain supported without a separate legacy import menu. Named login keys live in private `.manager/named_keys/<name>` files and may be reused by multiple hosts. Key registration copies an existing operator-owned unencrypted private key; it does not install keys remotely. Use an operator-controlled SSH agent for passphrase-protected keys. Bootstrap honors the selected login-key reference and existing encrypted credential behavior; Auto Bootstrap's separate official controller-key provisioning gate is unchanged. Managed trust supplies the per-host sudo credential to ordinary Ansible operations. Do not embed cleartext passwords or arbitrary commands in inventory variables.

A readdress preserves the ID and the existing verified pin or automatic identity, so a changed host key remains blocked. After verifying an intentional reinstall or replacement through the provider, use Replace to create a new logical ID and review credentials; its first SSH connection records a new key unless manually pinned first. Old automatic trust files remain local for recovery. Decommission removes inventory membership; old local credentials are retained for recovery until the operator explicitly retires them. No provider API deletion. Upstream unsigned release artifacts, shared delegated writes, existing watchdog restart policy and firewall ownership are reviewed below; cryptographic upstream verification and global restart coordinator are outside this migration.

### Recovery

The existing backup menus, age encryption, optional Telegram upload and timer remain. Format 2 archives remain readable/writable for legacy-only inventories. Format 3 is selected when additional private state exists and includes the original INI, managed YAML, source digest, active selection, persistent default selector, pins, per-ID automatic trust files, custom profiles, imported per-host and reusable named login keys, encrypted per-host Vault and private host/group overrides (including archived overrides for removed hosts). Only allowlisted paths are accepted. Symlinks, duplicate entries, unsafe paths, oversize archives and missing required managed state fail verification. Restored data is validated in private staging using the archive's Vault password and Ansible tooling before files are created; aliases are regenerated for the selected inventory. Restore still refuses to overwrite an existing destination and does not run remote provisioning. Manually referenced keys outside the manager, operator SSH configuration, and arbitrary external files are not included. Verify them independently. Existing format-1 archives use the documented legacy recovery path.

## A2 · Interactive inventory and profiles

Start with the [Inventory Manager guide in README](../README.md#inventory-manager)
for the complete operator workflow, migration, menu reference, activation and
shell selection commands. This document describes the implementation and safety
boundaries. The original INI remains frozen while managed inventory is in use.
A manual INI change after import blocks management until reconciled; there is no
silent overwrite. Keep one selected source. Normal `ansible-playbook` without an explicit override uses the Classic default
until the operator enables Automatic Inventory Selection in Inventory Tools.
The selector is per checkout and follows the selected mode in every new
Ansible invocation. It does not update shell startup files, change global
SSH policy, or rewrite Classic INI. Explicit inventory arguments and
environment overrides continue to work. A selected invalid managed inventory
fails closed; Ansible's project configuration also rejects unparsed inventory
sources. Do not roll back to legacy SSH trust after a mismatch.

### Terminal interface

The interactive manager uses the same terminal conventions as Port Forward Manager:
a controller dashboard, colored navigation, a fresh screen per page and an explicit
Back / Exit option. It reports the project **source** version from CHANGELOG
(v1.6.0), separately from the installed Ansible core version,
controller hostname, OS, kernel, CPU/RAM, uptime, selected inventory directory,
local host/group counts and recorded SSH pins. These are local facts, not live
remote health or verification of effective SSH trust. No extra UI package is
required; narrow terminals use a stacked layout, and redirected streams or
`TERM=dumb` disable terminal escape sequences. Set `NO_COLOR=1` for monochrome.

| Main menu | What you can do |
| --- | --- |
| 1 — List / search servers | View separate Address and Port columns, provider/country, kind, deployment/performance/maintenance, functional groups (including parents), hardware, environment, location, pool and trust status. On narrow screens the metadata appears below each row, never hidden. Select a number or name for full details; type `/` to filter. |
| 2 — Manage servers | Add, bulk CSV import, edit IP/metadata, rename, replace or remove. Existing servers can be selected by number or name. Select monitoring in the normal Add/Edit group list for independent monitoring targets. |
| 3 — Groups & profiles | Browse direct members and child groups, create provider/deployment/performance/maintenance/environment profiles, edit deployment suggestions, change membership in bulk. |
| 4 — SSH & credentials | SSH Key Management lists registered key types and assignment counts, with Import/Rename/Replace/Remove. SSH Trust Management displays the automatic policy and provides optional Manual Verification (single or bulk). Authentication selection lives in Add/Edit Server. |
| 5 — Inventory Tools | Validate Inventory independently, or open Migration & Compatibility. The wizard imports only if necessary, validates and previews YAML, then asks whether to activate. An active selection shows Switch to Classic instead. Enable or disable Automatic Inventory Selection independently. Choose the [monitoring destination](discovery-v1.md#automatic-file-discovery-on-save) once for sync on save. Manual SSH pins remain optional. |
| 0 — Back / Exit | Return to the parent menu, or exit at the main menu. |

Changes are previewed and explicitly confirmed with `[y/N]` (Enter or n cancels, y confirms); IDs are immutable except Replace.
The Add/Edit/Replace flow is:

1. Enter hostname, IP/DNS and provider.
2. Enter country, location and server type. New entries default to DE, Germany (only when country is DE), and VPS; press Enter to accept. Existing entries keep their actual metadata, including unknown values, until explicitly edited. Select an environment (production, development, staging, test, or a custom label); blank keeps the default/current value.
3. Choose deployment, performance and maintenance together by comma-separated numbers from the single numbered list. At most one profile per category is allowed; omitted categories keep their defaults. Maintenance groups such as `batch_1`, `batch_2` and `manual` are labels for selecting servers for future maintenance; they do not schedule tasks or set concurrency automatically.
4. Choose functional groups by numbers or names separated by commas. Enter accepts the highlighted selections; `:none` clears them. The PasarGuard node profile suggests `common,pasarguard_nodes,abuse_protected`; port forwarding suggests only `common,port_forward_nodes`. These are editable suggestions, not provider rules. Existing servers retain their memberships unless you explicitly change them. Choose SSH-related groups according to the host's login requirements, not its provider alone. Select `monitoring` alone for monitoring without SSH.
5. Hardware description and pool (a logical capacity/traffic cluster) are optional advanced metadata.
6. Only for SSH-managed servers, enter SSH port and login user/credentials. Provider profiles list candidate SSH usernames; blank SSH login user preserves existing inventory inheritance. They do not automatically determine live login access.
   - **Password:** press Enter for the shared Vault password or enter the server's own password. For non-root/inherited users, select the sudo credential separately.
   - **SSH key:** choose the existing shared controller key/configuration or a registered named key. No SSH password is requested or used as fallback in Auto Bootstrap. An explicit passwordless sudo selection is available.
   - **Edit:** keep existing authentication and encrypted credentials unchanged by pressing Enter.
7. Review the candidate and answer y to commit.

Each field is validated before proceeding: hostname, IP/DNS, port range and duplicate host/port, actual ISO 3166-1 alpha-2 countries, SSH user, authentication choice, profiles and functional groups. Lowercase country codes are normalized. A rejected field is re-prompted without discarding earlier answers. Use `:back` at the port prompt to correct the address; Ctrl-C cancels unsaved changes. CSV import remains metadata-only and rejects the whole batch if any row is invalid. The final explicit commit validates the generated inventory.

Open **SSH & credentials > SSH Key Management**. The table shows each
registered key name, key type and number of directly assigned servers. The
shared controller key remains separately available through the existing SSH
configuration; it is not editable in this registry.

- **Import SSH Key:** enter a unique label (for example `amazon`, `ovh`,
  `ansible`) and the path to an existing **private** key on the controller
  (not its `.pub` file). It must be private, operator-owned and usable without
  a passphrase. Confirm with y. The original is unchanged; the manager saves
  a mode-0600 copy in a mode-0700 directory.
- **Rename SSH Key:** select a registered label by number or name. Rename
  updates all canonical managed login-key references in the inventory;
  if inventory validation fails, the new copy is removed and the original
  remains usable. Existing Vault records, server identities and source files
  are unchanged. Inventory references outside canonical assignments block
  maintenance until reviewed; Classic and private overrides are never rewritten.
- **Replace SSH Key:** select a label and supply a valid replacement key.
  The same label and server assignments are preserved. Before confirming,
  independently authorize the replacement public key on each affected server
  and keep a secure backup of the old key. This action only replaces the local
  private copy; it does not install a key or verify remote access.
- **Remove SSH Key:** removal is blocked if the key is assigned to any server
  or a reference outside managed assignments is detected. Switch those server
  assignments in Edit Server first. The original external key file is never
  deleted. Review out-of-band SSH configuration and dynamic references before
  key maintenance; inventory checks cannot discover all such use.

Format-3 encrypted controller backups contain registered copies. Run a verified
backup before rotation. Do not run external Ansible processes or manually edit
private inventory during key maintenance.

**SSH host identity verification is separate from authentication.** The **SSH
Trust Management** screen shows AUTOMATIC, VERIFIED, PENDING and MONITORING
counts. PENDING means a staged server lacks a managed trust policy; activation
assigns AUTOMATIC unless a verified identity already exists. VERIFIED means
manually verified host key, not live connectivity; MONITORING records are never
SSH targets. Automatic trust records the first observed host key, which is not
independent verification. Manual Verification is optional, with single-server
or verified-file import. The default policy view is read-only and never
downgrades an existing verified identity or resets a trust file. Selecting a
login key does not verify the remote host. Passwords, private keys and raw host
keys are never shown in tables or server details. Enter returns from results;
Ctrl-C cancels the unsaved operation and returns to the main menu. The
command-line `import`, `validate` and `path` entry points remain unchanged.

### Monitoring-only servers

Keep independently administered servers in the inventory manager and Prometheus
target list without authorizing Ansible access. Use **Manage servers > Add server**
or **Edit server / IP**, select the numbered **monitoring** functional group
alone, then review and answer `y`. No separate menu or SSH authentication/port/pin
prompt is needed. The list shows group `monitoring` and trust `MONITORING`.
The deployment profile named monitoring remains separate: selecting a deployment
profile is not equivalent to selecting the functional group. If an imported
inventory already has a real execution group named monitoring, rename that
group before using the reserved virtual group; the manager never silently
converts legacy execution groups.

The managed YAML stores these non-secret records under a reserved
`all.vars.controller_monitoring_only_hosts` catalog, **not** under Ansible hosts
or groups. Thus even a playbook or ad-hoc command targeting `all` cannot contact
them using that inventory. Conversion preserves the logical ID, address and
metadata, removes active execution membership and stored pin/SSH settings
from the YAML entry, and leaves original INI, local encrypted credentials, key
files and host overrides intact. To manage the server again, use Edit server
and select the desired execution groups, then review SSH credentials.
Use **Bulk group membership** to select servers by number and choose Add/Remove,
then select one or several existing groups using comma-separated group numbers.
Selecting monitoring alone in bulk removes execution groups; returning to SSH
management requires Edit so that credentials can be reviewed.

Activate YAML even if managed hosts have no manual pins; automatic trust will
be used. **Classic INI is unchanged and does not implement these exclusions.**
The manager's list includes both modes, but
`ansible-inventory --graph` intentionally contains only executable hosts.

For an optional manual refresh, use the same selected inventory. Remote publication only needs SSH to the Prometheus destination.

```bash
# First select and verify the inventory as shown in the README.
ansible-playbook playbooks/operations/monitoring-targets.yml
```

Append your usual Vault password-file option if your inventory requires it.
This play also works if all entries are monitoring-only. Site publishes targets only when no Inventory Manager destination policy is configured. The detached server must already expose its own Node
Exporter on the configured exporter port (default 9100), reachable from
Prometheus; this operation does not install or configure it or change its firewall.

To reopen an already migrated temporary inventory without importing again:

```bash
python3 scripts/inventory_manager.py --inventory-dir /path/to/migration menu
```

The CSV schema is intentionally non-secret:

```csv
name,ip,port,provider,country,groups
node-demo,192.0.2.40,22,hetzner,DE,common;pasarguard_nodes
```

Provider profiles suggest SSH users, Deployment profiles suggest functional groups, Performance profiles label workload for future measured tuning. Existing role memberships are preserved by default; review the functional groups in the edit prompt when changing a profile. `meta_provider_*`, `meta_country_*`, `meta_location_*`, `meta_kind_*`, `meta_deployment_*`, `meta_performance_*`, `meta_env_*`, `meta_pool_*` and `meta_maintenance_*` are derived selection groups. They are reserved for the manager. `pasarguard_nodes`, `port_forward_nodes`, `common`, `ssh_ubuntu` and other existing groups continue to drive playbooks. Iran-based servers selected with country IR or the Iran tunnel profile receive `iran_ip_block_enabled: false`; review ambiguous imported hosts explicitly. The Performance label does not apply tuning or change Optimize behavior.

Ansible parses the INI in place and the candidate YAML is validated using both the Ansible parser and the inventory CLI. Direct groups, hierarchy, variables and effective host variables must match (except new IDs). Adjacent private overrides are retained and rename moves standard host_vars entries with rollback on validation failure. Unsupported/ambiguous inputs (duplicate SSH endpoints, conflicting groups, unsupported vars, unverified SSH overrides) stop migration. A file lock serializes the manager and backup, a revision hash detects external edits, and private writes use atomic replacement. The default selector takes a shared lock while resolving and parsing the selected file. Explicit inventory commands and manual file editors do not participate in this lock; the selector releases the lock before play execution. Do not run deployment or manual changes during an inventory transition. A multi-file crash can leave managed selection blocked until the last verified backup is restored; the tool never falls back to unverified pins.

Examples using existing playbooks after selecting managed inventory:

```bash
ansible-playbook playbooks/operations/audit.yml --limit meta_country_de
ansible-playbook playbooks/operations/optimize.yml -e optimize_hosts=meta_provider_hetzner -e optimization_mode=report
ansible-playbook playbooks/site.yml --list-hosts --limit pasarguard_nodes
```

## Current execution and safety map

| Entry point | Targets | Main effects / boundaries |
| --- | --- | --- |
| Bootstrap manual | explicit `bootstrap_host`, sequential | SSH hardening and controller aliases, Cloudflare DNS, final OS update and required reboot; completion marker last. Legacy trust reset is controller-local; managed trust skips it. |
| Bootstrap auto | all inventory for discovery; verified new/partial hosts for provisioning | key/password probes, in-memory groups, no on-disk inventory change, no global reset; unreachable/review hosts excluded. |
| Site baseline | all selected hosts | SSH configuration/handler, aliases, DNS and hostname/resolver, packages, Speedtest installation, vendor-detected FloatIP installation, monitoring target generation, ping and Iran IP policy reconciliation. |
| Site PasarGuard | `pasarguard_nodes` | Docker, PasarGuard, watchdog and optionally abuse firewall; service and package changes possible. |
| Site forwarding | `port_forward_nodes` | Native forwarding manager and unit installation; does not activate forwarding by installation. |
| Optimize | default `common`, explicit `optimize_hosts` | Legacy sysctl, limits and performance role; adaptive report/apply/rollback opt-in. Do not tune before evidence or run concurrent adaptive/legacy operations. |
| System/security update | reachable selected hosts, sequential | package upgrades; system update may reboot, unattended policy defers critical service restarts. |
| Audit/certificate view | selected hosts | read-only; certificate viewer emits only public PEM; audit optionally saves private reports locally. |
| Backup/restore | localhost | encrypted controller archives, optional Telegram and timer; never run provisioning. |

Shared controller writes include aliases, monitoring target files, known-hosts legacy reset and backups. Inventory/backup state is locked here; independent `site.yml` executions can still compete for aliases/monitoring. Preserve existing firewall table ownership, avoid overlapping provisioning and use role-specific operations. The later Enhanced job scheduler must enforce shared-resource locks. Existing upstream FloatIP and Port Forward Manager tags lack verifiable checksum/signature assets; HTTPS release retrieval does not independently authenticate contents.

## Acceptance and release

Run repository CI (including Secret Scan and Recovery); validate INI/YAML parity, failed/unreachable Audit and preserved zero-change repeated read-only runs, generated pin mismatch handling, Vault round-trip and version-2/version-3 backup/restore. Follow the repository's existing promotion workflow. On a disposable server, verify real key-only + sudo login, rebuild mismatch, IP change, optional custom key and emergency access before production. Run one canary Node, forwarding endpoint and tunnel audit and compare results with Grafana. No automatic password reset, server purchases, NOC API, job database or Telegram management are added by this phase.
