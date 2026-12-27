# Coordinated operations on development

A3, A4 and A5 share one development change. The existing Classic and Managed YAML workflows, manual Bootstrap, Site and standalone Optimize remain available. No timer, external API, automatic restart policy or release is enabled by updating the checkout.

## Development controller

Use a dedicated Ubuntu controller. Run `bash install.sh --development` as root.
This selects branch development under `/root/ansible-project-development`,
a separate venv under `/opt/ansible-controller-development-venv` and a private
home under `/root/.ansible-controller-development`. Host OS packages remain shared.
No production links, profiles or timers are installed in this mode.
Production installation still targets main via `bash install.sh --production`.

Choose 1 for an empty inventory and new encrypted Vault, 2 to verify the existing
lab Vault and keypair, or 3 for code and dependency update only. Existing files
are preserved. Do not reuse a checkout with production links or credentials.
Enter the lab shell for every session with
`bash /root/ansible-project-development/scripts/development.sh`. Exit to leave it.
Use Managed YAML inside this shell. The installer does not migrate old private data.
The lab uses test.invalid, generates a private UUID when the lab key prompt is
empty, and defaults to DNS disabled and discovery off. For a monitoring test
set monitoring_discovery_mode to api and use a lab-only snapshot destination.
Keep remote backup and recovery in the production workflow.

## A3 · Plan and deploy

Use the controller virtual environment at the repository root. Start in Inventory Manager, register a host, choose a login method and sudo policy, then validate and activate Managed YAML. The command checks the selected inventory again under its lock. Explicit aliases only. Inventory groups, wildcards, duplicates and monitoring-only records cannot be deployment targets. Inventory management pauses while this command owns the lock. Separate raw Ansible commands do not observe this lock.

~~~bash
python3 scripts/deploy.py deploy --limit node-01
python3 scripts/deploy.py deploy --limit node-01 --execute
python3 scripts/deploy.py decommission-preview --limit node-01
~~~

Review the plan, OS upgrade and possible reboot window first. Bootstrap and Site share cloudflare_dns_mode. The default required policy checks
token access to the named zone before SSH or password changes. A successful
read cannot guarantee write permission. Optional skips only an absent token.
An invalid supplied token still fails. Disabled makes no Cloudflare calls.
For one coordinated run, use `--dns required`, `--dns optional` or `--dns disabled`
on both plan and execution. This override does not persist to later Site runs.
Node certificate generation still requires a domain suffix. Use an isolated test zone and test credentials for full qualification. The coordinated command does not forward arbitrary skip tags. Isolate the monitoring destination as well, or explicitly set monitoring_discovery_mode to 'off' in the lab. Use --inventory-dir and --vault-password-file when outside the standard checkout. The default login is the effective inventory user. --provider-user selects the first configured provider hint for a confirmed image. --user ubuntu overrides a single run. Persist a corrected login in the inventory separately. No account guessing. Use root or an authorized sudo-capable account. Never enter a credential on the command line.

The existing key-first Auto Bootstrap verifies fresh keys, classifies marked hosts and supports partial hardening resume. A missing key with password fallback disabled stops with PASSWORD_REQUIRED. Changed-key diagnostics stop with HOST_IDENTITY_CHANGED. Compare the console fingerprint before updating trust. An unreachable or ambiguous classification cannot proceed to Site. A second key login verifies the completion marker and privilege before Site. The final gate checks the exporter, running node with a matching Vault credential and forwarding executable as applicable. It never enables forwarding rules. Service checks do not prove external connectivity.

For a confirmed provider-expired password, verify python3-pexpect in the controller system Python (/usr/bin/python3 by default, configurable via deploy_expiry_interpreter), pin the host from an independent fingerprint, and register its current credential in Vault. Use this flag only for an explicitly confirmed first login.

~~~bash
python3 scripts/deploy.py deploy --limit node-01 --user ubuntu --expired --sudo-follows-login --execute
~~~

Omit --sudo-follows-login for independent sudo or NOPASSWD. Only the standard English OpenSSH password, current UNIX password, new password, confirmation and passwd success sequence is supported. A delegated Ansible module uses strict host verification and one password attempt. Recovery is staged in the encrypted host credentials before opening the session. Unknown prompts, MFA, timeout and failure leave pending_password in Vault and block automatic retries. Check the provider console and reconcile the per-ID Vault entry privately with ansible-vault edit before clearing pending_password. Never paste recovery values into logs or chat. A successful transition promotes the new password and starts a fresh Ansible process. Normal deployment never requests forced rotation implicitly.

Per-host reports are under reports/operations/<operation>/<server_id>/. An exit of 2 signals an operation stop. Exit 3 requires controller review. An incomplete receipt or unknown outcome requires inspection before resuming. No remote output is retained by the wrapper. Decommission preview is a checklist for DNS, aliases, monitoring and credential references. It makes no provider calls and deletes nothing.

### Node verification and controlled reconciliation

The verifier accepts exactly one container named node, pg-node or pasarguard with
the pasarguard/node image. For a custom deployment set deploy_node_container to
an exact name and pasarguard_image_repository to the expected untagged repository.
It checks container state, Docker health when defined, the node .env and the active
API_KEY against common_api_key. No key is printed. A panel holding a different
key can still fail. Confirm the node certificate and status from the test panel.

A mismatch stops verification without rotating anything. First confirm Vault
is authoritative and plan for interruption. For a standard Compose node only,
preview and then explicitly recreate one selected container if needed.

~~~bash
ansible-playbook playbooks/operations/reconcile-node-key.yml --limit node-01 --check
ansible-playbook playbooks/operations/reconcile-node-key.yml --limit node-01 -e confirm_node_recreate=node-01
~~~

Update the matching panel entry privately and verify authenticated service.
For service `node`, custom Compose project names are read from Docker labels.
The working directory, single docker-compose.yml and container ID must agree
with the selected project, including during preview. Manual layouts and
multi-file overrides require review. The previous .env stays in memory during
the operation. A failed recreation or verification triggers an attempt to restore
the file and check the prior service. NODE_KEY_ROLLED_BACK still fails the play.
On NODE_RECOVERY_REVIEW_REQUIRED, interruption or loss of contact, inspect the
file and running service privately before retrying. Avoid concurrent edits.

Direct Site and Optimize share pipelining and two SSH transport retries with
the coordinated path. This policy leaves the inventory trust settings, initial
Bootstrap and forced password exchange alone. If resets persist, correlate SSH
server logs with the failed stage before changing rate limits.

## A4 · Watch and tune

~~~bash
python3 scripts/deploy.py watch --limit node-01 --execute
python3 scripts/deploy.py tune --limit node-01,node-02 --profile tcp_endpoint
python3 scripts/deploy.py tune --limit node-01,node-02 --profile tcp_endpoint --execute
python3 scripts/deploy.py deploy --limit node-01 --tune --profile forwarding --execute
~~~

Watch checks services and records diagnostics. When the kernel omits /proc/net/stat/nf_conntrack, Audit tries the read-only conntrack -S counters. If neither source is installed, Audit keeps UNKNOWN for the three event counters. Watch reports LIMITED coverage and can complete only if the capacity check and all other findings pass. Failed reads, resets, missing capacity and unrelated unknowns still require review. It has no restart action. Existing independently configured watchdogs remain separate. The first alias is the canary. Remaining hosts run singly, alternating server_pool where possible. Any host failure stops the sequence. Use a single canary invocation for a longer manual soak before the remainder. For tuning, review the independent Optimize report and choose one explicit workload or one unambiguous performance_profile. balanced maps to general, tcp_endpoint to pasarguard_node, forwarding to port_forward and tunnel to gre_tunnel. Use standalone Optimize for specialized profiles.

The controller collects 10-second samples and waits 30 seconds by default after apply (--settle 5–600). Each sample needs at least 10 established TCP RTT observations, 1,000,000 combined
bits/s and 100 combined packets/s across default-route interfaces. These floors
screen out idle hosts. Operators still need stable, representative load.
INSUFFICIENT_SAMPLES or INSUFFICIENT_TRAFFIC stops a weak baseline before apply.
A valid baseline records BASELINE_READY. Loss of evidence after a proven change
triggers rollback. For comparable healthy windows, rtt_trend reports IMPROVED
when baseline RTT exceeds 1.5 times the new RTT plus 5 ms, otherwise STABLE.
This indicator alone cannot establish throughput improvement.

The comparison requires active traffic, connection tracking, socket RTT, default route and qdisc data. Socket RTT is a local sample across established connections. Process open-file limits and up to 64 container starts are diagnostic. A critical baseline blocks tuning. A route or container-start change, incomplete sample, duration drift over 10%, throughput or packet-rate drift over 25%, increased drops, CPU, memory or conntrack up over 10 percentage points, retransmissions up over 1 per 100 segments, or RTT above 1.5 times baseline plus 5 ms stops progression.

Only a proven change in this operation qualifies for automatic adaptive rollback. The module checks transaction ownership, file drift, memory and conntrack safety, then verifies persisted and live restoration. Service and audit checks run again. A rollback still stops the rollout. Loss of contact, ambiguous apply or an unsafe rollback needs manual inspection. Never assume a disconnected server recovered. Rollback covers adaptive settings only. Validate reboot persistence and real workload behavior on disposable hosts before fleet adoption.

## A5 · Optional discovery

See [discovery setup](discovery-v1.md). If Site reports DISCOVERY_SYNC_RETRY, retry just the discovery playbook. Add --annotations only when the independent worker is configured. A worker outage cannot block deploy. No bot or NOC access is required.

## Installing collections

The validation and controller installers use the same requirements.yml. Ansible Galaxy returned HTTP 503 during qualification. The three existing collection versions now resolve to immutable commits in their official GitHub repositories. The Docker collection's dependency community.library_inventory_filtering_v1 is also pinned (1.1.5). Allow Git HTTPS access to github.com/ansible-collections and extra space for Git checkouts. Run ansible-galaxy collection install -r requirements.yml and check ansible-galaxy collection list. Do not ignore a failed install.

Development uses a private collection cache. The first run with this installer
refreshes the four pinned Git collections and records their manifests. Subsequent
runs check the Git pins, manifests, file indexes and payload checksums locally.
Only missing, damaged or changed collections are requested again. Keep the full
dependency set pinned in requirements.yml. A failed refresh stops the installer.
Production installation keeps its existing Galaxy workflow.
