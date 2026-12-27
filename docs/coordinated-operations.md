# Coordinated operations on development

A3, A4 and A5 share one development change. The existing Classic and Managed YAML workflows, manual Bootstrap, Site and standalone Optimize remain available. No timer, external API, automatic restart policy or release is enabled by updating the checkout.

## A3 · Plan and deploy

Use the controller virtual environment at the repository root. Start in Inventory Manager, register a host, choose a login method and sudo policy, then validate and activate Managed YAML. The command checks the selected inventory again under its lock. Explicit aliases only. Inventory groups, wildcards, duplicates and monitoring-only records cannot be deployment targets. Inventory management pauses while this command owns the lock. Separate raw Ansible commands do not observe this lock.

~~~bash
python3 scripts/deploy.py deploy --limit node-01
python3 scripts/deploy.py deploy --limit node-01 --execute
python3 scripts/deploy.py decommission-preview --limit node-01
~~~

Review the plan, OS upgrade and possible reboot window first. Both Bootstrap and Site reconcile Cloudflare DNS. A placeholder token fails this step. Use an isolated test zone and test credentials for full qualification. The coordinated command does not forward arbitrary skip tags. Isolate the monitoring destination as well, or explicitly set monitoring_discovery_mode to 'off' in the lab. Use --inventory-dir and --vault-password-file when outside the standard checkout. The default login is the effective inventory user. --provider-user selects the first configured provider hint for a confirmed image. --user ubuntu overrides a single run. Persist a corrected login in the inventory separately. No account guessing. Use root or an authorized sudo-capable account. Never enter a credential on the command line.

The existing key-first Auto Bootstrap verifies fresh keys, classifies marked hosts and supports partial hardening resume. A missing key with password fallback disabled stops with PASSWORD_REQUIRED. Changed-key diagnostics stop with HOST_IDENTITY_CHANGED. Compare the console fingerprint before updating trust. An unreachable or ambiguous classification cannot proceed to Site. A second key login verifies the completion marker and privilege before Site. The final gate checks the exporter, running node container (set deploy_node_container to your Docker name filter) and forwarding executable as applicable. It never enables forwarding rules. Service checks do not prove external connectivity.

For a confirmed provider-expired password, verify python3-pexpect in the controller system Python (/usr/bin/python3 by default, configurable via deploy_expiry_interpreter), pin the host from an independent fingerprint, and register its current credential in Vault. Use this flag only for an explicitly confirmed first login.

~~~bash
python3 scripts/deploy.py deploy --limit node-01 --user ubuntu --expired --sudo-follows-login --execute
~~~

Omit --sudo-follows-login for independent sudo or NOPASSWD. Only the standard English OpenSSH password, current UNIX password, new password, confirmation and passwd success sequence is supported. A delegated Ansible module uses strict host verification and one password attempt. Recovery is staged in the encrypted host credentials before opening the session. Unknown prompts, MFA, timeout and failure leave pending_password in Vault and block automatic retries. Check the provider console and reconcile the per-ID Vault entry privately with ansible-vault edit before clearing pending_password. Never paste recovery values into logs or chat. A successful transition promotes the new password and starts a fresh Ansible process. Normal deployment never requests forced rotation implicitly.

Per-host reports are under reports/operations/<operation>/<server_id>/. An exit of 2 signals an operation stop. Exit 3 requires controller review. An incomplete receipt or unknown outcome requires inspection before resuming. No remote output is retained by the wrapper. Decommission preview is a checklist for DNS, aliases, monitoring and credential references. It makes no provider calls and deletes nothing.

## A4 · Watch and tune

~~~bash
python3 scripts/deploy.py watch --limit node-01 --execute
python3 scripts/deploy.py tune --limit node-01,node-02 --profile tcp_endpoint
python3 scripts/deploy.py tune --limit node-01,node-02 --profile tcp_endpoint --execute
python3 scripts/deploy.py deploy --limit node-01 --tune --profile forwarding --execute
~~~

Watch checks services and records diagnostics. When the kernel omits /proc/net/stat/nf_conntrack, Audit tries the read-only conntrack -S counters. If neither source is installed, Audit keeps UNKNOWN for the three event counters. Watch reports LIMITED coverage and can complete only if the capacity check and all other findings pass. Failed reads, resets, missing capacity and unrelated unknowns still require review. It has no restart action. Existing independently configured watchdogs remain separate. The first alias is the canary. Remaining hosts run singly, alternating server_pool where possible. Any host failure stops the sequence. Use a single canary invocation for a longer manual soak before the remainder. For tuning, review the independent Optimize report and choose one explicit workload or one unambiguous performance_profile. balanced maps to general, tcp_endpoint to pasarguard_node, forwarding to port_forward and tunnel to gre_tunnel. Use standalone Optimize for specialized profiles.

The controller collects 10-second samples and waits 30 seconds by default after apply (--settle 5–600). The comparison requires active traffic, connection tracking, socket RTT, default route and qdisc data. Socket RTT is a local sample across established connections. Process open-file limits and up to 64 container starts are diagnostic. A critical baseline blocks tuning. A route or container-start change, incomplete sample, duration drift over 10%, throughput or packet-rate drift over 25%, increased drops, CPU, memory or conntrack up over 10 percentage points, retransmissions up over 1 per 100 segments, or RTT above 1.5 times baseline plus 5 ms stops progression.

Only a proven change in this operation qualifies for automatic adaptive rollback. The module checks transaction ownership, file drift, memory and conntrack safety, then verifies persisted and live restoration. Service and audit checks run again. A rollback still stops the rollout. Loss of contact, ambiguous apply or an unsafe rollback needs manual inspection. Never assume a disconnected server recovered. Rollback covers adaptive settings only. Validate reboot persistence and real workload behavior on disposable hosts before fleet adoption.

## A5 · Optional discovery

See [discovery setup](discovery-v1.md). If Site reports DISCOVERY_SYNC_RETRY, retry just the discovery playbook. Add --annotations only when the independent worker is configured. A worker outage cannot block deploy. No bot or NOC access is required.

## Installing collections

The validation and controller installers use the same requirements.yml. Ansible Galaxy returned HTTP 503 during qualification. The three existing collection versions now resolve to immutable commits in their official GitHub repositories. The Docker collection's dependency community.library_inventory_filtering_v1 is also pinned (1.1.5). Allow Git HTTPS access to github.com/ansible-collections and extra space for Git checkouts. Run ansible-galaxy collection install -r requirements.yml and check ansible-galaxy collection list. Do not ignore a failed install.
