# Optional target discovery v1

Optional interoperable interface. Each project ships this specification locally and tests using fixtures. No cross-repository imports, shared database, credentials or synchronous deployment dependency.

## Automatic file discovery on save

For active managed YAML, choose **Inventory Tools → Monitoring destination** once. Choose based on where Prometheus reads its file, even if the Grafana web UI runs elsewhere.

| Choice | What happens when you save a server |
| --- | --- |
| Same server | Ansible publishes directly to the controller's local targets directory. |
| Separate server | Ansible writes to the Prometheus machine via key-only SSH. It need not appear in the server list. |
| Standalone / Off | No publication from this managed inventory. Existing files are left untouched. A standalone Grafana/Prometheus installation needs no Ansible configuration. |

Select the host-side directory mounted as the Prometheus targets directory, normally `/opt/monitoring/targets`. In remote mode provide the SSH host or alias, user and port. Prepare a dedicated account with Python 3 and write access to this directory. Configure its login key in the controller's OpenSSH configuration or agent and verify the host key independently in known_hosts. The publisher uses strict host verification, no interactive passwords and no sudo. The inventory stores only the destination settings. Do not select a monitored node as the destination unless it actually hosts Prometheus.

**Before confirming**, back up any hand-maintained targets and stop other writers for this file, including the optional API consumer. Confirmation publishes the complete list immediately. Changes replace the entire file atomically and retain one `.previous` copy. New settings supersede playbook discovery defaults for this managed inventory. Site still provisions exporters and skips its own file write. Without a selection the original playbook behavior continues, including development installations with discovery disabled. Classic and staged inventories do not trigger sync on save. Switching to Classic restores its separate playbook policy. Changing destinations leaves the old file untouched.

Use the usual Add/Edit Server, CSV import, group changes, rename, replace or remove action. Each confirmed server change publishes one full snapshot with seven labels, including monitoring-only records. The existing local panel default is retained on the same server and omitted remotely unless configured. Set `monitoring_panel_address` to an empty string to omit the panel entirely. No second registration, web service, polling client or reload is required. Prometheus needs network access to each exporter. Until it is running and accessible a newly published target can be DOWN.

Failed publication leaves the committed inventory in place. The manager displays **pending retry** and retries the latest inventory on the next launch or confirmed server change. There is no timer. Check SSH trust, permissions, the mounted directory, duplicate endpoints and label validity. An empty snapshot is rejected to preserve the last good list. Reconfirm the destination to republish after external changes. The success message confirms the file write only. Inspect the Prometheus Targets view for scrape health.

## Optional API compatibility

Standalone mode uses file_sd_configs with a local JSON file. The optional API mode uses an authenticated private HTTPS GET /api/v1/discovery/node-exporters with a suggested 60-second refresh. A producer returns a complete JSON array, HTTP 200 and application/json. No write operation or command execution is exposed. Example:

```json
[{"targets":["192.0.2.10:9100"],"labels":{"server_id":"demo-01","instance":"demo-node","provider":"lab","country":"de","role":"linux","pool":"lab-a","environment":"lab"}}]
```

Use one record per endpoint. Require unique server_id and instance, valid address and port, all labels strings, no secrets. server_id is immutable for a host lifetime. Rename or IP changes start new Prometheus series; correlate with server_id. A replacement gets a new identity. Keep arbitrary user groups out of labels. Do not mix an old and new source in the same job. Optional additional labels may be ignored.

Publish validated snapshots atomically. Reject conflicting identities and invalid endpoints. Persist a last-known-good snapshot for recovery. A broken source returns a non-success status, never a successful empty list. Require explicit administrative approval for intentional removal of all targets. Alert separately on freshness and missing expected hosts. On failure restore the previous file discovery configuration and verify target parity and scrape health.

Test without the other repository using local JSON, a stub HTTP endpoint and synthetic series. Include add, rename, IP change, deletion, duplicate ID, empty list, bad TLS, stale source and restart during outage. Monitor counts, expected labels and discovery age. Optional annotations carry UTC timestamps, operation ID, server ID and outcome only. Failure of an annotation must not fail the deployment.

## Producer configuration

Set monitoring_discovery_mode in group_vars/all so Site and the independent refresh use the same policy. Choose 'off' (quoted), local (default, existing instance labels), delegated (set monitoring_discovery_delegate to the inventory alias of Prometheus and optionally monitoring_discovery_become), or api (publish a separate local snapshot). Off suppresses target publication only. The exporter role is independent. Use an absolute monitoring_targets_path, monitoring_node_exporter_port and optionally monitoring_exporter_port per host. The compatibility local panel uses monitoring_panel_address and monitoring_panel_instance. Set the address to an empty string to omit it. Delegated and API modes omit it by default. Use one writer per destination.

Set monitoring_discovery_labels to true for v1 labels on file targets. API always requires these labels and a stable server_id on every host. The full catalog includes monitoring-only records. Use plain label values, up to 128 characters. Unknown provider, country and environment default to unknown. The default pool is default. Configure a private monitoring_discovery_snapshot path for API mode. Use trusted, operator-owned directories. The exported JSON contains internal addresses. A refused or empty snapshot preserves the previous file. A successful changed publication rotates one .previous copy. No intentional empty publication is exposed.

~~~bash
ansible-playbook playbooks/operations/monitoring-targets.yml
python3 scripts/noc_bridge.py serve --snapshot /var/lib/noc/targets.v1 --token-file /run/secrets/discovery --cert /etc/noc/tls.crt --key /etc/noc/tls.key
python3 scripts/noc_bridge.py annotations --origin https://grafana.example.org --token-file /run/secrets/annotations
~~~

Set the snapshot variable to the same absolute filename as the server. Schedule the standalone playbook every minute for API mode, even when unchanged. Its exit status is strict. The read-only TLS service binds loopback on 9443 by default. Use a restricted private interface or proxy with timeouts, admission limits and firewall controls. The response includes X-Snapshot-Unix from publication time and refuses data older than 180 seconds by default. Use separate owner-only token files (24–512 printable ASCII characters without spaces) for read access and Grafana annotation write access. Supply --ca for a private Grafana CA. Run the annotation worker periodically from the checkout. Successful posts consume queued files. Failure leaves them for retry. A crash after delivery may duplicate an annotation. Monitor outbox age and disk usage. Use private backup and retention policies for local reports. No automatic services or secrets are provisioned.
