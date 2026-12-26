# Optional target discovery v1

Optional interoperable interface. Each project ships this specification locally and tests using fixtures. No cross-repository imports, shared database, credentials or synchronous deployment dependency.

Standalone mode uses file_sd_configs with a local JSON file. Integrated mode uses an authenticated private HTTPS GET /api/v1/discovery/node-exporters with a suggested 60-second refresh. A producer returns a complete JSON array, HTTP 200 and application/json. No write operation or command execution is exposed. Example:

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
