# Optional target discovery v1

Proposed interoperable interface. Each project ships this specification locally and tests using fixtures. No cross-repository imports, shared database, credentials or synchronous deployment dependency.

Standalone mode uses file_sd_configs with a local JSON file. Integrated mode uses an authenticated private HTTPS GET /api/v1/discovery/node-exporters with a suggested 60-second refresh. A producer returns a complete JSON array, HTTP 200 and application/json. No write operation or command execution is exposed. Example:

```json
[{"targets":["192.0.2.10:9100"],"labels":{"server_id":"demo-01","instance":"demo-node","provider":"lab","country":"de","role":"linux","pool":"lab-a","environment":"lab"}}]
```

Use one record per endpoint. Require unique server_id and instance, valid address and port, all labels strings, no secrets. server_id is immutable for a host lifetime. Rename or IP changes start new Prometheus series; correlate with server_id. A replacement gets a new identity. Keep arbitrary user groups out of labels. Do not mix an old and new source in the same job. Optional additional labels may be ignored.

Publish validated snapshots atomically. Reject conflicting identities and invalid endpoints. Persist a last-known-good snapshot for recovery. A broken source returns a non-success status, never a successful empty list. Require explicit administrative approval for intentional removal of all targets. Alert separately on freshness and missing expected hosts. On failure restore the previous file discovery configuration and verify target parity and scrape health.

Test without the other repository using local JSON, a stub HTTP endpoint and synthetic series. Include add, rename, IP change, deletion, duplicate ID, empty list, bad TLS, stale source and restart during outage. Monitor counts, expected labels and discovery age. Optional annotations carry UTC timestamps, operation ID, server ID and outcome only. Failure of an annotation must not fail the deployment.
