# Adaptive Optimize: staged rollout (phase 1)

The existing `optimization` role now has a conservative adaptive path. The
first phase addresses TCP/socket and conntrack capacity, diagnostics, and
reversible persistence. It is intentionally opt-in: existing inventories
continue to use `optimization_mode: legacy` unless an operator selects another
mode. Optimize remains a separate operation, never part of Site.

## Modes and inventory

| Mode | Behavior |
| --- | --- |
| `legacy` (default) | Existing complete optimization workflow, including existing limits, hygiene, performance service and migration policy. |
| `report` | Read-only diagnostic and proposed settings; does not create backup files, load modules, or change sysctls. |
| `apply` | Explicitly reconcile the adaptive subset in the same managed sysctl file; preserve other settings. With `--check`, report prospective change only. |
| `rollback` | Restore the previous adaptive transaction's file and changed live values; with `--check`, preview only. |

Run against a single canary, not the fleet:

```bash
ansible-playbook playbooks/operations/optimize.yml \
  -e optimize_hosts=CANARY -e optimization_mode=report

ansible-playbook playbooks/operations/optimize.yml \
  -e optimize_hosts=CANARY -e optimization_mode=apply --check --diff

# Only after review and an approved maintenance window:
ansible-playbook playbooks/operations/optimize.yml \
  -e optimize_hosts=CANARY -e optimization_mode=apply

# Restore the latest successful adaptive transaction:
ansible-playbook playbooks/operations/optimize.yml \
  -e optimize_hosts=CANARY -e optimization_mode=rollback
```

The report exposes current/proposed values, units in field names, kernel
capabilities, active uplink qdisc, queue count, TCP allocation, cumulative
softnet counters, effective CPU/RAM, profile selection reason and conflicts.
The module reports a structured plan rather than a raw `--diff` of the private
backup. No container environment or configuration is read.

Example **sanitized** host_vars (use real measured hints, not these illustrative
values):

```yaml
optimization_mode: report
optimization_workload_profile: pasarguard_pia
optimization_expected_bandwidth_mbps: 400
optimization_expected_rtt_ms: 100
optimization_expected_connections: 25000
optimization_expected_tracked_connections: 35000
optimization_application_reserve_mib: 0
optimization_tcp_max_mib: 0
optimization_tcp_memory_policy: preserve
optimization_qdisc_mode: preserve
```

| Variable | Meaning |
| --- | --- |
| `optimization_workload_profile` | `auto` or one of the profiles below. Explicit inventory value wins using ordinary Ansible variable precedence (host over group; extra vars highest). |
| `optimization_expected_bandwidth_mbps` | Explicit aggregate bandwidth hint, 0 unknown. Never inferred from virtual NIC advertised speed. |
| `optimization_expected_rtt_ms` | Expected or measured RTT, 0 unknown. |
| `optimization_expected_connections` | Estimated concurrent endpoint connections, 0 unknown. |
| `optimization_expected_tracked_connections` | Estimated conntrack entries, 0 unknown; combined with existing `optimization_expected_users * 36` for compatibility. |
| `optimization_application_reserve_mib` | Application memory reserve, 0 derives reserve from profile and connection hint. |
| `optimization_tcp_max_mib` | Explicit 2–64 MiB tested socket ceiling, 0 automatic; rejected when beyond the memory guard. Only endpoint profiles eligible. |
| `optimization_tcp_memory_policy` | `preserve` (default); `budget` separately opts into global TCP thresholds. |
| `optimization_qdisc_mode` | `preserve` (default) or `persist_only`: select fq as default for future interface initialization when module dry-run succeeds; does not replace active qdisc. |
| `optimization_live_qdisc_replace` | Existing legacy flag retained. Adaptive mode rejects true instead of allowing an unsafe root replacement. |

Automatic workload precedence (first match wins):

1. Explicit workload profile.
2. PasarGuard + PIA membership → `pasarguard_pia`.
3. `pasarguard_nodes` (or old `optimization_profile: vpn-node`) → `pasarguard_node`.
4. `pia_gateways`, `pia_gateway`, `pia_nodes` → `pia_gateway`.
5. `haproxy` / `haproxy_nodes` → `haproxy`.
6. `gre_tunnels` / `gre_tunnel` / `tunnel_nodes` → `gre_tunnel`.
7. `port_forward_nodes` → `port_forward`.
8. `general` fallback.

An explicit GRE or forward-only profile overrides a conflicting group.
PasarGuard plus PIA membership is not guessed from Docker names; configure the
hint on mixed hosts where membership does not describe the workload.

## Calculation and safety

- Use detected RAM, CPU affinity, and cgroup v2 memory/CPU quota ancestry when
  available. CPU count is conservatively rounded down for fractional quotas.
  Architecture, virtualization, kernel, physical core facts, NUMA count, page
  size, NIC driver and queue counts are diagnostic context; this phase does not
  pretend to calibrate CPU/IRQ topology from incomplete facts. cgroup v1 and
  unusual mount layouts fall back to host facts. NIC statistics are not
  interpreted as a speed guarantee.
- Reserve 65% of RAM for combined PasarGuard/PIA, 55% for individual endpoints,
  45% for HAProxy and 40% for other workloads; at 20,000+ expected connections
  reserve at least 65%. Explicit reserve wins. The remaining RAM is a sizing
  budget, not measured free memory. Report MemAvailable separately.
- Endpoint max socket buffer candidate is bounded by remaining MiB / 192,
  CPU count, and RAM. Baselines are 4, 8, 16 or 32 MiB; high BDP can increase
  the candidate within the budget. A low-core host (<=2 CPUs) is limited to
  8 MiB automatically. An explicit tested ceiling may override the baseline.
  BDP = bandwidth Mbps × RTT ms × 125 bytes; it is an aggregate hint rather
  than a guaranteed per-flow requirement. Report when BDP exceeds the cap.
  Pure GRE, forwarding and general profiles leave TCP buffers alone.
- Socket defaults are bounded by 256 KiB (TCP minimums preserved), TCP vectors
  are ordered and the two core maximums also affect non-TCP sockets. A ceiling
  is not an allocation multiplied by every connection. Existing application
  socket settings and autotuning remain untouched; disabled autotuning is
  reported, not automatically overridden.
- Prefer preserving global `tcp_mem` initially. Existing persistent legacy
  overrides remain in place; removing one does not immediately recalculate
  kernel boot defaults. For opt-in `budget`, cap at the smaller of 20% of
  non-reserved RAM or 8% of effective RAM, convert bytes to actual kernel
  pages, and use 50/75/100% ordered watermarks. Preserve if allocation is
  unknown or at/above the candidate low watermark; recheck before apply.
  This is a conservative experiment, not a universal safe cap.
- Conntrack uses the larger of twice current observed entries or 1.5 times
  expected tracked entries, rounded to 16,384; cap new requested increases
  at 8% of non-reserved RAM assuming 1 KiB per entry (maximum 4,194,304).
  Preserve higher live capacity even when over budget; alert at 70%.
  No table flush, shrinking during apply, bucket or timeout changes. Actual
  kernel memory cost varies. Rollback refuses an unsafe reduction below
  current usage plus 25% reserve.
- Do not tune RPS/RFS/XPS, IRQ affinity, processing budgets, offloads, MTU,
  Docker, Xray or Gluetun in adaptive mode. Existing legacy boot services and
  persistent settings are retained. The kernel's default qdisc does not
  replace an active pfifo_fast; existing mq, HTB, CAKE and leaf structures are
  untouched. BBR availability/current CC are reported independently.
- Writes are limited to changed supported keys in one targeted sysctl command
  and the role's existing profile. No global reload. Refuse an unmanaged
  profile or differing duplicate keys in sysctl.d or sysctl.conf rather than
  delete or silently override unrelated configuration. This is a conservative
  conflict scan (not a complete systemd precedence interpreter).
- Validate effective values plus default route, IPv4 address set, resolver,
  uplink qdisc and Docker container IDs; recheck Ansible connectivity. A
  private last-successful snapshot of the previous live values and exact file
  is saved under `/var/lib/ansible-optimization/` (mode 0700, files 0600).
  No change means no new rollback snapshot. Failed transactions attempt
  automatic restoration; interrupted transactions leave a private
  `*.pending.json` and block further adaptive apply. Inspect and recover that
  state manually under a maintenance window; do not delete the snapshot until
  recovery is verified. Adaptive operations serialize with a private lock.
  Do not concurrently run legacy Optimize or another sysctl manager.
- Existing legacy `optimization_expected_users` remains supported; its
  old TCP memory calculation now uses the real kernel page size.

## Production migration and rollout (operator only)

Start by switching only a single host to `report`. Review the existing
managed profile and conflict warnings. When ready, set that host's inventory
mode to `apply`; do not rerun it in legacy mode, which would reintroduce
RAM-tier ceilings. An entirely new host in adaptive mode receives only the
adaptive subset; lifecycle/hygiene/performance services remain separately
managed. No migration or removal of legacy artifacts is implicit.

1. Save baseline on both OVH test hosts during comparable peak windows:
   CPU P95/max, per-mode user/system/softirq, MemAvailable, TCP memory,
   TCPRcvQDrop/TCPOFODrop **interval** rates, retransmission ratio, PPS,
   throughput, connections, latency, OOM and application restarts.
2. Separately test approved live fq replacement on an explicitly selected
   DE02 uplink. This phase deliberately does not implement live replacement,
   custom qdisc serialization/rollback or CPU affinity changes. Preserve
   existing traffic shaping; a later independently reviewed PR must support
   deterministic rollback and multiqueue leaves before automation.
3. Preview and canary the socket limits independently on DE02. 16 MiB is a
   candidate on the observed 6-vCPU ~11.4 GiB workload, not an assurance of
   improved throughput. Test 8 MiB only as an explicit measured candidate.
4. Evaluate global TCP memory separately, keeping preserve unless evidence
   justifies the budget mode. CPU tuning only after softnet/RSS diagnostics
   justify it; no blanket budget increases.
5. Observe 24–48 hours at comparable connection counts/traffic. Roll back
   when CPU saturation, loss/retransmits, latency, OOM, adverse throughput or
   app restarts increase relative to baseline, or any verification fails.
6. Repeat on the second comparable host, then progressively expand by group.
   Container network namespaces are distinct: this role modifies host settings
   only; inspect container settings separately with the workload owner.

Local regression fixtures use no live sysctl writes. Privileged canary and
post-reboot validation are still required; no production performance gain is
claimed. Further phase: guarded live qdisc set/rollback, optional CPU-aware
single-queue steering, explicit kernel-default tcp_mem migration and disposable
privileged integration tests.

## References

- [Linux IP sysctls](https://docs.kernel.org/networking/ip-sysctl.html)
- [Linux networking sysctls](https://docs.kernel.org/admin-guide/sysctl/net.html)
- [Linux RSS/RPS/RFS/XPS](https://docs.kernel.org/networking/scaling.html)
- [Linux conntrack sysctls](https://docs.kernel.org/networking/nf_conntrack-sysctl.html)
- [tc-fq manual](https://man7.org/linux/man-pages/man8/tc-fq.8.html)
- [Ansible check mode](https://docs.ansible.com/projects/ansible/latest/playbooks_checkmode.html)
