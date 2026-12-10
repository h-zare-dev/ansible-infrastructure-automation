# Iran IP block

Runs in playbooks/site.yml on all managed hosts by default. Set
`iran_ip_block_enabled: false` in host/group vars to remove the owned table
and disable its units. Uses Abuse Defender country lists, then IPverse and
IPdeny as fallback pairs. Refreshes daily and restores a validated local
cache at boot. Never modifies the abuse or port forward manager tables.
Only host OUTPUT is filtered; reply-direction connections are exempt.
Bridge-forwarded containers and encrypted tunnels are not covered.
This is IP-based, not a domain blacklist. No monitoring is installed.

Test on a disposable host before fleet deployment. A separate firewall
that flushes the entire ruleset can remove this table until reconciliation.
