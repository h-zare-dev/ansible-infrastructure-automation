# Iran IP block

Reconciles all managed hosts in playbooks/site.yml. Blocking is enabled only
for members of `pasarguard_nodes` or `port_forward_nodes` when
`iran_ip_block_enabled` is true. Other hosts automatically disable any
previously installed policy and timer. Set `iran_ip_block_enabled: false`
in host/group vars to opt out even within either group (for example an
Iran-based server or GRE endpoint). Uses Abuse Defender country lists, then IPverse and
IPdeny as fallback pairs. Refreshes daily and restores a validated local
cache at boot. Never modifies the abuse or port forward manager tables.
Only host OUTPUT is filtered; reply-direction connections are exempt.
Set `iran_ip_block_allowlist` to a list of global IPv4 or IPv6
addresses/CIDRs in private host/group vars to exempt specific peers or
ranges (for example a tunnel endpoint) without disabling country-wide
blocking. Entries are written to `/var/lib/ansible-iran-ip-block/allowlist.txt`
and preserved across boot restores and daily list updates.
Bridge-forwarded containers and encrypted tunnels are not covered.
This is IP-based, not a domain blacklist. No monitoring is installed.

Test on a disposable host before fleet deployment. A separate firewall
that flushes the entire ruleset can remove this table until reconciliation.
