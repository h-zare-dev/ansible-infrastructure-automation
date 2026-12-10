# Ping control

Set `ping_action: block` or `ping_action: allow` in inventory variables.
Applied by site.yml and the existing ping-control operation. Controls local
IPv4 and supported IPv6 echo responses via persistent sysctls, not all
ICMP types or forwarded traffic. Other firewall rules remain untouched.
