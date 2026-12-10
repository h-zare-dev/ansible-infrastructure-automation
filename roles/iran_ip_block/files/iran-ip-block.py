#!/usr/bin/env python3
"""Own only the ansible_iran_block nftables table."""
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import urllib.request

STATE = Path("/var/lib/ansible-iran-ip-block")
CACHE = STATE / "networks.json"
TABLE = "ansible_iran_block"
SOURCES = (
    ("https://raw.githubusercontent.com/Kiya6955/Abuse-Defender/main/lists/geo/ir-v4.txt",
     "https://raw.githubusercontent.com/Kiya6955/Abuse-Defender/main/lists/geo/ir-v6.txt"),
    ("https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country/ir/ipv4-aggregated.txt",
     "https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country/ir/ipv6-aggregated.txt"),
    ("https://www.ipdeny.com/ipblocks/data/aggregated/ir-aggregated.zone",
     "https://www.ipdeny.com/ipv6/ipaddresses/aggregated/ir-aggregated.zone"),
)


def parse(text, version, minimum=100):
    networks = []
    for line in text.splitlines():
        value = line.partition("#")[0].strip()
        if not value:
            continue
        net = ipaddress.ip_network(value, strict=True)
        if net.version != version or not net.is_global or net.prefixlen < (8 if version == 4 else 16):
            raise ValueError("Unexpected network")
        networks.append(net)
    if len(networks) < minimum:
        raise ValueError("Incomplete country list")
    return [str(net) for net in ipaddress.collapse_addresses(networks)]


def fetch(url, version):
    with urllib.request.urlopen(url, timeout=20) as response:
        data = response.read(2_000_001)
    if len(data) > 2_000_000:
        raise ValueError("List too large")
    return parse(data.decode("utf-8"), version)


def nft(*args, **kwargs):
    return subprocess.run(["nft", *args], text=True, capture_output=True, **kwargs)


def exists():
    result = nft("-j", "list", "tables", check=True)
    return any(item.get("table", {}).get("family") == "inet"
               and item.get("table", {}).get("name") == TABLE
               for item in json.loads(result.stdout)["nftables"])


def render(data, present):
    prefix = f"delete table inet {TABLE}\n" if present else ""
    return prefix + f"""table inet {TABLE} {{
    set iran_ipv4 {{
        type ipv4_addr
        flags interval
        elements = {{ {', '.join(data[0])} }}
    }}
    set iran_ipv6 {{
        type ipv6_addr
        flags interval
        elements = {{ {', '.join(data[1])} }}
    }}
    chain output {{
        type filter hook output priority -5; policy accept;
        ct direction reply return
        ip daddr @iran_ipv4 drop
        ip6 daddr @iran_ipv6 drop
    }}
}}
"""


def read_cache():
    if not CACHE.exists():
        return None
    data = json.loads(CACHE.read_text())
    return [parse("\n".join(items), version, minimum=1) for items, version in zip(data, (4, 6), strict=True)]


def apply(data, old, present):
    if data == old and present:
        # Reconcile the live table if another firewall service removed or changed it.
        result = nft("-s", "list", "table", "inet", TABLE, check=True)
        # Replacing an unchanged table is unnecessary in normal operation.
        if all(token in result.stdout for token in ("iran_ipv4", "iran_ipv6", "ct direction reply", "ip daddr @iran_ipv4 drop", "ip6 daddr @iran_ipv6 drop")):
            return False
    rules = render(data, present)
    nft("-c", "-f", "-", input=rules, check=True)
    nft("-f", "-", input=rules, check=True)
    return True


def main():
    with (STATE / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        present = exists()
        if "--disable" in sys.argv:
            if present:
                nft("delete", "table", "inet", TABLE, check=True)
            print("changed" if present else "unchanged")
            return
        old = read_cache()
        data = old
        if "--restore" not in sys.argv:
            for v4, v6 in SOURCES:
                try:
                    candidate = [fetch(v4, 4), fetch(v6, 6)]
                    data = candidate
                    break
                except (OSError, ValueError):
                    continue
            else:
                if old is None:
                    raise RuntimeError("No valid Iran IP list available")
                print("Download failed; retaining last valid list", file=sys.stderr)
        if data is None:
            raise RuntimeError("No cached Iran IP list")
        changed = apply(data, old, present)
        if data != old:
            temp = CACHE.with_suffix(".tmp")
            temp.write_text(json.dumps(data))
            os.replace(temp, CACHE)
        print("changed" if changed else "unchanged")


if __name__ == "__main__":
    main()
