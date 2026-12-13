#!/usr/bin/python3 -I
# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""Remove IPv6 from the host's netplan config: addresses, routes, link-local.

    netplan-ipv6-off.py FILE [--check]

The host is meant to run IPv4 only (ADR-020), and sysctl.conf disables IPv6 for
`all` and `default`. The provider's cloud-init netplan still gave the public
interface a static IPv6 address and route, and systemd-networkd re-enables IPv6
on any link configured with an IPv6 address *or* IPv6 link-local addressing, so
the sysctl never held for that interface.

Edits FILE in place (atomically, keeping its mode) and prints CHANGED, or prints
UNCHANGED. With --check, only reports. Every IPv4 setting is kept as it was.
"""
import os
import sys
import tempfile

import yaml


def is_v6(value) -> bool:
    return isinstance(value, str) and ":" in value


def strip_ipv6(doc: dict) -> bool:
    changed = False
    for section in ("ethernets", "bonds", "bridges", "vlans"):
        for _name, iface in ((doc.get("network") or {}).get(section) or {}).items():
            if not isinstance(iface, dict):
                continue
            addrs = iface.get("addresses")
            if isinstance(addrs, list):
                kept = [a for a in addrs if not is_v6(a if isinstance(a, str) else next(iter(a), ""))]
                if kept != addrs:
                    changed = True
                    if kept:
                        iface["addresses"] = kept
                    else:
                        del iface["addresses"]
            routes = iface.get("routes")
            if isinstance(routes, list):
                kept = [r for r in routes
                        if not (isinstance(r, dict) and (is_v6(r.get("via")) or is_v6(r.get("to"))))]
                if kept != routes:
                    changed = True
                    if kept:
                        iface["routes"] = kept
                    else:
                        del iface["routes"]
            for key in ("gateway6", "dhcp6"):
                if iface.get(key) not in (None, False):
                    changed = True
                    if key == "dhcp6":
                        iface[key] = False
                    else:
                        del iface[key]
            if iface.get("link-local") != []:
                iface["link-local"] = []
                changed = True
    return changed


def main(argv: list[str]) -> int:
    if not argv or len(argv) > 2 or (len(argv) == 2 and argv[1] != "--check"):
        print("usage: netplan-ipv6-off.py FILE [--check]", file=sys.stderr)
        return 2
    path = argv[0]
    with open(path) as f:
        doc = yaml.safe_load(f)
    if not isinstance(doc, dict) or "network" not in doc:
        print(f"{path}: not a netplan document", file=sys.stderr)
        return 2
    if not strip_ipv6(doc):
        print("UNCHANGED")
        return 0
    if len(argv) == 2:
        print("CHANGED (check only)")
        return 0
    st = os.stat(path)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".netplan-ipv6-off.")
    try:
        with os.fdopen(fd, "w") as f:
            yaml.safe_dump(doc, f, default_flow_style=False, sort_keys=False)
        os.chmod(tmp, st.st_mode & 0o777)
        os.chown(tmp, st.st_uid, st.st_gid)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise
    print("CHANGED")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
