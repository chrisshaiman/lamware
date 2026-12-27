# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""nginx never passes a client's X-Forwarded-For on (2026-12-27).

nginx is the first hop. `$proxy_add_x_forwarded_for` appends the peer to whatever
the client sent, and Keycloak (KC_PROXY_HEADERS=xforwarded) takes the first
entry as the client address, which fail2ban's keycloak-auth jail bans. A forged
header therefore picked the banned address. Rendered and parsed per location;
the host probe (a forged header, then Keycloak's log) is the evidence that
matters, recorded in the PR.
"""
import re
from pathlib import Path

import jinja2

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "ansible/roles/frontend/templates/lamware-nginx.conf.j2"


def _locations():
    env = jinja2.Environment(undefined=jinja2.ChainableUndefined)  # noqa: S701 - nginx config
    env.filters["ansible.utils.ipaddr"] = lambda value, *_a: "10.0.0.1"  # listen addresses only
    text = env.from_string(TEMPLATE.read_text()).render()
    text = "\n".join(ln.split("#", 1)[0] for ln in text.splitlines())
    out, depth, cur, name = {}, 0, [], None
    for tok in re.findall(r"[^{};]+[{;]|}", text):
        tok = tok.strip()
        if tok.endswith("{"):
            depth += 1
            if tok.startswith("location"):
                name, cur, loc_depth = tok[:-1].strip(), [], depth
        elif tok == "}":
            if name and depth == loc_depth:
                out.setdefault(name, []).extend(cur)
                name = None
            depth -= 1
        elif name:
            cur.append(" ".join(tok[:-1].split()))
    return out


def test_every_proxied_location_sends_only_the_peer_address():
    locs = _locations()
    proxied = {n: d for n, d in locs.items() if any(x.startswith("proxy_pass ") for x in d)}
    assert {"location /auth/", "location /api/"} <= set(proxied), sorted(proxied)
    for name, directives in proxied.items():
        xff = [d for d in directives if d.lower().startswith("proxy_set_header x-forwarded-for")]
        assert all(d.endswith("$remote_addr") for d in xff), (name, xff)
    keycloak = proxied["location /auth/"]
    assert "proxy_set_header X-Forwarded-For $remote_addr" in keycloak


def test_nothing_in_the_template_appends_to_a_client_supplied_chain():
    body = "\n".join(ln.split("#", 1)[0] for ln in TEMPLATE.read_text().splitlines())
    assert "$proxy_add_x_forwarded_for" not in body and "$http_x_forwarded_for" not in body
