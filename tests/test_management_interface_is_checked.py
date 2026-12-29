# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""management_interface must be the interface that reaches the internet.

The air-gap rules and the check that verifies them read the same variable, and
iptables accepts an interface that does not exist, so a wrong name produced rules
that match nothing and a check that passed. Check 12 is run here against fake
`ip` and `iptables`; site.yml's assertion is evaluated with real Jinja.
"""
import os
import subprocess
from pathlib import Path

import jinja2
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SMOKE = ROOT / "ansible/roles/security-test/templates/security-smoke-test.sh.j2"
NAME = "Validate management_interface is the interface that reaches the internet"


def _check12(tmp_path, mgmt, routes):
    body = SMOKE.read_text()
    body = body[body.index('echo "[12/'):body.index('echo "[13/')]
    body = jinja2.Template(body).render(management_interface=mgmt)
    stubs = {
        "sudo": '#!/bin/sh\nexec "$@"\n',
        "ip": f"#!/bin/sh\ncat <<'X'\n{routes}\nX\n",
    }
    # The rules always match the configured name: that is the case that used to pass.
    rules = (f"#!/bin/sh\ncat <<'X'\nChain FORWARD\nheader\n"
             f"1 0 0 DROP all -- virbr-det {mgmt} 0.0.0.0/0 0.0.0.0/0\n"
             f"2 0 0 DROP all -- virbr-det wg0 0.0.0.0/0 0.0.0.0/0\nX\n")
    stubs["iptables"] = stubs["ip6tables"] = rules
    for name, text in stubs.items():
        (tmp_path / name).write_text(text)
        (tmp_path / name).chmod(0o755)
    script = 'pass() { echo "PASS: $1"; }\nfail() { echo "FAIL: $1"; }\n' + body
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30,
                          env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"}).stdout


@pytest.mark.parametrize("mgmt, routes, want", [
    ("enp3s0f0", "default via 192.0.2.1 dev enp3s0f0 proto dhcp metric 100", "PASS: air gap"),
    ("eth0", "default via 192.0.2.1 dev enp3s0f0 proto dhcp metric 100", "FAIL: AIR GAP: rules name eth0"),
    ("enp3s0f0", "", "uses no interface"),
    ("enp3s0f0", "default via 192.0.2.1 dev enp3s0f0\ndefault via 192.0.2.9 dev enp4s0", "FAIL: AIR GAP"),
])
def test_check12_compares_the_name_with_the_default_route(tmp_path, mgmt, routes, want):
    out = _check12(tmp_path, mgmt, routes)
    assert want in out, out


@pytest.mark.parametrize("variables, ok", [
    ({"management_interface": "enp3s0f0"}, True),
    ({"management_interface": "eth0"}, False),       # does not exist
    ({"management_interface": "virbr-det"}, False),  # exists, wrong one
    ({}, False),
])
def test_every_deploy_asserts_it_before_writing_anything(variables, ok):
    pre = yaml.safe_load((ROOT / "ansible/site.yml").read_text())[0]["pre_tasks"]
    names = [t["name"] for t in pre]
    task = pre[names.index(NAME)]
    assert task["tags"] == ["always"], "a tagged deploy must run it too"
    assert names.index(NAME) < names.index("Write the deploy STARTED marker")
    facts = {"interfaces": ["lo", "enp3s0f0", "virbr-det"], "default_ipv4": {"interface": "enp3s0f0"}}
    env = jinja2.Environment()  # noqa: S701 - expressions, not HTML
    # Ansible stops at the first false condition; `all` over a generator does too.
    got = all(env.compile_expression(c)(ansible_facts=facts, **variables)
              for c in task["ansible.builtin.assert"]["that"])
    assert bool(got) is ok
