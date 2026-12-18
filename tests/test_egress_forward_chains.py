# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""ADR-039: LAMWARE-EGRESS (per-account egress allowlist) and LAMWARE-FORWARD
(default-deny forwarding), shadow mode first.

Structural, from the rendered template, labelled so: it pins what each mode may do
(shadow decides nothing; enforce ends in REJECT) and that every allow is an owner
match with a stated reason, so widening egress is a reviewed diff here. The
behavioural checks (restore --test, jump placement, idempotence) run the real
loader in a network namespace on a host with iptables: see the PR's evidence.
"""
import re
from pathlib import Path

import jinja2
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ROLE = ROOT / "ansible/roles/networking"
DEFAULTS = yaml.safe_load((ROLE / "defaults/main.yml").read_text())


def render(mode, family, allow=None):
    env = jinja2.Environment(trim_blocks=True, lstrip_blocks=True)  # noqa: S701 - rules file
    ctx = {k: v for k, v in DEFAULTS.items() if not isinstance(v, str) or "{{" not in v}
    ctx.update(ansible_managed="test", networking_egress_mode=mode, family=family,
               networking_egress_allow_present=DEFAULTS["networking_egress_allow"] if allow is None else allow)
    return env.from_string((ROLE / "templates/egress-forward.rules.j2").read_text()).render(**ctx)


def rules(text, chain):
    return [ln for ln in text.splitlines() if ln.startswith(f"-A {chain} ")]


EG, FW = DEFAULTS["networking_egress_chain"], DEFAULTS["networking_forward_chain"]


@pytest.mark.parametrize("family", ["v4", "v6"])
def test_shadow_decides_nothing(family):
    text = render("shadow", family)
    for chain in (EG, FW):
        targets = [ln.rsplit("-j ", 1)[1].split()[0] for ln in rules(text, chain)]
        assert set(targets) <= {"RETURN", "LOG"}, targets
        assert rules(text, chain)[-1].endswith("-j RETURN") and "would REJECT" in rules(text, chain)[-1]
        assert any("-j LOG" in r and "-m limit" in r for r in rules(text, chain))


@pytest.mark.parametrize("family", ["v4", "v6"])
def test_enforce_ends_in_reject_and_allows_only_what_is_listed(family):
    text = render("enforce", family)
    eg = rules(text, EG)
    assert eg[-2].endswith("--reject-with tcp-reset") and "-p tcp" in eg[-2]
    assert "REJECT --reject-with icmp" in eg[-1]
    accepts = [r for r in eg if r.endswith("-j ACCEPT")]
    # ESTABLISHED, WireGuard, then exactly one per listed allow for this family
    listed = [a for a in DEFAULTS["networking_egress_allow"] if family in a.get("families", ["v4", "v6"])]
    assert len(accepts) == 2 + len(listed)
    assert "ESTABLISHED,RELATED" in accepts[0] and "--sport 51820" in accepts[1]
    for rule, a in zip(accepts[2:], listed):
        assert f"--uid-owner {a['user']} " in rule and f"-p {a['proto']} " in rule
        assert f"--dports {','.join(str(p) for p in a['ports'])} " in rule
        assert re.search(r'--comment "[^"]+: [^"]+"', rule), rule      # account: reason
    fw = rules(text, FW)
    assert [r for r in fw if r.endswith("-j ACCEPT")] == [fw[0]] and "ESTABLISHED,RELATED" in fw[0]
    assert "REJECT" in fw[-1] and "REJECT" in fw[-2]


def test_every_allow_states_why_and_names_a_real_protocol():
    for a in DEFAULTS["networking_egress_allow"]:
        assert a["why"].strip() and a["proto"] in ("tcp", "udp") and a["ports"]
        assert all(isinstance(p, int) and 0 < p < 65536 for p in a["ports"])


def test_nobody_without_a_measured_need_is_allowed():
    users = {a["user"] for a in DEFAULTS["networking_egress_allow"]}
    for never in ("cape", "lamware-api", "pipeline", "privoxy", "ubuntu", "root", "www-data", "postgres", "nobody"):
        assert never not in users, f"{never} has no measured egress need (ADR-039)"


def test_an_account_missing_on_the_host_is_left_out():
    text = render("enforce", "v4", allow=[])
    assert not [r for r in rules(text, EG) if "--uid-owner" in r]


def test_the_tasks_validate_before_load_and_assert_after():
    tasks = yaml.safe_load((ROLE / "tasks/egress_forward.yml").read_text())
    names = [t["name"] for t in tasks]
    tmpl = next(t for t in tasks if t["name"].startswith("Render the egress"))
    assert tmpl["ansible.builtin.template"]["validate"].endswith("-restore --test --noflush %s")
    assert names.index("Render the egress and forward chains, both families") \
        < names.index("Load the chains and put their jumps at position 1, both families") \
        < names.index("Each jump is rule 1 of its hook, exactly once, both families")
    main = yaml.safe_load((ROLE / "tasks/main.yml").read_text())
    mnames = [t.get("name", "") for t in main]
    assert mnames.index("Host egress and forwarding chains (ADR-039)") \
        < mnames.index("Install the firewall persistence helper (drops container-managed chains, #580)")


def test_the_default_mode_is_shadow():
    assert DEFAULTS["networking_egress_mode"] == "shadow"
