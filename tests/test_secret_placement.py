# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""Every secret on the host is only in the files that need it (security check 43).

The helper is run for real against a fixture tree: each source kind is read, a copy
outside its allowlist is reported by path, an unreadable source makes the check
blind, pruned trees are not searched, and no secret value ever reaches the output.
The shipped spec is checked for shape. Measured on the host 2026-12-26: 15 secrets
OK, one copy outside (a shell history), in about 12 s.
"""
import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ROLE = ROOT / "ansible/roles/security-test"
HELPER = ROLE / "files/lamware-secret-placement.py"

SECRETS = {
    "env": "envsecret-0123456789", "url": "urlpass-0123456789", "yaml": "yamlsecret-0123456789",
    "file": "filesecret-0123456789", "pem": "MIIEpemBODY0123456789abcdefghijklmnop", "regex": "rxsecret-0123456789",
    "j1": "scoped-one-0123456789", "j2": "scoped-two-0123456789",
}


def _tree(tmp):
    r = tmp / "host"
    (r / "svc").mkdir(parents=True)
    (r / "svc/app.env").write_text(f"A=1\nTOKEN={SECRETS['env']}\nDATABASE_URL=postgresql://u:{SECRETS['url']}@h:5432/d\n")
    (r / "svc/conf.yaml").write_text(yaml.safe_dump({"general": {"key": SECRETS["yaml"]}}))
    (r / "svc/key").write_text(SECRETS["file"] + "\n")
    (r / "svc/sign.pem").write_text(f"-----BEGIN PRIVATE KEY-----\nshort\n{SECRETS['pem']}\n-----END PRIVATE KEY-----\n")
    (r / "svc/db.conf").write_text(f"[database]\nconnection = postgresql://cape:{SECRETS['regex']}@localhost/cape\n")
    (r / "svc/keys.json").write_text(json.dumps({"one": SECRETS["j1"], "two": {"key": SECRETS["j2"]}}))
    (r / "consumer").mkdir()
    (r / "consumer/run-a").write_text(f"KEY={SECRETS['j1']}\n")
    (r / "pruned").mkdir()
    (r / "pruned/copy").write_text(SECRETS["env"])          # in a pruned tree: never searched
    return r


def _spec(r, **over):
    s = {"roots": [str(r)], "prune": [str(r / "pruned")], "max_bytes": 2_000_000, "secrets": [
        {"name": "env", "source": str(r / "svc/app.env"), "kind": "env:TOKEN", "allowed": [str(r / "svc/app.env")]},
        {"name": "url", "source": str(r / "svc/app.env"), "kind": "urlpass:env:DATABASE_URL", "allowed": [str(r / "svc/app.env")]},
        {"name": "yaml", "source": str(r / "svc/conf.yaml"), "kind": "yaml:general.key", "allowed": [str(r / "svc/conf.yaml")]},
        {"name": "file", "source": str(r / "svc/key"), "kind": "file", "allowed": [str(r / "svc/key")]},
        {"name": "pem", "source": str(r / "svc/sign.pem"), "kind": "pem", "allowed": [str(r / "svc/sign.pem")]},
        {"name": "regex", "source": str(r / "svc/db.conf"), "kind": r"regex:connection\s*=\s*\S+://[^:]+:([^@\s]+)@",
         "allowed": [str(r / "svc/db.conf")]},
        {"name": "scoped", "source": str(r / "svc/keys.json"), "kind": "json-values",
         "allowed": [str(r / "svc/keys.json"), str(r / "consumer/run-*")]},
    ]}
    s.update(over)
    return s


def _run(tmp, spec):
    p = tmp / "spec.json"
    p.write_text(json.dumps(spec))
    r = subprocess.run([sys.executable, "-I", str(HELPER), str(p)], capture_output=True, text=True, timeout=60)
    return r.returncode, r.stdout + r.stderr


def test_every_kind_is_read_and_found_only_where_allowed(tmp_path):
    rc, out = _run(tmp_path, _spec(_tree(tmp_path)))
    assert rc == 0, out
    for name in ("env", "url", "yaml", "file", "pem", "regex", "scoped.one", "scoped.two"):
        assert f"OK {name}" in out, (name, out)


def test_a_copy_outside_the_allowlist_is_named_by_path_and_no_value_is_printed(tmp_path):
    r = _tree(tmp_path)
    (r / "leftover").mkdir()
    (r / "leftover/app.py").write_text(f'DB = {{"password": "{SECRETS["url"]}"}}\n')   # the 2026-12-26 shape
    rc, out = _run(tmp_path, _spec(r))
    assert rc == 1 and f"OUTSIDE url: {r}/leftover/app.py" in out, out
    assert not any(v in out for v in SECRETS.values()), "a secret value reached the output"


def test_an_unreadable_or_empty_source_makes_the_check_blind(tmp_path):
    r = _tree(tmp_path)
    spec = _spec(r)
    spec["secrets"].append({"name": "gone", "source": str(r / "nope.env"), "kind": "env:X", "allowed": []})
    spec["secrets"].append({"name": "short", "source": str(r / "svc/app.env"), "kind": "env:A", "allowed": []})
    rc, out = _run(tmp_path, spec)
    assert rc == 1 and "BLIND gone: cannot read" in out and "BLIND short: empty or shorter than" in out, out


def test_a_secret_not_found_even_in_its_source_is_blind(tmp_path):
    """The search roots must cover the source, or "nothing outside" proves nothing."""
    r = _tree(tmp_path)
    rc, out = _run(tmp_path, _spec(r, roots=[str(r / "consumer")]))
    assert rc == 1 and "BLIND env: not found even in its own source" in out, out


def test_the_shipped_spec_is_complete_and_names_no_values():
    spec = yaml.safe_load((ROLE / "defaults/main.yml").read_text())["security_test_secret_placement"]
    names = [s["name"] for s in spec["secrets"]]
    assert len(names) == len(set(names)) >= 11
    for s in spec["secrets"]:
        assert s["source"] in s["allowed"], f"{s['name']}: its own source must be allowed"
        assert set(s) == {"name", "source", "kind", "allowed"}, s["name"]
    assert "/opt/pipeline/reports" in spec["prune"] and "/opt/CAPEv2/storage" in spec["prune"]


def test_check43_runs_the_helper_and_fails_on_outside_or_blind():
    smoke = (ROLE / "templates/security-smoke-test.sh.j2").read_text()
    body = smoke[smoke.index('echo "[43/44]'):smoke.index("# Summary + ntfy alert on failure")]
    assert 'python3 -I "$SP_HELPER" "$SP_SPEC"' in body
    assert "(OUTSIDE|BLIND)" in body and "probe is blind" in body


@pytest.mark.parametrize("helper_out, rc, want", [
    ("OK a\nOK b\n", 0, "PASS: secret placement: 2 secret(s)"),
    ("OK a\nOUTSIDE b: /x/y\n", 1, "FAIL: secret placement:OUTSIDE b: /x/y"),
    ("BLIND a: cannot read /s (FileNotFoundError)\n", 1, "FAIL: secret placement:BLIND a"),
    ("", 0, "FAIL: secret placement:"),
])
def test_check43_reports_what_the_helper_found(tmp_path, helper_out, rc, want):
    import jinja2
    env = jinja2.Environment()  # noqa: S701 - shell
    env.filters["bool"] = bool
    body = env.from_string((ROLE / "templates/security-smoke-test.sh.j2").read_text()).render(
        security_test_install_dir=str(tmp_path))
    body = body[body.index('echo "[43/44]'):body.index("# Summary + ntfy alert on failure")]
    (tmp_path / "secret-placement.json").write_text("{}")
    (tmp_path / "lamware-secret-placement.py").write_text(
        f"import sys\nsys.stdout.write({helper_out!r})\nsys.exit({rc})\n")
    script = 'pass() { echo "PASS: $1"; }\nfail() { echo "FAIL: $1"; }\n' + body
    out = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30).stdout
    assert want in out, out
