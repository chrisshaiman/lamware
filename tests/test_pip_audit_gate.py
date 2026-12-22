# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""CI's dependency audit accepts an advisory only as the operator stated, and only while true.

scripts/pip_audit_gate.py is run for real against pip-audit-shaped JSON reports and
a throwaway git repository: each way an exception stops being valid must fail.
The shape of a report is the one pip-audit 2.10 wrote for pdf-generation's lock on
2026-12-21 (the advisory's CVE as id, its GHSA as an alias, no fix version).
"""
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
GATE = ROOT / "scripts/pip_audit_gate.py"


def _report(fix=()):
    return {"dependencies": [
        {"name": "Pillow", "version": "13.0.0", "vulns": [
            {"id": "CVE-2026-137940", "aliases": ["GHSA-rr9w-vmjp-9cg9"], "fix_versions": list(fix),
             "description": "x"}]},
        {"name": "jinja2", "version": "3.1.6", "vulns": []},
    ], "fixes": []}


EXC = '''[[exception]]
id = "GHSA-rr9w-vmjp-9cg9"
package = "pillow"
expires = "2027-01-21"
unreachable_unless = "ImageMath"
reason = "never called"
'''


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    r.mkdir()
    subprocess.run(["git", "init", "-q", str(r)], check=True)
    (r / "app.py").write_text("from PIL import Image\n")
    subprocess.run(["git", "-C", str(r), "add", "."], check=True)
    return r


def _gate(tmp_path, repo, reports, exceptions=EXC, today="2026-12-21"):
    exc = tmp_path / "exceptions.toml"
    exc.write_text(exceptions)
    paths = []
    for i, rep in enumerate(reports):
        p = tmp_path / f"r{i}.json"
        p.write_text(rep if isinstance(rep, str) else json.dumps(rep))
        paths.append(str(p))
    r = subprocess.run([sys.executable, "-I", str(GATE), "--exceptions", str(exc), "--repo", str(repo),
                        "--today", today, *paths], capture_output=True, text=True, timeout=30)
    return r.returncode, r.stderr + r.stdout


def test_an_excepted_unfixed_unreachable_advisory_passes(tmp_path, repo):
    rc, out = _gate(tmp_path, repo, [_report(), _report()])
    assert rc == 0 and "2 finding(s), 0 problem(s)" in out, out


@pytest.mark.parametrize("case, kwargs, want", [
    ("not excepted", {"exceptions": ""}, "not excepted (fix: none yet)"),
    ("a fix exists", {"reports": [_report(fix=["13.0.1"])]}, "a fix now exists (13.0.1)"),
    ("expired", {"today": "2027-01-22"}, "expired on 2027-01-21"),
    ("matches nothing", {"reports": [{"dependencies": [{"name": "pillow", "version": "13.0.1", "vulns": []}]}]},
     "matched no finding"),
    ("unreadable report", {"reports": ["{not json"]}, "unreadable"),
])
def test_each_way_an_exception_stops_holding_fails(tmp_path, repo, case, kwargs, want):
    reports = kwargs.pop("reports", [_report()])
    rc, out = _gate(tmp_path, repo, reports, **kwargs)
    assert rc == 1 and want in out, (case, out)


def test_the_reason_stops_holding_when_the_code_starts_using_the_flawed_api(tmp_path, repo):
    (repo / "render.py").write_text("from PIL import ImageMath\n")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    rc, out = _gate(tmp_path, repo, [_report()])
    assert rc == 1 and "its reason no longer holds" in out and "render.py" in out, out


def test_an_exception_without_a_reason_or_expiry_is_refused(tmp_path, repo):
    with pytest.raises(subprocess.CalledProcessError) as e:
        exc = tmp_path / "bad.toml"
        exc.write_text('[[exception]]\nid = "X"\npackage = "pillow"\n')
        p = tmp_path / "r.json"
        p.write_text(json.dumps(_report()))
        subprocess.run([sys.executable, "-I", str(GATE), "--exceptions", str(exc), "--repo", str(repo), str(p)],
                       capture_output=True, text=True, timeout=30, check=True)
    assert "missing ['expires', 'reason']" in e.value.stderr


def test_ci_gates_every_audit_through_this_script_and_the_checked_in_exceptions():
    """Structural: CI is the only place the audit runs; its exit code must be the gate's."""
    ci = (ROOT / ".github/workflows/ci.yml").read_text()
    assert "python scripts/pip_audit_gate.py --exceptions .github/pip-audit-exceptions.toml /tmp/audit/*.json" in ci
    assert ci.count("-f json -o") == 2, "the environment audit and every lock write a report"


def test_the_checked_in_exceptions_hold_today_against_this_repo():
    """The real file: every entry is complete, unexpired, and its tripwire is not tripped here."""
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        import pip_audit_gate as g
    finally:
        sys.path.remove(str(ROOT / "scripts"))
    for e in g.load_exceptions(ROOT / ".github/pip-audit-exceptions.toml"):
        if e.get("unreachable_unless"):
            assert not g.pattern_hits(e["unreachable_unless"], ROOT), e["id"]
