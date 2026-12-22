#!/usr/bin/env python3
# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""Decide CI's dependency audit from pip-audit's JSON reports and a list of exceptions.

pip-audit fails on any known vulnerability. An advisory with no fixed release
(Pillow GHSA-rr9w-vmjp-9cg9, 2026-12-22) then fails every PR until upstream ships,
whether or not lamware can reach the flaw. The exceptions file lets the operator
accept ONE advisory, for a stated reason, for a limited time:

    [[exception]]
    id = "GHSA-..."                    # matched against pip-audit's id and aliases
    package = "pillow"
    expires = "2027-01-21"             # ISO date; the exception fails CI after it
    unreachable_unless = "ImageMath"   # regex; fails CI if it appears in tracked *.py
    reason = "..."

This gate fails when:
  - any finding is not excepted;
  - an excepted finding now lists a fixed version (upgrade instead);
  - an exception has expired;
  - an exception matched no finding in any report (remove it);
  - an exception's `unreachable_unless` pattern appears in the repository's Python,
    i.e. the reason it was accepted is no longer true.

Usage: pip_audit_gate.py --exceptions FILE [--repo DIR] [--today YYYY-MM-DD] REPORT.json...
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import subprocess
import sys
import tomllib
from pathlib import Path


def load_exceptions(path: Path) -> list[dict]:
    """The exceptions, each checked for the fields this gate relies on."""
    data = tomllib.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    out = []
    for i, e in enumerate(data.get("exception", [])):
        missing = [k for k in ("id", "package", "expires", "reason") if not e.get(k)]
        if missing:
            raise ValueError(f"exception {i} is missing {missing}")
        e = dict(e)
        e["expires"] = dt.date.fromisoformat(str(e["expires"]))
        out.append(e)
    return out


def findings(report: dict) -> list[dict]:
    """[{package, version, id, aliases, fix_versions}] from one pip-audit JSON report."""
    out = []
    for dep in report.get("dependencies", []):
        for v in dep.get("vulns", []) or []:
            out.append({"package": dep["name"].lower(), "version": dep.get("version"), "id": v["id"],
                        "aliases": list(v.get("aliases") or []), "fix_versions": list(v.get("fix_versions") or [])})
    return out


def matches(exc: dict, f: dict) -> bool:
    return f["package"] == exc["package"].lower() and (exc["id"] == f["id"] or exc["id"] in f["aliases"])


def pattern_hits(pattern: str, repo: Path) -> list[str]:
    """Tracked *.py lines matching pattern (git grep), excluding this gate's own files."""
    r = subprocess.run(["git", "-C", str(repo), "grep", "-nE", pattern, "--", "*.py",
                        ":!scripts/pip_audit_gate.py", ":!tests/test_pip_audit_gate.py"],
                       capture_output=True, text=True)
    if r.returncode not in (0, 1):
        raise RuntimeError(f"git grep failed: {r.stderr.strip()}")
    return [ln for ln in r.stdout.splitlines() if ln]


def decide(reports: dict[str, dict], exceptions: list[dict], today: dt.date,
           repo: Path | None) -> list[str]:
    """Problems that fail the gate. Empty means pass."""
    problems = []
    used = set()
    for name, report in reports.items():
        for f in findings(report):
            exc = next((i for i, e in enumerate(exceptions) if matches(e, f)), None)
            label = f"{name}: {f['package']} {f['version']} {f['id']}"
            if exc is None:
                problems.append(f"{label}: not excepted (fix: {', '.join(f['fix_versions']) or 'none yet'})")
                continue
            used.add(exc)
            if f["fix_versions"]:
                problems.append(f"{label}: a fix now exists ({', '.join(f['fix_versions'])}); "
                                "upgrade and remove the exception")
    for i, e in enumerate(exceptions):
        if e["expires"] < today:
            problems.append(f"exception {e['id']} expired on {e['expires']}")
        if i not in used:
            problems.append(f"exception {e['id']} matched no finding; remove it")
        if e.get("unreachable_unless") and repo is not None:
            hits = pattern_hits(e["unreachable_unless"], repo)
            if hits:
                problems.append(f"exception {e['id']}: its reason no longer holds, "
                                f"/{e['unreachable_unless']}/ is used: {hits[:3]}")
    return problems


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--exceptions", required=True, type=Path)
    ap.add_argument("--repo", type=Path, default=Path("."))
    ap.add_argument("--today", type=dt.date.fromisoformat, default=dt.date.today())
    ap.add_argument("reports", nargs="+", type=Path)
    a = ap.parse_args(argv)
    reports = {}
    for p in a.reports:
        try:
            reports[p.name] = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"FAIL: report {p} unreadable ({exc}): pip-audit did not run to completion", file=sys.stderr)
            return 1
    problems = decide(reports, load_exceptions(a.exceptions), a.today, a.repo)
    total = sum(len(findings(r)) for r in reports.values())
    for p in problems:
        print(f"FAIL: {p}", file=sys.stderr)
    print(f"pip-audit gate: {len(reports)} report(s), {total} finding(s), {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
