# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""Security-test check 36 (#929), run against a fake reports tree.

Uploads made reports 2700/0600, closed to the reports group, so the web UI could
not show them and nothing failed. The check must pass on an open newest report,
fail on a closed one (dir or file), and fail blind on an empty tree.
"""
import os
import subprocess
from pathlib import Path

import jinja2
import pytest

ROOT = Path(__file__).resolve().parents[1]
SMOKE = (ROOT / "ansible/roles/security-test/templates/security-smoke-test.sh.j2").read_text()


def _run36(tmp, reports):
    env = jinja2.Environment()  # noqa: S701 - shell
    env.filters["bool"] = bool
    out = env.from_string(SMOKE).render(pipeline_reports_dir=str(tmp / "reports"))
    body = out[out.index('echo "[36/36]'):out.index("# Summary + ntfy alert on failure")]
    (tmp / "reports").mkdir()
    for i, (dmode, fmode) in enumerate(reports):            # last one is newest
        d = tmp / "reports" / f"r{i}"
        d.mkdir()
        (d / "report.json").write_text("{}")
        os.chmod(d / "report.json", fmode)
        os.chmod(d, dmode)
        os.utime(d, (1_700_000_000 + i, 1_700_000_000 + i))
    script = 'pass() { echo "PASS: $1"; }\nfail() { echo "FAIL: $1"; }\n' + body
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30).stdout


def test_passes_when_the_newest_report_is_open(tmp_path):
    out = _run36(tmp_path, [(0o700, 0o600), (0o750, 0o640)])
    assert "PASS: newest report: r1 is readable" in out, out


@pytest.mark.parametrize("modes", [(0o700, 0o640), (0o750, 0o600), (0o700, 0o600)])
def test_fails_when_the_newest_report_is_closed(tmp_path, modes):
    out = _run36(tmp_path, [(0o750, 0o640), modes])
    assert "FAIL: newest report: r1 is closed to the reports group" in out, out


def test_fails_blind_with_no_report(tmp_path):
    assert "probe is blind" in _run36(tmp_path, [])
