# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""Every enabled Keycloak realm limits password guessing (security check 44).

The check is rendered and run against a fake psql that prints what the host's
database prints. The query itself is only exercised on the host.
"""
import os
import subprocess
from pathlib import Path

import jinja2
import pytest

ROOT = Path(__file__).resolve().parents[1]
SMOKE = ROOT / "ansible/roles/security-test/templates/security-smoke-test.sh.j2"


@pytest.mark.parametrize("rows, want", [
    ("lamware|true|5\nmaster|true|5", "PASS: Keycloak realms: 2 enabled"),
    ("lamware|true|5\nmaster|false|30", "FAIL: Keycloak realms: master: brute force protection is false"),
    ("lamware|true|5\nmaster|unset|unset", "FAIL: Keycloak realms: master: brute force protection is unset"),
    ("lamware|true|5\nmaster|true|30", "FAIL: Keycloak realms: master: allows 30 failures"),
    ("lamware|true|5\nmaster|true|unset", "FAIL: Keycloak realms: master: allows unset failures"),
    ("master|true|5\nother|false|5", "FAIL: Keycloak realms: other:"),
    ("lamware|true|5", "FAIL: Keycloak realms: the master realm was not read"),
    ("", "FAIL: Keycloak realms: the master realm was not read"),
])
def test_check44_judges_each_realm(tmp_path, rows, want):
    body = SMOKE.read_text()
    body = body[body.index('echo "[44/44]'):body.index("# Summary + ntfy alert on failure")]
    body = jinja2.Template(body).render()
    stub = tmp_path / "runuser"
    stub.write_text(f"#!/bin/sh\ncat <<'X'\n{rows}\nX\n")
    stub.chmod(0o755)
    script = 'pass() { echo "PASS: $1"; }\nfail() { echo "FAIL: $1"; }\n' + body
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30,
                       env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"})
    assert want in r.stdout, r.stdout + r.stderr
    assert r.stdout.count("PASS:") + r.stdout.count("FAIL:") == 1, r.stdout
