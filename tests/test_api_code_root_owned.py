# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""The API's code, venv and secrets file are root's (ADR-025 for the API, V14).

The api role used to create the install dir as lamware-api, unpack the code as
it, build the venv and `pip install` an UNPINNED list as it on every deploy, and
the unit listed the code dir in ReadWritePaths. Parsed role tasks are checked for
the ownership and the locked offline build; security-test check 31 is run against
a fake host.
"""
import subprocess
from pathlib import Path

import jinja2
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ROLE = ROOT / "ansible/roles/api"
TASKS = yaml.safe_load((ROLE / "tasks/main.yml").read_text())


def _flat(tasks):
    for t in tasks:
        if isinstance(t, dict) and "block" in t:
            yield from _flat(t["block"])
            yield from _flat(t.get("always", []))
        elif isinstance(t, dict):
            yield t


ALL = list(_flat(TASKS))


def _task(name):
    return next(t for t in ALL if t.get("name") == name)


def test_nothing_the_service_runs_is_installed_as_it():
    bad = [t["name"] for t in ALL
           if t.get("become_user") in ("{{ api_user }}", "lamware-api")
           and "Verify" not in t["name"]]          # the import check runs as it, read-only
    assert bad == [], bad
    for t in ALL:
        for mod in ("ansible.builtin.file", "ansible.builtin.copy", "ansible.builtin.unarchive"):
            body = t.get(mod) or {}
            if body.get("owner") in ("{{ api_user }}", "lamware-api"):
                path = str(body.get("path") or body.get("dest"))
                assert any(x in path for x in ("/opt/pipeline/spool", "/opt/pipeline/control")), \
                    f"{t['name']}: gives {path} to the service"


def test_the_venv_comes_from_a_hashed_lock_offline():
    install = _task("Install the locked packages into the api venv (offline, as root)")["ansible.builtin.command"]["cmd"]
    for flag in ("--no-index", "--require-hashes", "--no-deps", "venv-requirements.lock"):
        assert flag in install, flag
    lock = (ROLE / "files/venv-requirements.lock").read_text()
    pins = [ln for ln in lock.splitlines() if ln and not ln.startswith((" ", "#"))]
    assert pins and all("==" in p for p in pins)
    assert all("--hash=sha256:" in lock.split(p, 1)[1].split("\n", 2)[1] for p in pins)
    assert not any("pip install fastapi" in str(t) for t in ALL), "the unpinned install is back"


def test_the_unit_cannot_write_its_code():
    unit = jinja2.Environment().from_string((ROLE / "templates/lamware-api.service.j2").read_text()).render(  # noqa: S701
        api_install_dir="/opt/lamware-api", api_user="lamware-api")
    rw = next(ln for ln in unit.splitlines() if ln.startswith("ReadWritePaths="))
    assert "/opt/lamware-api" not in rw.split("=", 1)[1].split()


def test_the_env_file_is_roots_alone():
    env = next(t for t in ALL if (t.get("ansible.builtin.template") or {}).get("src") == "lamware-api.env.j2")
    body = env["ansible.builtin.template"]
    assert (body["owner"], body["group"], body["mode"]) == ("root", "root", "0600")


# --- check 31 against a fake host ---------------------------------------------------

SMOKE = (ROOT / "ansible/roles/security-test/templates/security-smoke-test.sh.j2").read_text()


def _run31(tmp, *, writable="", rw="/opt/pipeline/spool /home/pipeline", env_stat="root:root 600", spool=True):
    env = jinja2.Environment()  # noqa: S701 - shell
    env.filters["bool"] = bool
    out = env.from_string(SMOKE).render()
    body = out[out.index('echo "[31/31]'):out.index("# Summary + ntfy alert on failure")]
    b = tmp / "bin"
    b.mkdir()
    stubs = {
        "sudo": ("#!/bin/bash\nshift 2\n"
                 f'case "$1" in find) printf "%s" "{writable}" ;; test) exit {0 if spool else 1} ;; esac\n'),
        "systemctl": f"#!/bin/bash\necho '{rw}'\n",
        "stat": f"#!/bin/bash\necho '{env_stat}'\n",
    }
    for n, t in stubs.items():
        (b / n).write_text(t)
        (b / n).chmod(0o755)
    script = 'pass() { echo "PASS: $1"; }\nfail() { echo "FAIL: $1"; }\n' + body
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30,
                          env={"PATH": f"{b}:/usr/bin:/bin"}).stdout


def test_check31_passes_on_the_intended_host(tmp_path):
    assert "PASS: lamware-api: its code" in _run31(tmp_path)


@pytest.mark.parametrize("kw, want", [
    ({"writable": "/opt/lamware-api/app/main.py\n"}, "writable:/opt/lamware-api/app/main.py"),
    ({"rw": "/opt/lamware-api /opt/pipeline/spool"}, "ReadWritePaths-lists-/opt/lamware-api"),
    ({"env_stat": "lamware-api:lamware-api 600"}, "env-not-root-600"),
    ({"spool": False}, "control:cannot-write-spool"),
])
def test_check31_fails_each_way_it_should(tmp_path, kw, want):
    out = _run31(tmp_path, **kw)
    assert "FAIL" in out and want in out, out
