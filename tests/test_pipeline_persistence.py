# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""The pipeline user cannot make a change that outlives its root-owned code (V15).

Three routes: its crontab (it was in cron.allow), its lingering systemd user
manager (units in ~/.config/systemd/user or ~/.local/share/systemd/user,
environment in ~/.config/environment.d), and lamware-podman's environment
(tests/test_pipeline_image_store.py). The parsed pipeline role is checked for the
timer that replaces the crontab and the root-owned home; security-test check 32
runs against a fake host.
"""
import subprocess
from pathlib import Path

import jinja2
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
TASKS = yaml.safe_load((ROOT / "ansible/roles/pipeline/tasks/main.yml").read_text())
NAMES = [t.get("name") for t in TASKS if isinstance(t, dict)]


def _task(name):
    return next(t for t in TASKS if isinstance(t, dict) and t.get("name") == name)


def test_no_task_schedules_anything_in_pipelines_crontab():
    for t in TASKS:
        cron = t.get("ansible.builtin.cron") if isinstance(t, dict) else None
        assert not (cron and cron.get("user") == "pipeline" and cron.get("state", "present") != "absent"), t
        allow = t.get("ansible.builtin.lineinfile") if isinstance(t, dict) else None
        if allow and allow.get("path") == "/etc/cron.allow" and allow.get("line") == "pipeline":
            assert allow.get("state") == "absent", "pipeline is added to cron.allow again"


def test_the_cleanup_runs_from_a_root_owned_timer_before_the_crontab_goes():
    svc = _task("Deploy the pipeline cleanup service (runs as pipeline, owned by root)")["ansible.builtin.copy"]
    assert (svc["owner"], svc["mode"]) == ("root", "0644")
    assert "User=pipeline" in svc["content"] and "cleanup.sh" in svc["content"]
    timer = _task("Deploy the pipeline cleanup timer (03:00, as the crontab was)")["ansible.builtin.copy"]
    assert "OnCalendar=*-*-* 03:00:00" in timer["content"]
    assert NAMES.index("Enable the pipeline cleanup timer") < NAMES.index("Remove pipeline's crontab")
    assert _task("Remove pipeline's crontab")["ansible.builtin.file"] == {
        "path": "/var/spool/cron/crontabs/pipeline", "state": "absent"}


def test_the_home_and_unit_dirs_are_roots_and_its_working_dirs_its_own():
    home = _task("Root owns the pipeline home and the directories user units load from")
    assert home["ansible.builtin.file"]["owner"] == "root"
    assert set(home["loop"]) == {"/home/pipeline", "/home/pipeline/.config",
                                 "/home/pipeline/.local", "/home/pipeline/.local/share"}
    own = _task("Keep pipeline's own working directories its own")
    assert own["ansible.builtin.file"]["owner"] == "pipeline"
    assert not set(own["loop"]) & set(home["loop"])
    # its podman store must stay writable, or every container run fails
    store = _task("Create Podman local storage directory for pipeline user")["ansible.builtin.file"]
    assert store["owner"] == "pipeline"


# --- check 32 against a fake host ---------------------------------------------------

SMOKE = (ROOT / "ansible/roles/security-test/templates/security-smoke-test.sh.j2").read_text()


def _run32(tmp, *, writable=("containers", ".cache"), crontab=False, allow=("root", "cape"), planted=None):
    env = jinja2.Environment()  # noqa: S701 - shell
    env.filters["bool"] = bool
    out = env.from_string(SMOKE).render()
    body = out[out.index('echo "[32/32]'):out.index("# Summary + ntfy alert on failure")]
    home, run = tmp / "home", tmp / "run"
    for d in (".config", ".local/share/containers", ".cache"):
        (home / d).mkdir(parents=True, exist_ok=True)
    if planted:
        p = home / planted
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("[Service]\n")
    (tmp / "cron.allow").write_text("\n".join(allow) + "\n")
    if crontab:
        (tmp / "crontab").write_text("* * * * * evil\n")
    b = tmp / "bin"
    b.mkdir()
    want = "|".join(f"*{w}" for w in writable) or "__none__"
    stubs = {
        # sudo -u pipeline test -w PATH: writable only for the listed tails
        "sudo": f'#!/bin/bash\ncase "$5" in {want}) exit 0 ;; esac\nexit 1\n',
        "id": "#!/bin/bash\necho 997\n",
    }
    for n, t in stubs.items():
        (b / n).write_text(t)
        (b / n).chmod(0o755)
    body = (body.replace("/home/pipeline", str(home)).replace("/var/spool/cron/crontabs/pipeline", str(tmp / "crontab"))
            .replace("/etc/cron.allow", str(tmp / "cron.allow")).replace("/run/user/", f"{run}/"))
    script = 'pass() { echo "PASS: $1"; }\nfail() { echo "FAIL: $1"; }\n' + body
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30,
                          env={"PATH": f"{b}:/usr/bin:/bin"}).stdout


def test_check32_passes_on_the_intended_host(tmp_path):
    assert "PASS: pipeline: no crontab" in _run32(tmp_path)


@pytest.mark.parametrize("kw, want", [
    ({"writable": ("containers", ".cache", ".config")}, "writable:"),
    ({"writable": (".cache",)}, "control:cannot-write-"),                 # blind / store lost
    ({"crontab": True}, "crontab-exists"),
    ({"allow": ("root", "cape", "pipeline")}, "in-cron.allow"),
    ({"planted": ".config/systemd/user/evil.service"}, "user-unit-or-env-files:"),
    ({"planted": ".local/share/systemd/user/evil.timer"}, "user-unit-or-env-files:"),
    ({"planted": ".config/environment.d/50-evil.conf"}, "user-unit-or-env-files:"),
])
def test_check32_fails_each_way_it_should(tmp_path, kw, want):
    out = _run32(tmp_path, **kw)
    assert "FAIL" in out and want in out, out
