# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""Keycloak runs on its own subordinate ids, not as the host's uid 1000 (#601).

The image runs as 1000:0. With no user namespace those were the host's own uid
1000 (a real account here) and gid 0, for the internet-reachable auth service
(measured 2026-12-25). The unit is rendered and
parsed, the role's tasks are read as YAML, the range is checked against every
other range the repo assigns, and check 42 runs against a fake host.
"""
import shlex
import subprocess
from pathlib import Path

import jinja2
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ROLE = ROOT / "ansible/roles/keycloak"
DEFAULTS = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
LO, N = DEFAULTS["keycloak_subid_start"], DEFAULTS["keycloak_subid_count"]


def _argv():
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)  # noqa: S701 - unit file
    env.filters["mandatory"] = lambda v: v
    unit = env.from_string((ROLE / "templates/keycloak.service.j2").read_text()).render(
        keycloak_install_dir="/opt/keycloak", keycloak_image="img@sha256:x",
        keycloak_subid_start=LO, keycloak_subid_count=N)
    line = next(ln for ln in unit.replace("\\\n", " ").splitlines() if ln.startswith("ExecStart="))
    return shlex.split(line.split("=", 1)[1])


def test_the_container_is_mapped_onto_its_range_with_no_privileges():
    argv = _argv()
    assert argv[argv.index("--uidmap") + 1] == f"0:{LO}:{N}"
    assert argv[argv.index("--gidmap") + 1] == f"0:{LO}:{N}"
    assert "--cap-drop=ALL" in argv and "--security-opt=no-new-privileges" in argv
    assert "--user" not in argv, "the image's own 1000:0 is kept; the mapping moves it on the host"


def test_the_mapped_container_gets_a_pipe_for_stdin_not_dev_null():
    """Without --interactive, crun chowned the container's /dev/null stdin, the HOST's
    /dev/null, to the mapped uid (check 17 failed after the first deploy, 2026-12-25)."""
    argv = _argv()
    assert "--interactive" in argv or "-i" in argv
    assert "-d" not in argv and "--detach" not in argv, "detached runs got /dev/null too"


def _ranges(role, user_key, start_key, count_key):
    d = yaml.safe_load((ROOT / f"ansible/roles/{role}/defaults/main.yml").read_text())
    return d[user_key], int(d[start_key]), int(d[count_key])


def test_the_range_overlaps_no_other_range_the_repo_assigns():
    """100000 is the distribution's default first range; the others are role defaults."""
    others = [("distribution default", 100000, 65536), _ranges("build-fetch", "build_fetch_user", "build_fetch_subid_start",
                                                  "build_fetch_subid_count")]
    others += [("pipeline", 200000, 65536), ("console-recovery", 265536, 65536)]
    for user, lo, n in others:
        assert LO + N - 1 < lo or lo + n - 1 < LO, (user, lo, n)
    assert LO + 1000 not in range(0, 65536), "the mapped uid must be far above real accounts"


def test_the_account_and_range_exist_before_the_unit():
    tasks = yaml.safe_load((ROLE / "tasks/main.yml").read_text())
    names = [t.get("name", "") for t in tasks]
    account = names.index("Create the keycloak account (owns the container's subordinate id range)")
    refuse = names.index("Refuse a subordinate id range that overlaps another user's")
    give = names.index("Give the keycloak account its subordinate id range")
    unit = names.index("Deploy Keycloak systemd service")
    assert account < refuse < give < unit
    user = tasks[account]["ansible.builtin.user"]
    assert user["system"] is True and user["shell"] == "/usr/sbin/nologin" and user["create_home"] is False


# --- check 42 against a fake host ---------------------------------------------------

SMOKE = (ROOT / "ansible/roles/security-test/templates/security-smoke-test.sh.j2").read_text()


def _run42(tmp, *, uid=LO + 1000, gid=LO, groups=f"{LO}", nnp="1", cap="0000000000000000",
           account="", subuid=f"keycloak:{LO}:{N}\n", pid="4242"):
    j = jinja2.Environment()  # noqa: S701 - shell
    j.filters["bool"] = bool
    body = j.from_string(SMOKE).render()
    body = body[body.index('echo "[42/42]'):body.index("# Summary + ntfy alert on failure")]
    d = tmp / "proc" / "4242"
    d.mkdir(parents=True)
    (d / "status").write_text(f"Name:\tjava\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{gid}\t{gid}\t{gid}\t{gid}\n"
                              f"Groups:\t{groups}\nNoNewPrivs:\t{nnp}\nCapEff:\t{cap}\n")
    (d / "cgroup").write_text("0::/machine.slice/libpod-kc.scope/container\n")
    cg = tmp / "cg/machine.slice/libpod-kc.scope/container"
    cg.mkdir(parents=True)
    (cg / "cgroup.procs").write_text("4242\n")
    (tmp / "subuid").write_text(subuid)
    body = (body.replace("/proc/", f"{tmp}/proc/").replace("/sys/fs/cgroup/", f"{tmp}/cg/")
            .replace("/etc/subuid", str(tmp / "subuid")))
    b = tmp / "bin"
    b.mkdir()
    getent = f"#!/bin/bash\n[ -n '{account}' ] && [ \"$2\" = '{uid}' ] && {{ echo '{account}:x:{uid}:0::/:/bin/sh'; exit 0; }}\nexit 2\n"
    for n, t in {"podman": f"#!/bin/bash\necho {pid}\n", "getent": getent}.items():
        (b / n).write_text(t)
        (b / n).chmod(0o755)
    script = 'pass() { echo "PASS: $1"; }\nfail() { echo "FAIL: $1"; }\n' + body
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30,
                          env={"PATH": f"{b}:/usr/bin:/bin"}).stdout


def test_check42_passes_on_the_intended_host(tmp_path):
    assert "PASS: Keycloak: every process on keycloak's subordinate ids" in _run42(tmp_path)


@pytest.mark.parametrize("kw, want", [
    ({"uid": 1000, "account": "operator"}, "uid-1000-is-operator"),
    ({"uid": 1000}, "uid-1000-outside-range"),
    ({"gid": 0}, "gid-0"),
    ({"groups": f"{LO} 0"}, "group-0"),
    ({"nnp": "0"}, "NoNewPrivs-0"),
    ({"cap": "00000000a80425fb"}, "CapEff-00000000a80425fb"),
    ({"uid": LO + 1000, "account": "someone"}, "is-someone"),
    ({"subuid": "pipeline:200000:65536\n"}, "probe is blind"),
    ({"pid": ""}, "probe is blind"),
])
def test_check42_fails_each_way_it_should(tmp_path, kw, want):
    out = _run42(tmp_path, **kw)
    assert "FAIL" in out and want in out, out
