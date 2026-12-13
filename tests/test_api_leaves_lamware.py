# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""ADR-031 phase 3, step 3 (the API): lamware-api leaves lamware.

Structural for the wiring (which tasks, in which order), because only the order of
tasks in the parsed roles can show "add before remove": the digest's data
directory, the one thing the API still read through lamware outside the
pipeline's trees, must move to lamware-results before the membership goes.
Check 37 runs against a fake /proc.
"""
import subprocess
from pathlib import Path

import jinja2
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ROLES = ROOT / "ansible/roles"
FLOW = yaml.safe_load((ROLES / "pipeline/tasks/flow-groups.yml").read_text())


def _names(tasks):
    return [t.get("name", "") for t in tasks if isinstance(t, dict)]


def _task(tasks, name):
    return next(t for t in tasks if isinstance(t, dict) and t.get("name") == name)


def test_the_api_is_given_no_lamware_anywhere():
    pipe = yaml.safe_load((ROLES / "pipeline/tasks/main.yml").read_text())
    groups = _task(pipe, "Create lamware-api system user")["ansible.builtin.user"]["groups"]
    assert "lamware" not in groups
    unit = (ROLES / "api/templates/lamware-api.service.j2").read_text()
    assert not [ln for ln in unit.splitlines() if ln.startswith("SupplementaryGroups=") and "lamware" in ln.split("=", 1)[1].split()]
    members = _task(FLOW, "Add the existing service accounts to their flow groups")["vars"]["pipeline_flow_group_members"]
    assert "lamware" not in members["lamware-api"]


def test_the_digest_moves_to_the_results_group_before_the_api_leaves():
    names = _names(FLOW)
    regroup_dir = names.index("Regroup the digest's data directory to the API's results group")
    regroup_files = names.index("Regroup the digest's existing files to the API's results group")
    leave = names.index("Remove the API and the auto-feeder from lamware (ADR-031 phase 3)")
    assert regroup_dir < leave and regroup_files < leave
    # the feeder's grants come first too
    assert names.index("Let the feeder flow group traverse /opt/pipeline") < leave
    assert names.index("Let the auto-feeder read the ntfy module (and inherit it into new files)") < leave
    for n in ("Regroup the digest's data directory to the API's results group",
              "Regroup the digest's existing files to the API's results group"):
        f = _task(FLOW, n)["ansible.builtin.file"]
        assert f["group"] == "lamware-results" and f["follow"] is False


def test_the_ntfy_role_sets_the_same_reader_group_on_a_fresh_host():
    d = yaml.safe_load((ROLES / "ntfy-alerts/defaults/main.yml").read_text())
    assert d["ntfy_digest_reader_group"] == "lamware-results"
    t = yaml.safe_load((ROLES / "ntfy-alerts/tasks/main.yml").read_text())
    f = _task(t, "Create the notify user's data directory")["ansible.builtin.file"]
    assert (f["group"], f["mode"], f["follow"]) == ("{{ ntfy_digest_reader_group }}", "2750", False)


def test_the_api_restarts_while_it_still_holds_lamware():
    script = _task(FLOW, "Check the running API holds its flow groups")["ansible.builtin.shell"]
    assert "getent group lamware |" in script and 'echo missing' in script


def test_the_removal_runs_only_for_members(tmp_path):
    """The shell: removes each user that is a member, reports the others absent."""
    script = _task(FLOW, "Remove the API and the auto-feeder from lamware (ADR-031 phase 3)")["ansible.builtin.shell"]
    b = tmp_path / "bin"
    b.mkdir()
    log = tmp_path / "gpasswd.log"
    (b / "gpasswd").write_text(f"#!/bin/bash\necho \"$@\" >> {log}\n")
    # lamware-api already left; auto-feeder still a member
    (b / "id").write_text('#!/bin/bash\ncase "$2" in lamware-api) echo lamware-api lamware-spool ;; '
                          'auto-feeder) echo auto-feeder lamware lamware-feeder ;; esac\n')
    for f in b.iterdir():
        f.chmod(0o755)
    out = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                         env={"PATH": f"{b}:/usr/bin:/bin"}).stdout.split("\n")
    assert out[:2] == ["absent lamware-api", "removed auto-feeder"]
    assert log.read_text().split() == ["-d", "auto-feeder", "lamware"]


def test_the_feeder_is_given_no_lamware_anywhere():
    feeder = yaml.safe_load((ROLES / "auto-feeder/tasks/main.yml").read_text())
    user = next(t for t in feeder if isinstance(t, dict) and "ansible.builtin.user" in t)["ansible.builtin.user"]
    assert "lamware" not in user["groups"]
    unit = (ROLES / "auto-feeder/templates/auto-feeder.service.j2").read_text()
    assert not [ln for ln in unit.splitlines() if ln.startswith("SupplementaryGroups=") and "lamware" in ln.split("=", 1)[1].split()]


# --- check 37 against a fake /proc --------------------------------------------------

SMOKE = (ROLES / "security-test/templates/security-smoke-test.sh.j2").read_text()


def _run37(tmp, *, members="pipeline", api_groups=(("984 974",),), feeder_groups=None):
    env = jinja2.Environment()  # noqa: S701 - shell
    env.filters["bool"] = bool
    body = env.from_string(SMOKE).render()
    body = body[body.index('echo "[37/37]'):body.index("# Summary + ntfy alert on failure")]
    proc = tmp / "proc"
    pid = 100
    for (groups,) in api_groups:
        d = proc / str(pid)
        d.mkdir(parents=True)
        (d / "status").write_text(f"Name:\tpython\nUid:\t995\t995\t995\t995\nGroups:\t{groups}\n")
        pid += 1
    if feeder_groups is not None:
        f = proc / "500"
        f.mkdir(parents=True)
        (f / "status").write_text(f"Uid:\t994\t994\t994\t994\nGroups:\t{feeder_groups}\n")
    other = proc / "999"
    other.mkdir(parents=True)
    (other / "status").write_text("Uid:\t997\t997\t997\t997\nGroups:\t986\n")   # pipeline holds lamware: fine
    b = tmp / "bin"
    b.mkdir()
    (b / "getent").write_text(f"#!/bin/bash\necho lamware:x:986:{members}\n")
    (b / "id").write_text('#!/bin/bash\ncase "$2" in lamware-api) echo 995 ;; auto-feeder) echo 994 ;; esac\n')
    for f in b.iterdir():
        f.chmod(0o755)
    script = 'pass() { echo "PASS: $1"; }\nfail() { echo "FAIL: $1"; }\n' + body
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30,
                          env={"PATH": f"{b}:/usr/bin:/bin", "L_PROC": str(proc)}).stdout


def test_check37_passes_when_the_api_has_left(tmp_path):
    out = _run37(tmp_path, api_groups=(("984 974 976",), ("984 974 976",)))
    assert "PASS: lamware: members [pipeline]; none of the API's 2 process(es), nor any feeder" in out, out


@pytest.mark.parametrize("kw, want", [
    ({"members": "auto-feeder,pipeline"}, "members=[auto-feeder,pipeline]-want-[pipeline]"),
    ({"feeder_groups": "994 986 976"}, "feeder-pid-500-holds-lamware"),
    ({"api_groups": (("984 974",), ("984 986 974",))}, "-holds-lamware"),   # a worker kept it
    ({"api_groups": ()}, "probe is blind"),
])
def test_check37_fails_each_way_it_should(tmp_path, kw, want):
    out = _run37(tmp_path, **kw)
    assert "FAIL" in out and want in out, out
