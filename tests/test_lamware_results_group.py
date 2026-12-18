# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""ADR-031 phase 3, step 2: the API's read-only results group.

Behavioural where possible: the reports ACL script runs against a real tree (with
this test's own group standing in for lamware-results), and check 35 runs against
a fake host. Structural only for the role wiring (who runs what, which groups).
"""
import grp
import os
import shutil
import subprocess
from pathlib import Path

import jinja2
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ROLES = ROOT / "ansible/roles"
PIPE_TASKS = yaml.safe_load((ROLES / "pipeline/tasks/main.yml").read_text())
CAPE_TASKS = yaml.safe_load((ROLES / "cape/tasks/main.yml").read_text())
needs_acl = pytest.mark.skipif(not shutil.which("setfacl"), reason="acl tools not installed")


def _task(tasks, name):
    return next(t for t in tasks if isinstance(t, dict) and t.get("name") == name)


def test_the_api_joins_the_results_group_in_both_places_that_list_its_groups():
    api = _task(PIPE_TASKS, "Create lamware-api system user")["ansible.builtin.user"]
    assert "lamware-results" in api["groups"] and api["append"] is True
    fg = yaml.safe_load((ROLES / "pipeline/tasks/flow-groups.yml").read_text())
    members = _task(fg, "Add the existing service accounts to their flow groups")["vars"]["pipeline_flow_group_members"]
    assert "lamware-results" in members["lamware-api"]
    assert "lamware-results" not in members.get("auto-feeder", []), "the feeder does not read results"
    check = _task(fg, "Check the running API holds its flow groups")["ansible.builtin.shell"]
    assert "lamware-results" in check


def test_the_cape_storage_grants_cover_both_reader_groups_and_run_as_cape():
    defaults = yaml.safe_load((ROLES / "cape/defaults/main.yml").read_text())
    assert defaults["cape_storage_reader_groups"] == ["lamware", "lamware-results"]
    for name in ("Grant the reader groups traversal of CAPE storage",
                 "Make the reader groups' grant inherit into new analysis directories",
                 "Apply the reader groups' grant to existing analysis directories"):
        t = _task(CAPE_TASKS, name)
        assert t["loop"] == "{{ cape_storage_reader_groups }}"
        assert t["ansible.posix.acl"]["entity"] == "{{ item }}"
        assert t["ansible.posix.acl"]["permissions"] == "rx"
        assert t.get("become_user", "").startswith("{{ cape_user"), f"{name} must run as cape, not root"


def test_the_traversal_grant_is_execute_only():
    t = _task(PIPE_TASKS, "Let the API's results group traverse /opt/pipeline")["ansible.posix.acl"]
    assert (t["entity"], t["permissions"], t["follow"]) == ("lamware-results", "x", False)


def _script(tmp_path, group):
    t = _task(PIPE_TASKS, "Grant the results group read of reports (as their owner)")
    assert t["become_user"] == "pipeline"
    me = subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()
    return (jinja2.Environment().from_string(t["ansible.builtin.shell"])  # noqa: S701
            .render(pipeline_reports_dir=str(tmp_path / "reports"))
            .replace("-user pipeline", f"-user {me}")
            .replace("lamware-results", group))


def _acl(path):
    return subprocess.run(["getfacl", "-cp", str(path)], capture_output=True, text=True).stdout


@needs_acl
def test_the_reports_grant_reads_what_the_owning_group_reads_and_no_more(tmp_path):
    group = grp.getgrgid(os.getgid()).gr_name       # stands in for lamware-results
    rep = tmp_path / "reports" / "abc"
    rep.mkdir(parents=True)
    os.chmod(rep, 0o750)
    open_f, closed_f = rep / "report.json", rep / "pipeline.log"
    open_f.write_text("{}")
    os.chmod(open_f, 0o640)
    closed_f.write_text("x")
    os.chmod(closed_f, 0o600)
    script = _script(tmp_path, group)
    p = subprocess.run(["bash", "-c", script], capture_output=True, text=True, cwd="/")
    assert p.returncode == 0, p.stderr
    assert "CHANGED" in p.stdout
    assert f"group:{group}:r--" in _acl(open_f) and "mask::r--" in _acl(open_f)
    closed = _acl(closed_f)
    assert "mask::---" in closed, f"a 0600 file must stay closed to the group:\n{closed}"
    assert oct(os.stat(closed_f).st_mode & 0o777) == "0o600"
    assert f"default:group:{group}:r-x" in _acl(rep)
    # inherited by a new file, without group write and capped by its create mode
    new = rep / "new.json"
    fd = os.open(new, os.O_WRONLY | os.O_CREAT, 0o640)
    os.close(fd)
    inherited = _acl(new)
    assert f"group:{group}:r" in inherited and "mask::r--" in inherited, inherited   # effective r--
    assert os.stat(new).st_mode & 0o020 == 0
    again = subprocess.run(["bash", "-c", script], capture_output=True, text=True, cwd="/")
    assert again.returncode == 0 and "CHANGED" not in again.stdout   # idempotent


# --- check 35 against a fake host ---------------------------------------------------

SMOKE = (ROLES / "security-test/templates/security-smoke-test.sh.j2").read_text()


def _run35(tmp, *, report_ok=True, pay_ok=True, without_group_reads=False, priv_readable=False,
           has_report=True, digest_ok=True):
    env = jinja2.Environment()  # noqa: S701 - shell
    env.filters["bool"] = bool
    out = env.from_string(SMOKE).render(pipeline_reports_dir=str(tmp / "reports"), cape_install_dir=str(tmp / "cape"),
                                        ntfy_data_dir=str(tmp / "notify"))
    (tmp / "notify").mkdir()
    (tmp / "notify" / "latest-digest.json").write_text("{}")
    body = out[out.index('echo "[35/39]'):out.index('echo "[36/39]')]
    rep = tmp / "reports" / "r1"
    rep.mkdir(parents=True)
    os.chmod(rep, 0o750)
    if has_report:
        (rep / "report.json").write_text("{}")
        os.chmod(rep / "report.json", 0o640)
    closed = tmp / "reports" / "r0"          # newer, closed to the group: must be passed over
    closed.mkdir(mode=0o700)
    (closed / "report.json").write_text("{}")
    os.chmod(closed / "report.json", 0o600)
    os.utime(closed, (2_000_000_000, 2_000_000_000))
    priv = rep / "x.log"
    priv.write_text("x")
    os.chmod(priv, 0o600)
    (tmp / "cape/storage/analyses/7/CAPE").mkdir(parents=True)
    b = tmp / "bin"
    b.mkdir()
    # setpriv --reuid=U --regid=G (--groups=N | --clear-groups) -- CMD...
    stub = f'''#!/bin/bash
mode=$3; shift 4
target="${{@: -1}}"
if [ "$mode" = --clear-groups ]; then {"exit 0" if without_group_reads else "exit 1"}; fi
case "$target" in
  */r0/report.json) exit 1 ;;
  */latest-digest.json) {"exit 0" if digest_ok else "exit 1"} ;;
  */report.json) {"exit 0" if report_ok else "exit 1"} ;;
  */CAPE) {"exit 0" if pay_ok else "exit 1"} ;;
  */x.log) {"exit 0" if priv_readable else "exit 1"} ;;
esac
exit 1
'''
    (b / "setpriv").write_text(stub)
    (b / "getent").write_text("#!/bin/bash\necho lamware-results:x:990:\n")
    (b / "find").write_text(f'''#!/bin/bash
case "$*" in
  *analyses*) echo {tmp}/cape/storage/analyses/7/CAPE ;;
  *"-perm 600"*) echo {priv} ;;
  *) exec /usr/bin/find "$@" ;;
esac
''')
    for f in b.iterdir():
        f.chmod(0o755)
    script = 'pass() { echo "PASS: $1"; }\nfail() { echo "FAIL: $1"; }\n' + body
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30,
                          env={"PATH": f"{b}:/usr/bin:/bin"}).stdout


def test_check35_passes_on_the_intended_host(tmp_path):
    out = _run35(tmp_path)
    assert "PASS: results group" in out and "0600 report file stays closed" in out, out


@pytest.mark.parametrize("kw, want", [
    ({"report_ok": False}, "report-unreadable"),
    ({"pay_ok": False}, "payload-dir-unreadable"),
    ({"without_group_reads": True}, "control:report-readable-without-the-group"),
    ({"priv_readable": True}, "0600-file-readable"),
    ({"has_report": False}, "probe is blind"),
    ({"digest_ok": False}, "digest-unreadable"),
])
def test_check35_fails_each_way_it_should(tmp_path, kw, want):
    out = _run35(tmp_path, **kw)
    assert "FAIL" in out and want in out, out
