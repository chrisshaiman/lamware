# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""ADR-031 phase 3, step 1: nothing in the reports tree or the eval corpus is
group-writable, because the group's other members are not writers there.

Behavioural where possible: safe_write and promote are called and the modes they
leave are read back; the deploy task's find runs against a real tree; check 34 runs
against a fake one.
"""
import os
import shlex
import stat
import subprocess
import sys
from pathlib import Path

import jinja2
import yaml

ROOT = Path(__file__).resolve().parents[1]
ROLES = ROOT / "ansible/roles"
sys.path.insert(0, str(ROOT / "shared"))
sys.path.insert(0, str(ROLES / "pipeline/files"))


def _mode(p: Path) -> int:
    return stat.S_IMODE(os.lstat(p).st_mode)


def test_safe_write_makes_directories_without_group_write_even_under_umask_002(tmp_path):
    from lamware_shared import safe_write
    old = os.umask(0o002)
    try:
        safe_write.write_bytes(tmp_path / "r" / "llm_audit" / "x.json", b"{}", root=tmp_path)
    finally:
        os.umask(old)
    for d in (tmp_path / "r", tmp_path / "r" / "llm_audit"):
        assert _mode(d) & stat.S_IWGRP == 0, oct(_mode(d))
    assert _mode(tmp_path / "r" / "llm_audit" / "x.json") & stat.S_IWGRP == 0


def test_safe_write_mkdir_mode_is_0750(tmp_path):
    from lamware_shared import safe_write
    old = os.umask(0o002)
    try:
        fd = safe_write._open_dir(tmp_path, ("a", "b"), create=True)
        os.close(fd)
    finally:
        os.umask(old)
    for d in (tmp_path / "a", tmp_path / "a" / "b"):
        assert _mode(d) & stat.S_IWGRP == 0, oct(_mode(d))


def test_promote_masks_group_write_from_files_and_directories(tmp_path):
    from lamware_eval import promote
    src = tmp_path / "src"
    src.mkdir()
    os.chmod(src, 0o770)
    f = src / "a.bin"
    f.write_bytes(b"x")
    os.chmod(f, 0o660)
    dst = tmp_path / "dst"
    promote._copy_tree_no_links(src, dst)
    assert _mode(dst) & stat.S_IWGRP == 0
    assert _mode(dst / "a.bin") & stat.S_IWGRP == 0


def _task():
    tasks = yaml.safe_load((ROLES / "pipeline/tasks/main.yml").read_text())
    return next(t for t in tasks if t.get("name") == "Remove group write from reports and the eval corpus (as their owner)")


def test_the_deploy_task_runs_as_the_owner_and_never_touches_links(tmp_path):
    t = _task()
    assert t["become_user"] == "pipeline"
    cmd = jinja2.Environment().from_string(t["ansible.builtin.command"]["cmd"]).render(  # noqa: S701
        pipeline_reports_dir=str(tmp_path / "reports"), pipeline_install_dir=str(tmp_path))
    rep = tmp_path / "reports" / "abc"
    rep.mkdir(parents=True)
    (tmp_path / "eval-corpus").mkdir()
    os.chmod(rep, 0o2770)
    f = rep / "pipeline.log"
    f.write_text("x")
    os.chmod(f, 0o660)
    outside = tmp_path / "outside"
    outside.write_text("x")
    os.chmod(outside, 0o660)
    (rep / "link").symlink_to(outside)
    me = os.environ.get("USER") or subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()
    argv = shlex.split(cmd.replace("-user pipeline", f"-user {me}"))
    p = subprocess.run(argv, capture_output=True, text=True, cwd="/")
    assert p.returncode == 0, p.stderr
    assert _mode(rep) & stat.S_IWGRP == 0 and _mode(f) & stat.S_IWGRP == 0
    assert _mode(outside) & stat.S_IWGRP, "a link's target outside the tree must be left alone"
    assert str(f) in p.stdout                      # reported, so the task shows changed
    again = subprocess.run(argv, capture_output=True, text=True, cwd="/")
    assert again.stdout == ""                       # idempotent: unchanged on the next deploy


SMOKE = (ROLES / "security-test/templates/security-smoke-test.sh.j2").read_text()


def _run34(tmp, *, reports=1, gw=False):
    env = jinja2.Environment()  # noqa: S701 - shell
    env.filters["bool"] = bool
    out = env.from_string(SMOKE).render(
        pipeline_reports_dir=str(tmp / "reports"), pipeline_install_dir=str(tmp))
    body = out[out.index('echo "[34/34]'):out.index("# Summary + ntfy alert on failure")]
    (tmp / "reports").mkdir()
    (tmp / "eval-corpus").mkdir(mode=0o700)
    for i in range(reports):
        d = tmp / "reports" / f"r{i}"
        d.mkdir(mode=0o750)
        (d / "report.json").write_text("{}")
        os.chmod(d / "report.json", 0o640)
    if gw:
        os.chmod(tmp / "reports" / "r0" / "report.json", 0o660)
    script = 'pass() { echo "PASS: $1"; }\nfail() { echo "FAIL: $1"; }\n' + body
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30).stdout


def test_check34_passes_on_a_clean_tree(tmp_path):
    assert "PASS: group write: none in reports (1 reports)" in _run34(tmp_path)


def test_check34_fails_on_a_group_writable_file(tmp_path):
    out = _run34(tmp_path, gw=True)
    assert "FAIL: group write: group-writable entries" in out and "report.json" in out


def test_check34_fails_blind_with_no_reports(tmp_path):
    assert "probe is blind" in _run34(tmp_path, reports=0)


def test_the_deploy_task_prunes_a_directory_it_cannot_read(tmp_path):
    """A root-only archive in the eval corpus made the first deploy fail (rc 1)."""
    t = _task()
    cmd = jinja2.Environment().from_string(t["ansible.builtin.command"]["cmd"]).render(  # noqa: S701
        pipeline_reports_dir=str(tmp_path / "reports"), pipeline_install_dir=str(tmp_path))
    (tmp_path / "reports" / "r").mkdir(parents=True)
    locked = tmp_path / "eval-corpus" / "archive"
    locked.mkdir(parents=True)
    os.chmod(locked, 0o000)
    me = subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()
    try:
        p = subprocess.run(shlex.split(cmd.replace("-user pipeline", f"-user {me}")),
                           capture_output=True, text=True, cwd="/")
    finally:
        os.chmod(locked, 0o700)
    if os.geteuid() == 0:
        return            # root reads everything; nothing to prune
    assert p.returncode == 0, p.stderr


def test_the_archive_task_tidies_only_root_only_subtrees(tmp_path):
    tasks = yaml.safe_load((ROLES / "pipeline/tasks/main.yml").read_text())
    t = next(x for x in tasks if x.get("name") == "Remove group write inside the eval corpus's root-only archives")
    me = subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()
    script = jinja2.Environment().from_string(t["ansible.builtin.shell"]).render(  # noqa: S701
        pipeline_install_dir=str(tmp_path)).replace("-user root", f"-user {me}")
    ec = tmp_path / "eval-corpus"
    closed = ec / "archive" / "old"           # top closed to group and other: tidied
    closed.mkdir(parents=True)
    os.chmod(ec / "archive", 0o750)
    os.chmod(closed, 0o700)
    inner = closed / "r.json"
    inner.write_text("x")
    os.chmod(inner, 0o660)
    open_dir = ec / "shared"                  # group can enter: left to the owner task
    open_dir.mkdir()
    os.chmod(open_dir, 0o750)
    other = open_dir / "f"
    other.write_text("x")
    os.chmod(other, 0o660)
    p = subprocess.run(["bash", "-c", script], capture_output=True, text=True, cwd="/")
    assert p.returncode == 0, p.stderr
    assert _mode(inner) & stat.S_IWGRP == 0 and str(inner) in p.stdout
    assert _mode(other) & stat.S_IWGRP, "a subtree the group can enter is not root's to chmod"

