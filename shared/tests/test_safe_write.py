# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""safe_write refuses every way a planted link could redirect a report write."""
import os

import pytest
from lamware_shared import safe_write

pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX semantics")


@pytest.fixture
def report(tmp_path):
    d = tmp_path / "report"
    d.mkdir()
    victim = tmp_path / "victim"
    victim.write_text("untouched")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    return d, victim, elsewhere


def test_writes_and_creates_missing_directories(report):
    root, _, _ = report
    safe_write.write_bytes(root / "a" / "b" / "x.bin", b"data", root=root)
    assert (root / "a" / "b" / "x.bin").read_bytes() == b"data"


def test_replaces_an_existing_file(report):
    root, _, _ = report
    (root / "x.json").write_text("old")
    safe_write.write_text(root / "x.json", "new", root=root)
    assert (root / "x.json").read_text() == "new"
    assert not [p for p in root.iterdir() if p.name.startswith(".")], "temp file left"


def test_a_link_at_the_file_is_replaced_not_followed(report):
    root, victim, _ = report
    (root / "report.json").symlink_to(victim)
    safe_write.write_text(root / "report.json", "mine", root=root)
    assert victim.read_text() == "untouched"
    assert not (root / "report.json").is_symlink()
    assert (root / "report.json").read_text() == "mine"


def test_a_link_at_the_parent_directory_is_refused(report):
    root, _, elsewhere = report
    (root / "cape_injections").symlink_to(elsewhere)
    with pytest.raises(OSError):
        safe_write.write_bytes(root / "cape_injections" / "inject.bin", b"x", root=root)
    assert list(elsewhere.iterdir()) == []


def test_a_link_at_an_intermediate_directory_is_refused(report):
    root, _, elsewhere = report
    (elsewhere / "results").mkdir()
    (root / "llm_audit").symlink_to(elsewhere)
    with pytest.raises(OSError):
        safe_write.write_text(root / "llm_audit" / "results" / "0001.json", "{}", root=root)
    assert list((elsewhere / "results").iterdir()) == []


def test_append_refuses_a_link_and_appends_to_a_file(report):
    root, victim, _ = report
    (root / "trail.jsonl").symlink_to(victim)
    with pytest.raises(OSError):
        safe_write.append_text(root / "trail.jsonl", "row\n", root=root)
    assert victim.read_text() == "untouched"
    (root / "trail.jsonl").unlink()
    safe_write.append_text(root / "trail.jsonl", "a\n", root=root)
    safe_write.append_text(root / "trail.jsonl", "b\n", root=root)
    assert (root / "trail.jsonl").read_text() == "a\nb\n"


def test_a_path_outside_the_root_is_refused(report, tmp_path):
    root, _, _ = report
    with pytest.raises(ValueError):
        safe_write.write_text(tmp_path / "outside.json", "x", root=root)
    with pytest.raises(ValueError):
        safe_write.write_text(root / ".." / "escape.json", "x", root=root)


# --- under systemd's RestrictSUIDSGID= (pipeline-spool.service) ---------------------

def _restrict_suid_sgid(monkeypatch):
    """Emulate the seccomp filter: a mkdir asking for S_ISUID/S_ISGID is EPERM,
    whether or not the directory exists (measured on the host, 2026-11-28)."""
    import stat as _stat
    real = os.mkdir

    def mkdir(path, mode=0o777, *a, **kw):
        if mode & (_stat.S_ISUID | _stat.S_ISGID):
            raise PermissionError(1, "Operation not permitted", path)
        return real(path, mode, *a, **kw)
    monkeypatch.setattr(os, "mkdir", mkdir)


def test_writes_work_under_restrict_suid_sgid_into_an_existing_dir(tmp_path, monkeypatch):
    # The failing case: interpret makes llm_audit itself, then writes into it.
    (tmp_path / "llm_audit").mkdir()
    _restrict_suid_sgid(monkeypatch)
    safe_write.write_text(tmp_path / "llm_audit" / "a.json", "{}", root=tmp_path)
    safe_write.append_text(tmp_path / "llm_audit" / "a.trail.jsonl", "x\n", root=tmp_path)
    assert (tmp_path / "llm_audit" / "a.json").read_text() == "{}"


def test_writes_work_under_restrict_suid_sgid_creating_dirs(tmp_path, monkeypatch):
    _restrict_suid_sgid(monkeypatch)
    safe_write.write_text(tmp_path / "x" / "y" / "z.json", "{}", root=tmp_path)
    assert (tmp_path / "x" / "y" / "z.json").exists()


def test_new_dirs_still_inherit_setgid_from_a_setgid_root(tmp_path):
    import stat as _stat
    tmp_path.chmod(0o2770)
    if not tmp_path.stat().st_mode & _stat.S_ISGID:
        pytest.skip("this filesystem does not keep setgid on directories")
    safe_write.write_text(tmp_path / "llm_audit" / "a.json", "{}", root=tmp_path)
    assert (tmp_path / "llm_audit").stat().st_mode & _stat.S_ISGID


# ADR-031 phase 3: report directories are never group-writable, whatever the umask.
def _mode(p):
    import stat as _st
    return _st.S_IMODE(os.lstat(p).st_mode)


def test_safe_write_makes_directories_without_group_write_even_under_umask_002(tmp_path):
    old = os.umask(0o002)
    try:
        safe_write.write_bytes(tmp_path / "r" / "llm_audit" / "x.json", b"{}", root=tmp_path)
    finally:
        os.umask(old)
    for d in (tmp_path / "r", tmp_path / "r" / "llm_audit"):
        assert _mode(d) & 0o020 == 0, oct(_mode(d))
    assert _mode(tmp_path / "r" / "llm_audit" / "x.json") & 0o020 == 0


def test_safe_write_mkdir_mode_is_0750(tmp_path):
    old = os.umask(0o002)
    try:
        fd = safe_write._open_dir(tmp_path, ("a", "b"), create=True)
        os.close(fd)
    finally:
        os.umask(old)
    for d in (tmp_path / "a", tmp_path / "a" / "b"):
        assert _mode(d) & 0o020 == 0, oct(_mode(d))
