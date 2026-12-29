# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""The vault session file is used, and written, only when it is the caller's own.

It lives in /dev/shm, where any local account can create files. make used
whatever was at the path, and vault-session wrote the password into a file that
already existed. The real targets are run here on a temporary path.
"""
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _make(*args, stdin="", path=None):
    env = dict(os.environ)
    if path:
        env["PATH"] = f"{path}:{env['PATH']}"
    r = subprocess.run(["make", *args], cwd=ROOT, input=stdin, env=env,
                       capture_output=True, text=True, timeout=180)
    return r.returncode, r.stdout + r.stderr


def _deploy_uses(session, home, path=None):
    out = _make("-n", "deploy", "TAGS=api", f"VAULT_SESSION_FILE={session}",
                f"HOME={home}", path=path)[1]
    return out[out.index("site.yml"):][:400]


@pytest.fixture
def session(tmp_path):
    f = tmp_path / "session"
    f.write_text("pw")
    f.chmod(0o600)
    return f


def _not_ours(session, tmp_path, how):
    """(path to use, directory to put first on PATH) for a file make must not trust."""
    if how == "readable":
        session.chmod(0o644)
    elif how == "symlink":
        link = tmp_path / "link"
        link.symlink_to(session)
        return link, None
    elif how == "hardlink":
        os.link(session, tmp_path / "second")
    elif how == "other-owner":  # the caller's uid is not the file's
        stub = tmp_path / "bin"
        stub.mkdir()
        (stub / "id").write_text(f"#!/bin/sh\necho {os.getuid() + 1}\n")
        (stub / "id").chmod(0o755)
        return session, stub
    return session, None


KINDS = ["readable", "symlink", "hardlink", "other-owner"]


def test_our_own_file_is_used(session, tmp_path):
    assert f"--vault-password-file {session}" in _deploy_uses(session, tmp_path)
    assert "ACTIVE" in _make("vault-session-status", f"VAULT_SESSION_FILE={session}")[1]


@pytest.mark.parametrize("how", KINDS)
def test_any_other_file_is_ignored_and_the_target_prompts(session, tmp_path, how):
    target, path = _not_ours(session, tmp_path, how)
    used = _deploy_uses(target, tmp_path, path)
    assert "--ask-vault-pass" in used and "--vault-password-file" not in used, used
    assert "IGNORED" in _make("vault-session-status", f"VAULT_SESSION_FILE={target}", path=path)[1]


@pytest.mark.parametrize("how", KINDS)
def test_the_password_is_never_written_into_any_other_file(session, tmp_path, how):
    target, path = _not_ours(session, tmp_path, how)
    rc, out = _make("vault-session", f"VAULT_SESSION_FILE={target}", stdin="hunter2\n", path=path)
    assert rc != 0 and "is not a private file of yours" in out, out
    assert session.read_text() == "pw", "the password went into a file that is not ours"
