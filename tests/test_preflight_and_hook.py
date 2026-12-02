# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""make preflight and the pre-push hook do what they claim.

The REAL scripts run in a throwaway git repo:
* the hook skips a docs-only push and runs preflight for anything else (new
  branches are compared with origin/main, deletions are skipped);
* preflight exits non-zero when any one check fails. Its first draft piped the
  status loop into `sort`, which put `wait` and the failure flag in a subshell:
  it would have passed with every check failing.
"""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HOOK = ROOT / "scripts/git-hooks/pre-push"
PREFLIGHT = ROOT / "scripts/preflight.sh"
ZERO = "0" * 40


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True,
                          text=True).stdout.strip()


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    git(r, "config", "user.email", "t@example.invalid")
    git(r, "config", "user.name", "t")
    (r / "docs").mkdir()
    (r / "docs/a.md").write_text("a\n")
    (r / "code.py").write_text("x = 1\n")
    (r / "scripts/git-hooks").mkdir(parents=True)
    shutil.copy(HOOK, r / "scripts/git-hooks/pre-push")
    # A stand-in preflight that records it ran and fails, so "ran" is visible.
    # Committed in the BASE, so the pushes below carry only what each test adds.
    (r / "scripts/preflight.sh").write_text(f"#!/bin/bash\ntouch {r}/ran\nexit 3\n")
    (r / "scripts/preflight.sh").chmod(0o755)
    git(r, "add", "-A")
    git(r, "commit", "-qm", "base")
    git(r, "update-ref", "refs/remotes/origin/main", "HEAD")
    return r


def commit(repo, path, text):
    p = repo / path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", path)
    return git(repo, "rev-parse", "HEAD")


def push(repo, lsha, rsha):
    line = f"refs/heads/b {lsha} refs/heads/b {rsha}\n"
    return subprocess.run(["bash", str(repo / "scripts/git-hooks/pre-push"), "origin", "x"],
                          cwd=repo, input=line, capture_output=True, text=True)


def test_a_docs_only_push_skips_preflight(repo):
    base = git(repo, "rev-parse", "HEAD")
    head = commit(repo, "docs/b.md", "b\n")
    commit(repo, "README.md", "r\n")
    commit(repo, "docs/diagram.svg", "<svg/>\n")
    commit(repo, "LICENSE", "x\n")
    r = push(repo, git(repo, "rev-parse", "HEAD"), base)
    assert r.returncode == 0 and "skipped" in r.stdout and not (repo / "ran").exists()
    assert head


# tests/ is exempt from DEPLOYING (pr_evidence_check) but must still be RUN, so a
# test-only push is not skipped here.
@pytest.mark.parametrize("path", ["code.py", "ansible/x.yml", "tests/test_x.py", "Makefile"])
def test_any_other_change_runs_preflight_and_its_failure_blocks_the_push(repo, path):
    base = git(repo, "rev-parse", "HEAD")
    commit(repo, "docs/b.md", "b\n")
    head = commit(repo, path, "changed\n")
    r = push(repo, head, base)
    assert r.returncode == 3 and (repo / "ran").exists()


def test_a_new_branch_is_compared_with_main(repo):
    head = commit(repo, "code.py", "x = 2\n")
    r = push(repo, head, ZERO)
    assert r.returncode == 3 and (repo / "ran").exists()


def test_deleting_a_branch_runs_nothing(repo):
    r = push(repo, ZERO, git(repo, "rev-parse", "HEAD"))
    assert r.returncode == 0 and not (repo / "ran").exists()


# --- preflight itself ---------------------------------------------------------------

@pytest.mark.parametrize("failing", [None, "shared/tests", "ruff"])
def test_preflight_fails_when_any_one_check_fails(tmp_path, failing):
    r = tmp_path / "repo"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    (r / "scripts").mkdir()
    shutil.copy(PREFLIGHT, r / "scripts/preflight.sh")
    for d in ("pipeline", "api"):
        (r / d).mkdir()
    bindir = tmp_path / "bin"
    bindir.mkdir()
    # Every check calls one of these two; each fails only for its chosen target.
    py_fail = "shared/tests" if failing == "shared/tests" else "@never@"
    (bindir / "py").write_text(f'#!/bin/bash\ncase "$*" in *{py_fail}*) echo "1 failed"; exit 1;; esac\n'
                               'echo "3 passed"\n')
    (bindir / "ruff").write_text(f'#!/bin/bash\nexit {1 if failing == "ruff" else 0}\n')
    for f in bindir.iterdir():
        f.chmod(0o755)
    env = {**os.environ, "PREFLIGHT_PYTHON": str(bindir / "py"), "PREFLIGHT_RUFF": str(bindir / "ruff"),
           "PATH": f"{bindir}:/usr/bin:/bin"}   # no ansible-lint, no npm: those are skipped
    p = subprocess.run(["bash", str(r / "scripts/preflight.sh")], cwd=r, env=env,
                       capture_output=True, text=True, timeout=60)
    if failing:
        assert p.returncode == 1, p.stdout + p.stderr
        name = "shared" if failing == "shared/tests" else "ruff"
        assert any(ln.startswith(name) and "FAILED" in ln for ln in p.stdout.splitlines()), p.stdout
    else:
        assert p.returncode == 0 and "all checks passed" in p.stdout, p.stdout + p.stderr
