# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""#929: a report's modes do not depend on what started the pipeline.

The upload spool runner sets umask 077 for its sidecars, and the pipeline it
started inherited it: report directories came out 0700 and files 0600, which the
API (the reports group) could not read. main() now sets the pipeline's own umask
first. Behavioural: main() runs under a 077 umask, then write_report's output is
stat'ed.
"""
from __future__ import annotations

import importlib.util
import os
import stat
import sys
from pathlib import Path

import pytest

RUN_PIPELINE = (Path(__file__).resolve().parents[2]
                / "ansible" / "roles" / "pipeline" / "files" / "run-pipeline.py")


@pytest.fixture(scope="module")
def rp():
    spec = importlib.util.spec_from_file_location("run_pipeline_929", RUN_PIPELINE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _mode(p: Path) -> int:
    return stat.S_IMODE(os.stat(p).st_mode)


def test_main_sets_the_pipeline_umask_before_anything_else(rp, monkeypatch):
    old = os.umask(0o077)                       # what the spool runner hands it
    try:
        monkeypatch.setattr(sys, "argv", ["run-pipeline", "--help"])
        with pytest.raises(SystemExit):
            rp.main()                           # --help exits after the umask is set
        assert os.umask(0o077) == 0o027
    finally:
        os.umask(old)


def test_a_report_written_under_a_077_launcher_is_group_readable(rp, monkeypatch, tmp_path):
    old = os.umask(0o077)
    try:
        monkeypatch.setattr(sys, "argv", ["run-pipeline", "--help"])
        with pytest.raises(SystemExit):
            rp.main()
        path = rp.write_report("abc123def456", {"task_id": "abc123def456"}, tmp_path)
    finally:
        os.umask(old)
    assert _mode(path.parent) & 0o050 == 0o050, oct(_mode(path.parent))   # group r-x
    assert _mode(path) & 0o040, oct(_mode(path))                           # group r
    assert _mode(path) & 0o022 == 0 and _mode(path.parent) & 0o027 == 0    # no group write, nothing for other
