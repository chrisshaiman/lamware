# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""A payload path from CAPE's report is used only inside that task's payload dirs.

`large_payloads[].path` is CAPE's text; later stages open it and hand its bytes to
Ghidra and the model. It was used verbatim, so a report naming any file the
pipeline can read would have it analysed and sent on. The real
`confined_payload_path` runs against a storage tree built here.
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "ansible" / "roles"
                       / "pipeline" / "files"))
from stages import cape  # noqa: E402


@pytest.fixture
def store(tmp_path):
    s = tmp_path / "analyses"
    for task in ("1338", "1339"):
        for sub in ("CAPE", "files", "reports"):
            (s / task / sub).mkdir(parents=True)
        (s / task / "CAPE" / "abc123").write_bytes(b"MZ payload")
        (s / task / "reports" / "report.json").write_text("{}")
    (tmp_path / "secret.conf").write_text("key=1")
    return s


def test_a_payload_in_the_tasks_cape_dir_is_accepted(store):
    got = cape.confined_payload_path(str(store / "1338/CAPE/abc123"), 1338, storage=store)
    assert got == (store / "1338/CAPE/abc123").resolve()


@pytest.mark.parametrize("raw", [
    "{tmp}/secret.conf",                        # any file the pipeline can read
    "{store}/1339/CAPE/abc123",                 # another task's payload
    "{store}/1338/reports/report.json",         # this task, but not a payload dir
    "{store}/1338/CAPE/../../1339/CAPE/abc123",  # traversal out of the task
    "{store}/1338/CAPE/missing",                 # not there
    "{store}/1338/CAPE",                         # a directory
    "",
])
def test_anything_else_is_refused(store, raw):
    raw = raw.format(tmp=store.parent, store=store)
    assert cape.confined_payload_path(raw, 1338, storage=store) is None


def test_a_symlink_in_the_payload_dir_is_refused_not_followed(store):
    link = store / "1338/CAPE/link"
    link.symlink_to(store.parent / "secret.conf")
    assert cape.confined_payload_path(str(link), 1338, storage=store) is None


def test_no_task_id_refuses_everything(store):
    assert cape.confined_payload_path(str(store / "1338/CAPE/abc123"), None, storage=store) is None
