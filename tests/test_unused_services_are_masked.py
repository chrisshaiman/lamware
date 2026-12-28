# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""Services nothing uses are stopped and masked, and none of them is one we need.

Structural: only the host shows a unit's state.
"""
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
CAPE = ROOT / "ansible/roles/cape"
UNUSED = yaml.safe_load((CAPE / "defaults/main.yml").read_text())["cape_unused_services"]
TASKS = yaml.safe_load((CAPE / "tasks/main.yml").read_text())


def test_they_are_masked_and_stopped_after_capes_installer_ran():
    names = [t.get("name", "") for t in TASKS]
    mask = TASKS[names.index("Stop and mask the unused services")]["ansible.builtin.systemd"]
    assert mask["masked"] is True and mask["state"] == "stopped"
    installer = next(i for i, n in enumerate(names) if n.startswith("Run cape2.sh"))
    assert installer < names.index("Stop and mask the unused services")


def test_no_unit_or_task_elsewhere_depends_on_them():
    keys = ("After=", "Requires=", "Wants=", "BindsTo=", "name:")
    hits = [f"{p.relative_to(ROOT)}: {ln.strip()}"
            for p in (ROOT / "ansible").rglob("*") if p.is_file() and p.suffix in {".yml", ".j2", ".service"}
            for ln in p.read_text(errors="replace").splitlines()
            if any(k in ln for k in keys) and not ln.lstrip().startswith("#")
            and any(u in ln for u in UNUSED)]
    assert not hits, hits
