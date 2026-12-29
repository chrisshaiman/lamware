# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""The shared database role can add audit rows but never change or remove them.

Structural: only the host's database shows the rights themselves. The last test
keeps the reason true: if code starts updating or deleting audit rows, it fails
here instead of on the host.
"""
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
TASKS = yaml.safe_load((ROOT / "ansible/roles/postgres/tasks/main.yml").read_text())
GRANTS = [t["community.postgresql.postgresql_privs"] for t in TASKS
          if "community.postgresql.postgresql_privs" in t]


def test_no_table_grant_reaches_audit_log_with_change_rights():
    tables = [g for g in GRANTS if g["type"] == "table"]
    assert not any(g["objs"] == "ALL_IN_SCHEMA" for g in tables), "that includes audit_log"
    listing = next(t for t in TASKS if t["name"] == "List the tables the pipeline user may change")
    assert "relname <> 'audit_log'" in listing["community.postgresql.postgresql_query"]["query"]
    audit = {g.get("state", "present"): set(g["privs"].split(",")) for g in tables if g["objs"] == "audit_log"}
    assert audit == {"present": {"SELECT", "INSERT"}, "absent": {"UPDATE", "DELETE", "TRUNCATE"}}


def test_no_code_updates_or_deletes_audit_rows():
    bad = re.compile(r"(UPDATE|DELETE\s+FROM|TRUNCATE)\s+(TABLE\s+)?(public\.)?audit_log", re.I)
    hits = [str(p.relative_to(ROOT)) for d in ("api/app", "pipeline", "shared", "scripts", "ansible/roles")
            for p in (ROOT / d).rglob("*") if p.suffix in {".py", ".sql", ".j2", ".sh", ".yml"} and p.is_file()
            and bad.search(p.read_text(errors="replace"))]
    assert not hits, hits
