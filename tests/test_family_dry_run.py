# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""scripts/family-dry-run.py re-derives names from saved reports and writes nothing."""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_it_reads_capes_own_report_for_older_ones_and_changes_no_file(tmp_path):
    run, task = tmp_path / "reports/abc", tmp_path / "cape/7/reports"
    run.mkdir(parents=True)
    task.mkdir(parents=True)
    (run / "report.json").write_text(json.dumps(
        {"family": "nanocore", "_family_source": "llm_interpretation", "severity": "low",
         "cape": {"task_id": 7}, "llm_interpretation": {"analysis": {"malware_family_guess": "nanocore"}}}))
    (task / "report.json").write_text(json.dumps(
        {"detections": [{"family": "QuasarRAT", "details": [{"Yara": "81" * 32}]}]}))
    before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in tmp_path.rglob("*.json")}
    r = subprocess.run([sys.executable, str(ROOT / "scripts/family-dry-run.py"),
                        str(tmp_path / "reports"), str(tmp_path / "cape")],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert "nanocore (llm_interpretation) -> quasarrat (cape_yara)" in r.stdout and "DISAGREE" in r.stdout
    assert "1 would change. Nothing was written." in r.stdout
    assert before == {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in tmp_path.rglob("*.json")}
