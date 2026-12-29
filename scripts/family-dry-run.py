#!/usr/bin/env python3
# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""Re-derive the family of saved reports from their evidence. Changes nothing.

    scripts/family-dry-run.py REPORTS_DIR [CAPE_ANALYSES_DIR]

REPORTS_DIR holds <run>/report.json (the pipeline's). CAPE_ANALYSES_DIR holds
<task>/reports/report.json; when a report predates `cape.detections`, they are read
from CAPE's own report if it still exists. Prints the stored name, the new one, the
severity each gives, and the evidence. It opens files for reading only and never
touches the database: applying the result is a separate, deliberate step.
"""
import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "pipeline"))

from lamware_pipeline.correlation import calculate_severity, determine_family  # noqa: E402
from lamware_pipeline.family import summarise_detections  # noqa: E402


def rederive(report: dict, cape_dir: Path | None) -> dict:
    """The old and new name and severity for one report. `report` is not modified."""
    new = copy.deepcopy(report)
    cape = new.get("cape") if isinstance(new.get("cape"), dict) else {}
    raw = cape_dir / str(cape.get("task_id")) / "reports" / "report.json" if cape_dir else None
    if cape and "detections" not in cape and raw is not None and raw.is_file():
        cape["detections"] = summarise_detections(json.loads(raw.read_text(encoding="utf-8")))
    new["family"] = determine_family(new)
    return {"old": report.get("family"), "old_source": report.get("_family_source"),
            "old_severity": report.get("severity"), "new": new["family"],
            "new_source": new["_family_source"], "new_severity": calculate_severity(new),
            "scores": (report.get("_severity_score"), new.get("_severity_score")),
            "evidence": new["family_evidence"]}


def main(argv: list[str]) -> int:
    if len(argv) not in (1, 2):
        print(__doc__, file=sys.stderr)
        return 2
    cape_dir = Path(argv[1]) if len(argv) == 2 else None
    changed = total = 0
    for path in sorted(Path(argv[0]).glob("*/report.json")):
        r = rederive(json.loads(path.read_text(encoding="utf-8")), cape_dir)
        total += 1
        changed += (r["old"], r["old_source"]) != (r["new"], r["new_source"])
        ev = r["evidence"]
        print(f"{path.parent.name}  {r['old']} ({r['old_source']}) -> {r['new']} ({r['new_source']})  "
              f"severity {r['old_severity']} -> {r['new_severity']} {r['scores'][0]} -> {r['scores'][1]}  "
              f"independent={ev['independent']}{' DISAGREE' if ev['disagree'] else ''}")
        for e in ev["entries"]:
            print(f"    {e['kind']:8}{e['text'][:170]}")
        for sig in ev["unnamed_malware_alerts"]:
            print(f"    unnamed {sig[:150]}")
    print(f"{total} report(s), {changed} would change. Nothing was written.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
