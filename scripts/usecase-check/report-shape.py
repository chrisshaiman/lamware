#!/usr/bin/python3 -I
"""ADR-031 use-case check: did every pipeline stage still work?

    report-shape.py <report.json>                      print the stage predicates as JSON
    report-shape.py <report.json> --baseline <b.json>  compare; exit 1 if a stage regressed

A permissions change here rarely crashes anything: a stage that loses read access
comes back empty or skipped, and the report just gets thinner. So each predicate is
"this stage did its job", and a run passes when every predicate that held in the
baseline still holds. Counts and contents are not compared: repeated runs of the same
sample differ, and that is not what this check is for. Standard library only.

The `branch.*` predicates say which tool branch the sample took. run-pipeline picks
exactly one by the input's type (Office, PowerShell script, other script, .NET, Go,
PyInstaller, Java; otherwise native), so a report holds at most one. `path.*` are the
paths a sample can exercise on top of its branch: a .NET payload CAPE extracted from
a native sample, and PowerShell decoded from what the sample ran. A coverage corpus
is one sample per branch, each also carrying some of the paths (docs: ADR-031).

Two predicates depend on what the sample did IN THAT RUN, not only on permissions:
artifact.cape_injections and artifact.vol_procdump need CAPE to have captured an
injection. Losing only those is a reason to rerun the sample on CAPE alone
(`make detonate SAMPLE=... RUNS=3`) before calling it a regression. 2026-11-24: one
quasarrat run captured none (capemon failed in the guest), three reruns all did.
"""
from __future__ import annotations

import json
import os
import sys


def _nonempty(v) -> bool:
    return bool(v) and v not in ("", [], {})


def predicates(report: dict, report_dir: str) -> dict[str, bool]:
    r = report
    g = lambda *ks: _get(r, ks)  # noqa: E731
    p = {
        "triage.yara_ran": _nonempty(g("triage", "yara_status")),
        "triage.floss_ran": _nonempty(g("triage", "floss")),
        "cape.reported": g("cape", "status") == "reported",
        "cape.memory_dump_requested": g("cape", "memory_dump_requested") is True,
        "pcap.has_pcap": (g("pcap_analysis", "pcap_size") or 0) > 0,
        "pcap.zeek_ran": _nonempty(g("pcap_analysis", "zeek")),
        # An error is a non-empty dict too; it is not a run.
        "pcap.suricata_ran": (_nonempty(g("pcap_analysis", "suricata"))
                              and not g("pcap_analysis", "suricata", "error")),
        "volatility.plugins_ran": _nonempty(g("volatility", "plugins_run")),
        "dotnet.succeeded": g("dotnet_analysis", "analysis_success") is True,
        "ghidra.analyzed_files": _nonempty(g("ghidra", "analyzed_files")),
        "interpret.analysis": _nonempty(g("llm_interpretation", "analysis")),
        "screenshots.succeeded": g("screenshots", "analysis_success") is True,
        "visual.analysis": _nonempty(g("visual_analysis", "analysis")),
        # A parsed, whole summary: the raw-text fallback filled this field from a
        # truncated reply and passed (#908).
        "summary.executive": (_nonempty(g("executive_summary", "executive_summary"))
                              and not g("executive_summary", "parse_note")
                              and not g("executive_summary", "schema_note")
                              and not g("executive_summary", "error")),
        "iocs.extracted": _nonempty(r.get("extracted_iocs")),
        "mitre.mapped": _nonempty(r.get("mitre_mapping")),
    }
    ps = r.get("powershell_analysis") or {}
    dn = r.get("dotnet_analysis") or {}
    ok = lambda key: g(key, "analysis_success") is True  # noqa: E731
    p.update({
        "branch.office": ok("office_analysis"),
        # The same key holds PowerShell decoded from CAPE's logs (cape_extracted).
        "branch.powershell_script": ps.get("analysis_success") is True and not ps.get("cape_extracted"),
        "branch.script": ok("script_analysis"),
        # The same key holds a .NET payload carved from CAPE's extractions.
        "branch.dotnet": dn.get("analysis_success") is True and "extraction_source" not in dn,
        "branch.go": ok("go_analysis"),
        "branch.pyinstaller": ok("pyinstaller_analysis"),
        "branch.java": ok("java_analysis"),
        "path.dotnet_payload": dn.get("analysis_success") is True and "extraction_source" in dn,
        "path.powershell_from_behaviour": ps.get("analysis_success") is True and ps.get("cape_extracted") is True,
    })
    # No pcap_analysis/ directory check: the pcap stage keeps its results in the report
    # (pcap.*), and that directory was empty in every run, the baseline's included, so
    # the predicate could never hold (measured 2026-11-24).
    for name, kind in (("report.pdf", "file"), ("vol_procdump", "dir"),
                       ("cape_injections", "dir"), ("llm_audit", "dir")):
        path = os.path.join(report_dir, name)
        if kind == "file":
            p[f"artifact.{name}"] = os.path.isfile(path) and os.path.getsize(path) > 0
        else:
            p[f"artifact.{name}"] = os.path.isdir(path) and any(os.scandir(path))
    return p


def _get(d, keys):
    for k in keys:
        if not isinstance(d, dict):
            return None
        d = d.get(k)
    return d


def compare(now: dict[str, bool], base: dict[str, bool]) -> list[str]:
    """Predicates true in the baseline and not now. New truths are fine."""
    return sorted(k for k, v in base.items() if v and not now.get(k, False))


def main(argv: list[str]) -> int:
    path = argv[0]
    with open(path, encoding="utf-8") as f:
        now = predicates(json.load(f), os.path.dirname(os.path.abspath(path)))
    if "--baseline" not in argv:
        print(json.dumps(now, indent=1, sort_keys=True))
        return 0
    with open(argv[argv.index("--baseline") + 1], encoding="utf-8") as f:
        base = json.load(f)
    lost = compare(now, base)
    held = sum(1 for v in base.values() if v)
    if lost:
        print(f"REGRESSED: {len(lost)} of {held} baseline stages no longer hold: {', '.join(lost)}")
        return 1
    print(f"OK: all {held} baseline stages still hold")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
