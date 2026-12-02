#!/usr/bin/env python3
# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""Paired comparison of executive-summary REQUEST SETTINGS on fixed reports.

Measurement tooling, not part of any run. Follows #908/#910: Haiku 5.5 thinks by
default (adaptive, effort medium), and about 7,000 of one summary's 11,010 output
tokens were not visible text. This asks whether a cheaper setting gives an equally
good summary. Arms:

    default       what production sends (no thinking / effort fields)
    effort-low    output_config: {effort: low}
    thinking-off  thinking: {type: disabled}  (Haiku 5.5 accepts it at effort <= high)

The prompt is not restated here. It is CAPTURED from the container's own
`run_summarize` by handing it a recording client, so every arm sends exactly what
production sends plus one field. A restated prompt drifts and makes the arms
incomparable to production (the same rule prompt_ab.py follows).

Arms are interleaved and their order rotates each repeat, because order alone has
swung results here before. Per response it records stop reason, usage, wall time,
content block types, whether the JSON parsed, and two grounding checks against the
report: MITRE IDs and IOC values in the summary that appear nowhere in the report
(invented). It also flags an arm whose field had no visible effect (thinking blocks
in a thinking-off reply), which would mean the route dropped the field.

Runs INSIDE the interpret container (run-summary-ab), so the transport is
production's: same image, same LiteLLM socket, same router base as summary_client.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

CONTAINER_SCRIPT = "/opt/interpret-ghidra.py"
ARMS: dict[str, dict[str, Any]] = {
    "default": {},
    "effort-low": {"output_config": {"effort": "low"}},
    "thinking-off": {"thinking": {"type": "disabled"}},
}
MITRE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def load_module(path: str = CONTAINER_SCRIPT):
    spec = importlib.util.spec_from_file_location("_interpret_for_summary_ab", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Captured(Exception):
    pass


def capture_request(module, report: dict, config: dict) -> dict[str, Any]:
    """The kwargs production's run_summarize passes to messages.create."""
    seen: dict[str, Any] = {}

    def create(**kw):
        seen.update(kw)
        raise _Captured()
    client = SimpleNamespace(messages=SimpleNamespace(create=create))
    try:
        module.run_summarize(client, report, config)
    except _Captured:
        return seen
    raise RuntimeError("run_summarize did not call messages.create (local model? OpenAI leg?)")


def iocs_in(summary: dict) -> list[str]:
    vals = []
    for i in summary.get("iocs") or []:
        v = i.get("value") if isinstance(i, dict) else i
        if isinstance(v, str) and len(v) >= 4:
            vals.append(v)
    return vals


def grade(module, text: str, report_text: str) -> dict[str, Any]:
    summary = module.parse_final_response(text) if text else {}
    parsed = bool(summary) and "parse_note" not in summary and bool(
        str(summary.get("executive_summary") or "").strip())
    body = json.dumps(summary, default=str)
    mitre = sorted(set(MITRE_RE.findall(body)))
    iocs = iocs_in(summary) if parsed else []
    return {
        "parsed": parsed,
        "exec_chars": len(str(summary.get("executive_summary") or "")),
        "fields": sorted(k for k in summary if k != "parse_note"),
        "key_findings": len(summary.get("key_findings") or []),
        "mitre": len(mitre),
        "mitre_not_in_report": [m for m in mitre if m not in report_text],
        "iocs": len(iocs),
        "iocs_not_in_report": [v for v in iocs if v not in report_text],
        "summary": summary,
    }


def build_client(module, api_key: str):
    import anthropic
    kwargs: dict[str, Any] = {"api_key": api_key, "timeout": module.LLM_TIMEOUT_S}
    # summary_client's base: the ROUTER, not the /anthropic passthrough (see
    # interpret-ghidra.py, router_base). run-summary-ab passes it as LITELLM_BASE_URL.
    base = os.environ.get("LITELLM_ROUTER_BASE_URL") or os.environ.get("LITELLM_BASE_URL", "")
    if base:
        kwargs["base_url"] = base
    uds = os.environ.get("LITELLM_UDS", "")
    if uds:
        kwargs["http_client"] = module._uds_client(uds)
    return anthropic.Anthropic(**kwargs)


def run(module, client, reports: dict[str, dict], model: str, arms: list[str],
        repeats: int, max_tokens: int) -> list[dict]:
    rows = []
    config = {**module.DEFAULT_CONFIG, "summary_model": model, "summary_max_output_tokens": max_tokens}
    for rid, report in reports.items():
        req = capture_request(module, report, config)
        report_text = json.dumps(report, default=str)
        for rep in range(repeats):
            order = arms[rep % len(arms):] + arms[:rep % len(arms)]
            for arm in order:
                row: dict[str, Any] = {"report": rid, "arm": arm, "repeat": rep}
                t0 = time.time()
                try:
                    resp = client.messages.create(**req, extra_body=ARMS[arm] or None)
                except Exception as e:   # recorded, never fatal: one failure is a data point
                    row.update(error=f"{type(e).__name__}: {str(e)[:300]}", wall_s=round(time.time() - t0, 1))
                    rows.append(row)
                    print(f"{rid} {arm} r{rep}: ERROR {row['error'][:120]}", flush=True)
                    continue
                blocks = [b.type for b in resp.content]
                text = "".join(b.text for b in resp.content if b.type == "text")
                usage = module.usage_from_response(resp)
                row.update(stop_reason=resp.stop_reason, wall_s=round(time.time() - t0, 1),
                           output_tokens=usage.get("output_tokens"), input_tokens=usage.get("input_tokens"),
                           blocks=blocks, text_chars=len(text),
                           field_ignored=(arm == "thinking-off" and "thinking" in blocks),
                           **grade(module, text, report_text))
                rows.append(row)
                print(f"{rid} {arm:<12} r{rep}: stop={row['stop_reason']} out={row['output_tokens']} "
                      f"text={row['text_chars']} parsed={row['parsed']} {row['wall_s']}s", flush=True)
    return rows


def table(rows: list[dict]) -> list[str]:
    out = [f"{'arm':<13}{'n':>3}{'parsed':>8}{'cut':>5}{'med out tok':>13}{'med text':>10}"
           f"{'med wall s':>12}{'med exec':>10}{'invented MITRE':>16}{'invented IOC':>14}{'field ignored':>15}"]
    for arm in ARMS:
        mine = [r for r in rows if r["arm"] == arm and "error" not in r]
        if not mine:
            continue

        def med(k):
            v = sorted(r[k] for r in mine if r.get(k) is not None)
            return v[len(v) // 2] if v else "-"
        out.append(f"{arm:<13}{len(mine):>3}{sum(r['parsed'] for r in mine):>8}"
                   f"{sum(r['stop_reason'] == 'max_tokens' for r in mine):>5}{med('output_tokens'):>13}"
                   f"{med('text_chars'):>10}{med('wall_s'):>12}{med('exec_chars'):>10}"
                   f"{sum(len(r['mitre_not_in_report']) for r in mine):>16}"
                   f"{sum(len(r['iocs_not_in_report']) for r in mine):>14}"
                   f"{sum(r['field_ignored'] for r in mine):>15}")
    errs = [r for r in rows if "error" in r]
    if errs:
        out.append(f"errors: {len(errs)} ({', '.join(sorted({r['arm'] for r in errs}))})")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--reports", default="/opt/reports", help="dir of <id>.json report files")
    ap.add_argument("--model", default="eval-haiku55")
    ap.add_argument("--arms", default=",".join(ARMS))
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--max-tokens", type=int, default=16384)
    ap.add_argument("--out", default="/opt/out/summary_ab_results.json")
    a = ap.parse_args()
    arms = [x for x in a.arms.split(",") if x]
    unknown = [x for x in arms if x not in ARMS]
    if unknown:
        print(f"ERROR: unknown arm(s) {unknown}; known: {list(ARMS)}", file=sys.stderr)
        return 2
    api_key = os.environ.get("LITELLM_API_KEY", "")
    if not api_key:
        print("ERROR: LITELLM_API_KEY is not set (forward it by NAME, never in argv)", file=sys.stderr)
        return 2
    reports = {p.stem: json.loads(p.read_text()) for p in sorted(Path(a.reports).glob("*.json"))}
    if not reports:
        print(f"ERROR: no report .json files in {a.reports}", file=sys.stderr)
        return 2
    module = load_module()
    rows = run(module, build_client(module, api_key), reports, a.model, arms, a.repeats, a.max_tokens)
    Path(a.out).write_text(json.dumps(rows, indent=2, default=str))
    print("\n".join(table(rows)))
    print(f"results: {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
