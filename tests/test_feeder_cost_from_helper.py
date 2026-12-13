# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""The auto-feeder's daily budget gets each run's usage from the submit helper.

The feeder read the newest report.json itself, through the lamware group, which
it has left (ADR-031 phase 3); "newest" could also have been another run's. The
helper, running as pipeline, finds the report whose `sample` is its own private
copy and prints one JSON result line; run-pipeline's output goes to stderr.

Behavioural: the REAL rendered helper runs a fake run-pipeline that writes a report
(and a decoy from another run), and the feeder's REAL parse_result/estimate_cost
are taken out of the rendered template with ast.
"""
import ast
import json
import math
import subprocess
import sys
from pathlib import Path

import jinja2
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ROLE = ROOT / "ansible/roles/auto-feeder"

USAGE = {"input_tokens": 100_000, "output_tokens": 10_000,
         "cache_creation_input_tokens": 2_000, "cache_read_input_tokens": 50_000}
SUMMARY = {"input_tokens": 20_000, "output_tokens": 4_000}
LLM_COST = {"source": "litellm", "usd": 0.017831, "calls": 8, "resolved": 8,
            "unresolved_call_ids": [], "stages_without_call_ids": [], "complete": True}


def _helper(tmp: Path, *, rc=0, write_report=True, decoy=True):
    reports = tmp / "reports"
    reports.mkdir()
    fake = tmp / "run-pipeline"
    fake.write_text(f'''#!/usr/bin/env python3
import json, os, sys, time
print("pipeline chatter on stdout")
if {write_report!r}:
    d = os.path.join({str(reports)!r}, "abc123")
    os.makedirs(d)
    json.dump({{"task_id": "abc123", "sample": sys.argv[1],
               "llm_interpretation": {{"usage": {json.dumps(USAGE)}}},
               "executive_summary": {{"usage": {json.dumps(SUMMARY)}}},
               "llm_cost": {json.dumps(LLM_COST).replace("true", "True")}}}, open(os.path.join(d, "report.json"), "w"))
if {decoy!r}:
    time.sleep(0.05)   # newer than ours: "newest report" would pick it
    d = os.path.join({str(reports)!r}, "zzz999")
    os.makedirs(d)
    json.dump({{"task_id": "zzz999", "sample": "/elsewhere/other.exe",
               "llm_interpretation": {{"usage": {{"input_tokens": 9999999}}}}}}, open(os.path.join(d, "report.json"), "w"))
sys.exit({rc})
''')
    fake.chmod(0o755)
    src = jinja2.Environment().from_string((ROLE / "templates/lamware-feeder-submit.j2").read_text()).render(
        ansible_managed="test", sample_feeder_pipeline_cmd=str(fake),
        auto_feeder_max_sample_size_bytes=1000, pipeline_reports_dir=str(reports))
    w = tmp / "lamware-feeder-submit"
    w.write_text(src)
    return subprocess.run([sys.executable, "-I", str(w), "--filename", "s.exe"], input=b"MZ",
                          capture_output=True, timeout=30)


def test_the_result_line_is_this_runs_report_not_the_newest(tmp_path):
    r = _helper(tmp_path)
    assert r.returncode == 0, r.stderr
    lines = r.stdout.decode().splitlines()
    assert len(lines) == 1, f"stdout must carry only the result line: {lines}"
    res = json.loads(lines[0])
    assert res["report"] == "abc123"
    assert res["interpretation_usage"] == USAGE and res["summary_usage"] == SUMMARY
    # only the fields the budget needs from llm_cost, not the call-id lists
    assert res["llm_cost"] == {k: LLM_COST[k] for k in ("source", "usd", "calls", "resolved", "complete")}
    assert b"pipeline chatter on stdout" in r.stderr     # run-pipeline's output still reaches the journal


def test_no_report_or_a_failed_run_gives_a_null_result(tmp_path):
    r = _helper(tmp_path, write_report=False)
    assert json.loads(r.stdout.decode().splitlines()[-1]) == {"report": None}
    other = tmp_path / "b"
    other.mkdir()
    r = _helper(other, rc=3)
    assert r.returncode == 3 and json.loads(r.stdout.decode().splitlines()[-1]) == {"report": None}


# --- the feeder's side ------------------------------------------------------------

def _rendered_feeder() -> str:
    ctx = {}
    for role in ("auto-feeder", "sample-feeder", "pipeline"):
        ctx.update(yaml.safe_load((ROOT / "ansible/roles" / role / "defaults/main.yml").read_text()) or {})
    env = jinja2.Environment(undefined=jinja2.ChainableUndefined)  # noqa: S701 - Python, not HTML
    env.filters["to_json"] = lambda v: json.dumps(None if isinstance(v, jinja2.Undefined) else v)
    env.filters["mandatory"] = lambda v: v
    return env.from_string((ROLE / "templates/auto-feeder.py.j2").read_text()).render(**ctx)


def _feeder() -> dict:
    tree = ast.parse(_rendered_feeder())
    body = [n for n in tree.body
            if (isinstance(n, ast.FunctionDef) and n.name in ("parse_result", "recorded_cost", "estimate_cost"))
            or (isinstance(n, ast.Assign) and {getattr(t, "id", "") for t in n.targets} == {"RECORDED_COST_LIMIT"})]
    assert len(body) == 4
    ns = {"json": json, "math": math}
    exec(compile(ast.Module(body=body, type_ignores=[]), "auto-feeder", "exec"), ns)  # noqa: S102
    return ns


F = _feeder()


def _old_arithmetic(u, s):
    """The budget arithmetic as it was, on a report (unchanged by this move)."""
    cost = u["input_tokens"] * 3 / 1e6 + u["output_tokens"] * 15 / 1e6
    cost += u["cache_creation_input_tokens"] * 3.75 / 1e6 + u["cache_read_input_tokens"] * 0.30 / 1e6
    cost += s["input_tokens"] * 0.25 / 1e6 + s["output_tokens"] * 1.25 / 1e6
    return cost


def _res(llm_cost):
    return {"report": "abc123", "interpretation_usage": USAGE, "summary_usage": SUMMARY, "llm_cost": llm_cost}


def test_a_complete_litellm_record_is_what_the_budget_counts():
    """#934: a Haiku run counted $0.33 by the flat estimate against $0.018 recorded."""
    assert F["estimate_cost"](_res(LLM_COST)) == pytest.approx(0.017831)
    assert F["estimate_cost"](_res({**LLM_COST, "usd": 0})) == 0.0          # a local run costs nothing


@pytest.mark.parametrize("bad", [
    None, "x", {}, {**LLM_COST, "complete": False}, {**LLM_COST, "source": "rate-table"},
    {**LLM_COST, "usd": -1}, {**LLM_COST, "usd": float("nan")}, {**LLM_COST, "usd": float("inf")},
    {**LLM_COST, "usd": True}, {**LLM_COST, "usd": "0.01"}, {**LLM_COST, "usd": 10_000},
    {**LLM_COST, "complete": "true"},
])
def test_a_doubtful_record_falls_back_to_the_estimate(bad):
    """Under-counting is the dangerous direction for a cap: never trust a doubtful record."""
    assert F["estimate_cost"](_res(bad)) == pytest.approx(_old_arithmetic(USAGE, SUMMARY))


def test_the_budget_arithmetic_is_unchanged(tmp_path):
    res = F["parse_result"](b"noise\n" + json.dumps({"report": "abc123", "interpretation_usage": USAGE,
                                                       "summary_usage": SUMMARY}).encode() + b"\n")
    assert F["estimate_cost"](res) == pytest.approx(_old_arithmetic(USAGE, SUMMARY))


@pytest.mark.parametrize("stdout", [b"", b"not json\n", b'{"report": null}\n', b"[1,2]\n", None])
def test_no_usable_result_counts_the_conservative_default(stdout):
    assert F["estimate_cost"](F["parse_result"](stdout)) == 0.50


def test_the_feeder_no_longer_reads_the_reports_tree():
    tree = ast.parse(_rendered_feeder())
    literals = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    assert not [v for v in literals if v.startswith("/opt/pipeline/reports")]
