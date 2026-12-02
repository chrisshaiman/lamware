# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""One rule for a failed LLM stage, at both levels (#821, #590).

db_ingest's `interpret_completed` read only `llm_interpretation.error`, so an
interpretation whose single model call failed (error at `analysis.error`) was
stored as completed. The shared `llm_stage_error` is checked here, db_ingest's
flag is run through the real ingest, and score_report.py, which keeps its own
copy as a standalone script, must reach the same verdict on every shape.
"""
import copy
import importlib.util
import sys
from pathlib import Path

import pytest
from lamware_pipeline.llm_result import llm_stage_error

FILES = Path(__file__).resolve().parents[2] / "ansible/roles/pipeline/files"

SHAPES = {   # name -> (llm_interpretation section, failed?)
    "clean": ({"enabled": True, "analysis": {"narrative": "x"}}, False),
    "top-level error (agentic)": ({"enabled": True, "error": "litellm 500"}, True),
    "nested error (single-shot, #821)": ({"enabled": True, "analysis": {"error": "404 model"}}, True),
    "both": ({"enabled": True, "error": "a", "analysis": {"error": "b"}}, True),
    "empty error string": ({"enabled": True, "error": "", "analysis": {"narrative": "x"}}, False),
    "analysis not a dict": ({"enabled": True, "analysis": "oops"}, False),
}


@pytest.mark.parametrize("name", SHAPES)
def test_the_shared_rule(name):
    section, failed = SHAPES[name]
    assert (llm_stage_error(section) is not None) == failed
    assert llm_stage_error(None) is None and llm_stage_error("x") is None


@pytest.fixture(scope="module")
def score_report():
    spec = importlib.util.spec_from_file_location("_score_report_test", FILES / "score_report.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_score_report_test"] = mod
    spec.loader.exec_module(mod)
    yield mod
    sys.modules.pop("_score_report_test", None)


@pytest.mark.parametrize("name", SHAPES)
def test_score_report_agrees_with_the_shared_rule(score_report, name):
    section, failed = SHAPES[name]
    report = {"cape": {"status": "reported", "malscore": 5},
              "ghidra": {"triggered": True, "analyzed_files": [{}]}, "llm_interpretation": section}
    verdict, why = score_report.score(report)
    assert (verdict == "SUSPECT" and "interpret error" in why) == failed, (verdict, why)


@pytest.mark.parametrize("name", SHAPES)
def test_db_ingest_interpret_completed_uses_both_levels(name):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import test_db_ingest_malformed_reports as t  # the ingest harness, reused
    section, failed = SHAPES[name]
    report = copy.deepcopy(t.BASE_REPORT)
    report["llm_interpretation"] = section
    run = t.run_ingest(report)
    assert isinstance(run.result, int), run.out
    stored = [p for txt, p in run.calls if "interpret_completed" in txt]
    assert stored, "interpret_completed was never written"
    text, params = next((txt, p) for txt, p in run.calls if "interpret_completed" in txt)
    cols = t._columns(text)
    assert params[cols.index("interpret_completed")] is (not failed)
