# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""#938: a model reply that is two (or more) JSON objects back to back is merged,
and a reply that still fails to parse counts as a failed LLM stage.

On 2026-12-14 the local summary model answered `{"executive_summary": "..."}` and
then `{"kill_chain": [...], ..., "severity": "critical"}`. parse_final_response
accepted one object only, so the summary kept raw text and lost its severity,
MITRE techniques and IOCs, and llm_failures reported the run as clean.
"""
import importlib.util
import json
import sys
from pathlib import Path

import pytest
from lamware_pipeline.llm_result import llm_stage_unparsed

ROOT = Path(__file__).resolve().parents[2]
INTERPRET_SRC = ROOT / "ansible/roles/interpret/files/interpret-ghidra.py"
RUN_PIPELINE = ROOT / "ansible/roles/pipeline/files/run-pipeline.py"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.modules.pop(name, None)
    return mod


@pytest.fixture(scope="module")
def ig():
    return _load("_interpret_for_938", INTERPRET_SRC)


FIRST = {"executive_summary": "A heavily obfuscated .NET loader that injects a payload."}
SECOND = {"kill_chain": [{"phase": "Initial Access"}], "mitre_techniques": [{"id": "T1055"}],
          "iocs": [{"type": "sha256", "value": "1f2b22638ddb587f86f508aaffebc0f0eb1acdbcf783b92260e819d2be9cca2e"}],
          "severity": "critical"}


def _two(a, b, sep="\n"):
    return json.dumps(a, indent=2) + sep + json.dumps(b, indent=2)


def test_the_938_reply_parses_whole(ig):
    parsed = ig.parse_final_response(_two(FIRST, SECOND))
    assert "parse_note" not in parsed
    assert parsed["severity"] == "critical"
    assert parsed["mitre_techniques"] == [{"id": "T1055"}]
    assert parsed["iocs"][0]["value"].startswith("1f2b2263")
    assert parsed["executive_summary"].startswith("A heavily obfuscated")


def test_three_objects_merge_too(ig):
    text = _two(FIRST, {"severity": "high"}) + "\n" + json.dumps({"iocs": []})
    parsed = ig.parse_final_response(text)
    assert "parse_note" not in parsed and parsed["severity"] == "high" and parsed["iocs"] == []


def test_preamble_before_the_objects_is_tolerated(ig):
    parsed = ig.parse_final_response("Here is my analysis:\n" + _two(FIRST, SECOND))
    assert "parse_note" not in parsed and parsed["severity"] == "critical"


def test_a_repeated_key_is_not_a_merge_it_is_marked_unparsed(ig):
    """Which of two summaries is the answer would be a guess: keep the first, mark the
    reply (the stage counts as failed), and keep the raw text for a human."""
    text = _two(FIRST, {"executive_summary": "a second, different summary"})
    parsed = ig.parse_final_response(text)
    assert parsed.get("parse_note") and parsed["narrative"] == text
    assert parsed["executive_summary"] == FIRST["executive_summary"]


def test_closing_prose_after_consecutive_objects_still_merges(ig):
    parsed = ig.parse_final_response(_two(FIRST, SECOND) + "\nThat concludes my analysis.")
    assert "parse_note" not in parsed and parsed["severity"] == "critical"


def test_nothing_parseable_still_falls_back_to_raw_text(ig):
    text = "I could not complete the analysis: {incomplete"
    parsed = ig.parse_final_response(text)
    assert parsed.get("parse_note") and parsed["narrative"] == text


@pytest.mark.parametrize("tail", [json.dumps([1, 2, 3]), '{"severity": ', '{"kill_chain": [{"phase": "Init'])
def test_a_cut_off_tail_keeps_the_first_object_and_is_marked_unparsed(ig, tail):
    """#940: first `{` to last `}` found the first object whole when what followed had no
    closing brace of its own, and returned it as if complete. The parsed fields are
    kept, and the reply is marked, so the stage counts as failed (llm_failures)."""
    parsed = ig.parse_final_response(json.dumps(FIRST) + "\n" + tail)
    assert parsed["executive_summary"] == FIRST["executive_summary"]
    assert "cut off" in parsed.get("parse_note", "")


@pytest.mark.parametrize("tail", ["", "\n", "\nLet me know if you need more detail.",
                                  "\nNote: the {placeholder} above is literal."])
def test_whitespace_or_closing_prose_after_the_json_is_fine(ig, tail):
    parsed = ig.parse_final_response(json.dumps({**FIRST, **SECOND}) + tail)
    assert "parse_note" not in parsed and parsed["severity"] == "critical"


def test_a_single_object_is_unchanged(ig):
    parsed = ig.parse_final_response(json.dumps({**FIRST, **SECOND}))
    assert "parse_note" not in parsed and parsed["severity"] == "critical"


# --- a reply that still does not parse is a failed stage ---------------------------

@pytest.mark.parametrize("section, want", [
    ({"parse_note": "Failed to parse"}, "Failed to parse"),
    ({"analysis": {"parse_note": "local synthesis failed"}}, "local synthesis failed"),
    ({"analysis": {"capabilities": []}}, None),
    ({}, None), (None, None), ("x", None),
])
def test_llm_stage_unparsed_reads_both_levels(section, want):
    assert llm_stage_unparsed(section) == want


@pytest.fixture
def rp(monkeypatch):
    monkeypatch.setenv("LAMWARE_PIPELINE_CONFIG", str(Path(__file__).resolve().parent / "fixtures" / "config.json"))
    return _load("_run_pipeline_for_938", RUN_PIPELINE)


def test_an_unparsed_summary_or_interpretation_is_a_failed_stage(rp):
    report = {
        "executive_summary": {"executive_summary": "raw text kept", "narrative": "{...}{...}",
                              "parse_note": "Failed to parse structured JSON"},
        "llm_interpretation": {"enabled": True, "analysis": {"narrative": "x", "parse_note": "Failed"}},
    }
    assert rp.llm_failures(report) == ["llm_interpretation", "executive_summary"] or \
        sorted(rp.llm_failures(report)) == ["executive_summary", "llm_interpretation"]
    clean = {"executive_summary": {"executive_summary": "ok", "severity": "high"},
             "llm_interpretation": {"enabled": True, "analysis": {"capabilities": []}}}
    assert rp.llm_failures(clean) == []
