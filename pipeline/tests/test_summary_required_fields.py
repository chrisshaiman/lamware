# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""#946: a summary that parses but lacks required fields gets one corrective retry,
and if it is still incomplete it is marked, so llm_failures counts it.

On 2026-12-20 the local model returned one JSON object holding only
executive_summary, with MITRE IDs, IOCs and severity as prose inside it. Behavioural:
the real run_summarize runs against a fake client that answers in order.
"""
import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from lamware_pipeline.llm_result import llm_stage_unparsed

ROOT = Path(__file__).resolve().parents[2]
INTERPRET_SRC = ROOT / "ansible/roles/interpret/files/interpret-ghidra.py"


def _load(name, path):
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
    return _load("_interpret_for_946", INTERPRET_SRC)


ONLY_TEXT = json.dumps({"executive_summary": "A loader... T1055 ... severity: \"critical\""})
COMPLETE = json.dumps({"executive_summary": "A loader.", "severity": "critical", "key_findings": ["x"],
                       "iocs": [{"value": "1.2.3.4", "type": "ip"}], "mitre_techniques": [{"id": "T1055"}],
                       "kill_chain": []})


class FakeClient:
    def __init__(self, replies):
        self.replies, self.prompts = list(replies), []
        self.messages = SimpleNamespace(create=self._create)

    def _create(self, **kw):
        self.prompts.append(kw["messages"][-1]["content"])
        text = self.replies.pop(0)
        return SimpleNamespace(content=[SimpleNamespace(type="text", text=text)], stop_reason="end_turn",
                               usage=SimpleNamespace(input_tokens=100, output_tokens=10,
                                                     cache_creation_input_tokens=0, cache_read_input_tokens=0))


def _run(ig, monkeypatch, replies):
    out = []
    monkeypatch.setattr(ig, "emit", out.append)
    client = FakeClient(replies)
    ig.run_summarize(client, {"family": "x"}, {**ig.DEFAULT_CONFIG, "summary_model": "claude-haiku-5-5"})
    return out[-1], client


def test_missing_fields_are_named(ig):
    assert ig.missing_summary_fields(json.loads(ONLY_TEXT)) == ["severity", "key_findings", "iocs", "mitre_techniques"]
    assert ig.missing_summary_fields(json.loads(COMPLETE)) == []
    assert ig.missing_summary_fields({**json.loads(COMPLETE), "iocs": []}) == []          # empty is valid
    assert ig.missing_summary_fields({**json.loads(COMPLETE), "iocs": "1.2.3.4"}) == ["iocs"]   # wrong type
    assert ig.missing_summary_fields({**json.loads(COMPLETE), "severity": " "}) == ["severity"]


def test_an_incomplete_reply_is_retried_once_and_the_complete_one_kept(ig, monkeypatch):
    ev, client = _run(ig, monkeypatch, [ONLY_TEXT, COMPLETE])
    s = ev["summary"]
    assert len(client.prompts) == 2 and "severity" in client.prompts[1] and "mitre_techniques" in client.prompts[1]
    assert s["severity"] == "critical" and s["iocs"] and "schema_note" not in s
    assert s["retried_for_missing_fields"] == ["severity", "key_findings", "iocs", "mitre_techniques"]
    assert ev["usage"]["input_tokens"] == 200 and ev["usage"]["output_tokens"] == 20      # both calls counted


def test_still_incomplete_after_the_retry_is_marked_and_counts_as_failed(ig, monkeypatch):
    ev, client = _run(ig, monkeypatch, [ONLY_TEXT, ONLY_TEXT])
    s = ev["summary"]
    assert len(client.prompts) == 2
    assert "Required summary fields missing" in s["schema_note"]
    assert llm_stage_unparsed(s)                                   # so llm_failures counts it
    assert ev["usage"]["input_tokens"] == 200


def test_a_complete_reply_is_not_retried(ig, monkeypatch):
    ev, client = _run(ig, monkeypatch, [COMPLETE])
    assert len(client.prompts) == 1 and "schema_note" not in ev["summary"]
    assert "retried_for_missing_fields" not in ev["summary"]
