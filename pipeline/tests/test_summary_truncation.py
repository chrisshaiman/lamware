# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""A summary cut off at max_tokens says so (#908).

Every Haiku summary since 2026-10-15 used exactly the shared 4096-token cap and
was cut off mid-JSON (5 of 5); `llm_failures` saw none of it, because nothing
carried the stop reason. The container's REAL `run_summarize` and
`summarize_via_openai_leg` run here against fake clients: the summary has its own
cap, a cut-off reply carries `stop_reason: max_tokens` and an error, and a whole
one does not.
"""
import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "ansible/roles/interpret/files/interpret-ghidra.py"
WHOLE = json.dumps({"executive_summary": "QuasarRAT loader.", "key_findings": ["c2"]})
CUT = WHOLE[:25]   # what a reply stopped at max_tokens looks like: JSON that never closes


@pytest.fixture(scope="module")
def ig():
    name = "_ig_summary_truncation"
    try:
        spec = importlib.util.spec_from_file_location(name, SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
    except ImportError as e:   # container-only deps
        pytest.skip(f"interpret-ghidra.py needs container deps: {e}")
    yield mod
    sys.modules.pop(name, None)


class FakeAnthropic:
    def __init__(self, text: str, stop: str, out_tokens: int):
        self.calls = []
        self._r = SimpleNamespace(
            content=[SimpleNamespace(type="thinking", thinking="..."), SimpleNamespace(type="text", text=text)],
            stop_reason=stop,
            usage=SimpleNamespace(input_tokens=5538, output_tokens=out_tokens))
        self.messages = SimpleNamespace(create=self._create)

    def _create(self, **kw):
        self.calls.append(kw)
        return self._r


def _summarize(ig, monkeypatch, client, config=None) -> dict:
    out = []
    monkeypatch.setattr(ig, "emit", out.append)
    cfg = {**ig.DEFAULT_CONFIG, "summary_model": "eval-haiku55", **(config or {})}
    ig.run_summarize(client, {"family": "QuasarRAT"}, cfg)
    (msg,) = out
    return msg


def test_the_summary_has_its_own_cap_not_the_agentic_one(ig, monkeypatch):
    c = FakeAnthropic(WHOLE, "end_turn", 9000)
    _summarize(ig, monkeypatch, c)
    assert c.calls[0]["max_tokens"] == ig.DEFAULT_CONFIG["summary_max_output_tokens"] == 16384
    assert ig.DEFAULT_CONFIG["max_output_tokens"] == 4096        # the agentic cap is untouched
    c = FakeAnthropic(WHOLE, "end_turn", 9000)
    _summarize(ig, monkeypatch, c, {"summary_max_output_tokens": 20000})
    assert c.calls[0]["max_tokens"] == 20000


def test_a_cut_off_summary_carries_the_stop_reason_and_an_error(ig, monkeypatch):
    msg = _summarize(ig, monkeypatch, FakeAnthropic(CUT, "max_tokens", 16384))
    s = msg["summary"]
    assert s["stop_reason"] == "max_tokens"
    assert "cut off at max_tokens (16384 output tokens of 16384)" in s["error"]


def test_a_whole_summary_has_no_error(ig, monkeypatch):
    s = _summarize(ig, monkeypatch, FakeAnthropic(WHOLE, "end_turn", 9000))["summary"]
    assert s["stop_reason"] == "end_turn" and "error" not in s
    assert s["executive_summary"] == "QuasarRAT loader."


class FakeHttp:
    def __init__(self, finish: str):
        self.finish = finish

    def post(self, url, json=None, headers=None, timeout=None):  # noqa: A002 - httpx's name
        data = {"choices": [{"message": {"content": WHOLE}, "finish_reason": self.finish}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 20}}
        return SimpleNamespace(raise_for_status=lambda: None, json=lambda: data)


@pytest.mark.parametrize("finish, stop", [("length", "max_tokens"), ("stop", "end_turn"), ("", "")])
def test_the_openai_leg_reports_its_stop_reason_in_anthropic_terms(ig, finish, stop):
    text, usage, got = ig.summarize_via_openai_leg(
        FakeHttp(finish), "http://litellm", "k", "local-qwen", "sys", "prompt", 100)
    assert (text, got) == (WHOLE, stop)
    assert usage["output_tokens"] == 20


def test_a_failed_ids_run_reaches_the_summary_as_a_failure(ig, monkeypatch):
    """With no alerts and no Zeek summary the section was skipped entirely, so a
    broken Suricata and a quiet sample looked the same to the summary."""
    monkeypatch.setattr(ig, "emit", lambda _m: None)
    c = FakeAnthropic(WHOLE, "end_turn", 9000)
    cfg = {**ig.DEFAULT_CONFIG, "summary_model": "eval-haiku55"}
    ids = {"alerts": [], "summary": {}, "error": "loaded only 0 rules"}
    ig.run_summarize(c, {"pcap_analysis": {"suricata": ids}}, cfg)
    assert "IDS detection did NOT work on this run: loaded only 0 rules" in str(c.calls[0])
