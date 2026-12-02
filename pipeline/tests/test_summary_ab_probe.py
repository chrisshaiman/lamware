# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""summary_ab.py sends production's summary request plus one field per arm.

The REAL probe runs against the REAL container module (interpret-ghidra.py) with a
fake client: the captured request is what run_summarize builds, each arm adds only
its own field, arm order rotates per repeat, invented MITRE IDs and IOCs are
counted, and a thinking-off reply that still thinks is flagged as an ignored field.
"""
import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

FILES = Path(__file__).resolve().parents[2] / "ansible/roles/interpret/files"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    except ImportError as e:   # container-only deps
        pytest.skip(f"needs container deps: {e}")
    return mod


@pytest.fixture(scope="module")
def ig():
    yield _load("_ig_summary_ab", FILES / "interpret-ghidra.py")
    sys.modules.pop("_ig_summary_ab", None)


@pytest.fixture(scope="module")
def ab():
    yield _load("_summary_ab", FILES / "summary_ab.py")
    sys.modules.pop("_summary_ab", None)


REPORT = {"family": "QuasarRAT", "mitre_mapping": [{"technique_id": "T1055"}],
          "extracted_iocs": [{"type": "domain", "value": "evil.example"}]}
REPLY = json.dumps({"executive_summary": "Loader.", "key_findings": ["a", "b"],
                    "mitre_techniques": ["T1055", "T9999"],
                    "iocs": [{"value": "evil.example"}, {"value": "made.up.example"}]})


class Fake:
    def __init__(self, think_anyway=False):
        self.calls = []
        self.think_anyway = think_anyway
        self.messages = SimpleNamespace(create=self.create)

    def create(self, **kw):
        self.calls.append(kw)
        thinking = kw.get("extra_body") is None or self.think_anyway
        blocks = ([SimpleNamespace(type="thinking", thinking="...")] if thinking else []) + \
                 [SimpleNamespace(type="text", text=REPLY)]
        return SimpleNamespace(content=blocks, stop_reason="end_turn",
                               usage=SimpleNamespace(input_tokens=100, output_tokens=900))


def test_each_arm_is_production_plus_one_field(ig, ab):
    fake = Fake()
    rows = ab.run(ig, fake, {"r1": REPORT}, "eval-haiku55", list(ab.ARMS), 2, 16384)
    base = ab.capture_request(ig, REPORT, {**ig.DEFAULT_CONFIG, "summary_model": "eval-haiku55",
                                           "summary_max_output_tokens": 16384})
    assert base["model"] == "eval-haiku55" and base["max_tokens"] == 16384 and base["system"]
    for kw in fake.calls:
        extra = kw.pop("extra_body")
        assert kw == base, "an arm changed something besides its own field"
        assert extra in (None, {"output_config": {"effort": "low"}}, {"thinking": {"type": "disabled"}})
    assert [r["arm"] for r in rows[:3]] != [r["arm"] for r in rows[3:]], "order did not rotate"


def test_grading_counts_invented_mitre_and_iocs(ig, ab):
    rows = ab.run(ig, Fake(), {"r1": REPORT}, "eval-haiku55", ["default"], 1, 16384)
    r = rows[0]
    assert r["parsed"] and r["exec_chars"] == len("Loader.") and r["key_findings"] == 2
    assert r["mitre_not_in_report"] == ["T9999"]
    assert r["iocs_not_in_report"] == ["made.up.example"]


def test_a_thinking_off_reply_that_still_thinks_is_flagged(ig, ab):
    rows = ab.run(ig, Fake(think_anyway=True), {"r1": REPORT}, "eval-haiku55", ["thinking-off"], 1, 16384)
    assert rows[0]["field_ignored"] is True
    assert "field ignored" in ab.table(rows)[0]
