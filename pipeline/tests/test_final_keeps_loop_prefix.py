# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""Every cloud call that continues the agentic loop's conversation keeps its prefix.

Thinking blocks are bound to the conversation prefix, tools included. The two
cloud finals (tool budget spent; forced to conclude) dropped the tools block, so
Anthropic refused every earlier thinking block (400, "bound to a different
conversation"), and LiteLLM retried after stripping all of them and answered 200:
the final synthesis ran without the model's reasoning in every cloud run that
reached its budget (2026-12-20, one 400 per Haiku run, named by anthropic-wif's
upstream_error log).

Structural, parsed with ast: no test harness runs the container's loop against a
model, and the property is in the request shape. The behavioural check is the
host: a cloud run that reaches its budget logs no upstream_error.
"""
import ast
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "ansible/roles/interpret/files/interpret-ghidra.py"
TREE = ast.parse(SRC.read_text())


def _kw(call: ast.Call) -> dict[str, str]:
    return {k.arg: ast.unparse(k.value) for k in call.keywords if k.arg}


def _func(name: str) -> ast.FunctionDef:
    return next(n for n in ast.walk(TREE) if isinstance(n, ast.FunctionDef) and n.name == name)


LOCAL_ONLY = {id(n) for n in ast.walk(_func("local_synthesize"))}     # llama.cpp: no thinking signatures
RECOVERY = {id(n) for n in ast.walk(_func("cloud_synthesize"))}       # its own tool; checked separately
MODEL_CALLS = ("create_message", "create_message_streaming", "create_message_until_repetition",
               "client.messages.create")


def _model_calls(root: ast.AST = TREE, skip: frozenset[int] = frozenset()) -> list[tuple[int, dict[str, str]]]:
    """Cloud model calls under root that send the loop's system prompt (continue its conversation)."""
    out = []
    for node in ast.walk(root):
        if isinstance(node, ast.Call) and id(node) not in LOCAL_ONLY and id(node) not in skip \
                and ast.unparse(node.func) in MODEL_CALLS:
            kw = _kw(node)
            if kw.get("system") == "loop_system":
                out.append((node.lineno, kw))
    return out


def _loop_calls() -> list[tuple[int, dict[str, str]]]:
    return _model_calls(skip=frozenset(RECOVERY))


def test_the_loops_calls_are_found():
    """Guards the guard: the cloud loop's turn and its two finals (phase 2a's
    conclusion is local_synthesize's, llama.cpp only). A new call that continues
    the conversation must be added here knowingly."""
    calls = _loop_calls()
    assert len(calls) == 3, calls
    assert sum(kw.get("tool_choice") == "FINAL_TOOL_CHOICE" for _, kw in calls) == 2


def test_every_call_continuing_the_loop_sends_the_loops_tools():
    bad = [(line, kw.get("tools")) for line, kw in _loop_calls() if kw.get("tools") != "loop_tools"]
    assert not bad, f"a call with the loop's system but other tools breaks thinking binding: {bad}"


def test_the_finals_disable_tools_without_forcing_one():
    finals = [kw for _, kw in _loop_calls() if kw.get("tool_choice") == "FINAL_TOOL_CHOICE"]
    assert len(finals) == 2, finals
    spec = importlib.util.spec_from_file_location("_ig_final_prefix", SRC)
    ig = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ig)
    assert ig.FINAL_TOOL_CHOICE == {"type": "none"}, "tool/any are forced, and refused by Opus 5.5 and Mythos"


def test_the_recovery_call_with_its_own_tool_sends_no_thinking_blocks():
    """cloud_synthesize needs submit_analysis, so it cannot keep the loop's tools: it
    must drop the thinking blocks itself, before either of its calls."""
    fn = _func("cloud_synthesize")
    calls = _model_calls(fn)
    assert len(calls) == 2 and all(kw.get("tools") == "tools" for _, kw in calls), calls
    strip = [n for n in ast.walk(fn) if isinstance(n, ast.Assign) and ast.unparse(n.value) == "without_thinking(msgs)"]
    assert strip and all(strip[0].lineno < line for line, _ in calls)


def test_without_thinking_removes_only_thinking_blocks():
    spec = importlib.util.spec_from_file_location("_ig_final_prefix2", SRC)
    ig = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ig)
    msgs = [{"role": "user", "content": "x"},
            {"role": "assistant", "content": [{"type": "thinking", "thinking": "t", "signature": "s"},
                                              {"type": "redacted_thinking", "data": "d"},
                                              {"type": "text", "text": "a"},
                                              {"type": "tool_use", "id": "t1", "name": "n", "input": {}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "r"}]}]
    out = ig.without_thinking(msgs)
    assert [b["type"] for b in out[1]["content"]] == ["text", "tool_use"]
    assert out[0] == msgs[0] and out[2] == msgs[2] and len(msgs[1]["content"]) == 4, "input untouched"
