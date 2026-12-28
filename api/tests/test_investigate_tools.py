# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0

"""Tests for investigation agent tool definitions and implementations.

Tools that touch a DB or subprocess are not tested here — those require a live
deployment. This file covers pure-Python logic: _pin_finding, _cape_task_id,
_get_api_traces, _get_pcap_summary, and TOOL_DEFINITIONS structural sanity.

Loading strategy: stub out the heavy imports (sqlalchemy, sqlmodel, app.config)
via sys.modules before exec'ing tools.py, so we don't need the full FastAPI
stack or a DB connection.
"""

import json
import os
import sys
import types
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from tests._module_stubs import restore, snapshot

# ---------------------------------------------------------------------------
# Stub external dependencies before loading tools.py
# ---------------------------------------------------------------------------

# Restored once tools.py has been exec'd — a leaked stub is visible to every test
# module pytest collects afterwards. See _module_stubs.py.
_STUBBED_NAMES = ("sqlalchemy", "sqlmodel", "app", "app.config")
_SAVED_MODULES = snapshot(_STUBBED_NAMES)

# sqlalchemy stub — force-assigned so this file's exec always sees it,
# regardless of collection order.
_sa = types.ModuleType("sqlalchemy")
_sa.text = MagicMock()  # type: ignore[attr-defined]
sys.modules["sqlalchemy"] = _sa

# sqlmodel stub — force-assigned.  Includes col/select so that if the router
# test collects after this file the router's setdefault still provides those
# attributes; but the router test also force-assigns its own richer stub, so
# the order doesn't matter.
_sm = types.ModuleType("sqlmodel")
_sm.Session = MagicMock()  # type: ignore[attr-defined]
_sm.col = MagicMock()  # type: ignore[attr-defined]
_sm.select = MagicMock()  # type: ignore[attr-defined]
sys.modules["sqlmodel"] = _sm

# app.config stub — provide a settings object with the fields tools.py reads.
# All numeric/string attributes that any exec'd module compares against are
# set to concrete values so that whichever stub wins a later setdefault the
# comparison still works.
_cfg_pkg = types.ModuleType("app")
_cfg_mod = types.ModuleType("app.config")

_settings = MagicMock()
_settings.sandbox_cmd = "/usr/local/bin/run-sandbox"
_settings.ghidra_cmd = "/usr/local/bin/run-ghidra"
_settings.sandbox_timeout_seconds = 30
_settings.sandbox_memory_mb = 256
_settings.sandbox_max_script_bytes = 10240
_settings.litellm_url = "http://127.0.0.1:4000"
_settings.litellm_key = "sk-test"
_settings.litellm_investigate_key = "sk-test"
_settings.investigation_max_tool_calls_per_turn = 10
_settings.investigation_max_turns = 50
_settings.investigation_cost_alert_usd = 2.0
_cfg_mod.settings = _settings  # type: ignore[attr-defined]
sys.modules.setdefault("app", _cfg_pkg)
sys.modules["app.config"] = _cfg_mod

# The relative import in tools.py is `from ..config import settings`.
# exec'ing the file in a flat namespace won't resolve relative imports, so we
# patch the resolved names that the import machinery would inject.
_TOOLS_SRC = (
    Path(__file__).resolve().parent.parent / "app" / "investigate" / "tools.py"
)
_source = _TOOLS_SRC.read_text(encoding="utf-8")

# Load the pure validator (no stubs needed) and inject it so tools.py's
# `from .tool_validators import validate_tool_args` resolves during exec.
_TV_SRC = (
    Path(__file__).resolve().parent.parent / "app" / "investigate" / "tool_validators.py"
)
_tv_ns: dict = {}
exec(_TV_SRC.read_text(encoding="utf-8"), _tv_ns)  # noqa: S102

# Replace the relative import with direct references to our stubs so the
# exec'd code can find `settings`, `text`, and `Session`.
_source_patched = _source.replace(
    "from sqlalchemy import text",
    "text = __builtins__['__import__']('sqlalchemy').text",
).replace(
    "from sqlmodel import Session",
    "Session = __builtins__['__import__']('sqlmodel').Session",
).replace(
    "from ..config import settings",
    "from app.config import settings",
).replace(
    "from .tool_validators import validate_tool_args",
    "validate_tool_args = _INJECTED_validate_tool_args",
)

_ns: dict = {}
_ns["_INJECTED_validate_tool_args"] = _tv_ns["validate_tool_args"]
exec(_source_patched, _ns)  # noqa: S102

# Pull out the symbols we want to test
TOOL_DEFINITIONS = _ns["TOOL_DEFINITIONS"]
_pin_finding = _ns["_pin_finding"]
_cape_task_id = _ns["_cape_task_id"]
_get_api_traces = _ns["_get_api_traces"]
_get_pcap_summary = _ns["_get_pcap_summary"]
execute_tool = _ns["execute_tool"]
_get_cape_payloads = _ns["_get_cape_payloads"]
_read_payload = _ns["_read_payload"]
_GHIDRA_TOOLS = _ns["_GHIDRA_TOOLS"]
GHIDRA_ARG_VALIDATORS = _tv_ns["GHIDRA_ARG_VALIDATORS"]
_ns_ghidra_tool_orig = _ns["_ghidra_tool"]

restore(_SAVED_MODULES)


# ---------------------------------------------------------------------------
# TOOL_DEFINITIONS sanity
# ---------------------------------------------------------------------------


def test_tool_schema_shape():
    """Every tool must have name, description, and input_schema."""
    for tool in TOOL_DEFINITIONS:
        assert "name" in tool, f"Tool missing 'name': {tool}"
        assert "description" in tool, f"Tool {tool['name']} missing 'description'"
        assert "input_schema" in tool, f"Tool {tool['name']} missing 'input_schema'"
        schema = tool["input_schema"]
        assert schema.get("type") == "object", (
            f"Tool {tool['name']} input_schema must be type=object"
        )


def test_tool_names_unique():
    names = [t["name"] for t in TOOL_DEFINITIONS]
    assert len(names) == len(set(names)), (
        f"Duplicate tool names: {[n for n in names if names.count(n) > 1]}"
    )


def test_all_expected_tools_present():
    names = {t["name"] for t in TOOL_DEFINITIONS}
    expected = {
        "search_iocs", "search_techniques", "search_analyses",
        "get_network_events", "get_signatures", "get_capabilities",
        "get_iocs", "get_sample_lineage",
        "decompile_function", "get_xrefs_to", "get_xrefs_from",
        "get_strings_at", "list_functions", "get_data_at",
        "get_cape_payloads", "read_payload",
        "get_pcap_summary", "get_api_traces",
        "run_python", "pin_finding",
    }
    assert names == expected, (
        f"Missing: {expected - names}; Extra: {names - expected}"
    )
    # Count is derived from the canonical set — no separate magic number to maintain
    assert len(TOOL_DEFINITIONS) == len(expected)


# ---------------------------------------------------------------------------
# _pin_finding tests
# ---------------------------------------------------------------------------


def test_pin_finding_valid_ioc():
    result = _pin_finding({
        "type": "ioc",
        "value": "192.168.1.100",
        "ioc_type": "ipv4-addr",
        "context": "C2 beacon destination observed in network_events",
    })
    assert result["status"] == "proposed"
    assert result["awaiting_confirmation"] is True
    assert result["type"] == "ioc"
    assert result["value"] == "192.168.1.100"
    assert result["ioc_type"] == "ipv4-addr"


def test_pin_finding_ioc_missing_ioc_type():
    result = _pin_finding({
        "type": "ioc",
        "value": "evil.example.com",
        "context": "DNS query during detonation",
    })
    assert "error" in result
    assert "ioc_type" in result["error"]


def test_pin_finding_invalid_type():
    result = _pin_finding({
        "type": "unknown_type",
        "value": "something",
        "context": "test",
    })
    assert "error" in result
    assert "unknown_type" in result["error"]


def test_pin_finding_valid_note():
    result = _pin_finding({
        "type": "note",
        "value": "RC4 key appears to be derived from mutex name",
        "context": "Observed pattern in decompile_function output for sub_401000",
    })
    assert result["status"] == "proposed"
    assert result["type"] == "note"
    assert result.get("ioc_type") is None


def test_pin_finding_valid_technique():
    result = _pin_finding({
        "type": "technique",
        "value": "T1055.003",
        "context": "Thread execution hijacking observed via CreateRemoteThread call",
    })
    assert result["status"] == "proposed"
    assert result["type"] == "technique"
    assert result["value"] == "T1055.003"


# ---------------------------------------------------------------------------
# _cape_task_id tests
# ---------------------------------------------------------------------------


def test_cape_task_id_ignores_id_which_the_pipeline_never_writes():
    # report["cape"] carries task_id. `id` is CAPE's own task-record key, which
    # the pipeline never copies into its report (#409); reading it was dead.
    assert _cape_task_id({"cape": {"id": 42, "status": "reported"}}) is None
    assert _cape_task_id({"cape": {"id": 42, "task_id": 99}}) == "99"


def test_cape_task_id_from_task_id_key():
    report = {"cape": {"task_id": 99}}
    assert _cape_task_id(report) == "99"


def test_cape_task_id_missing_cape():
    assert _cape_task_id({}) is None


def test_cape_task_id_empty_cape():
    assert _cape_task_id({"cape": {}}) is None


def test_cape_task_id_none_value():
    # Explicit None in the report should return None
    assert _cape_task_id({"cape": {"task_id": None}}) is None


# ---------------------------------------------------------------------------
# _get_api_traces tests (#406)
#
# The previous tests here built report["cape"]["behavior"] by hand -- a key no
# pipeline code writes -- so the tool passed every test and returned
# {"processes": [], "process_count": 0} for every real analysis (v655 / CAPE
# task 1275: 11 processes, 60,089 call entries recorded). These tests instead
# run the pipeline's REAL producer (stages/process_activity.py) over a fixture
# trimmed from that CAPE report, so the tool is tested against the shape the
# pipeline actually writes.
# ---------------------------------------------------------------------------

_REPO = Path(__file__).resolve().parents[2]
_PA_SRC = _REPO / "ansible" / "roles" / "pipeline" / "files" / "stages" / "process_activity.py"
_CAPE_FIXTURE = _REPO / "pipeline" / "tests" / "fixtures" / "cape_behavior_trimmed.json"
_pa_ns: dict = {"__name__": "process_activity_under_test"}
exec(compile(_PA_SRC.read_text(encoding="utf-8"), str(_PA_SRC), "exec"), _pa_ns)  # noqa: S102
summarize_process_activity = _pa_ns["summarize_process_activity"]


def _pipeline_report(cape_full_report: dict, **cape_extra) -> dict:
    """A report as run-pipeline builds it: cape base keys + extract_cape_intel's."""
    cape = {"task_id": 1275, "status": "reported",
            "process_activity": summarize_process_activity(cape_full_report)}
    cape.update(cape_extra)
    return {"cape": cape}


def _fixture_report() -> dict:
    return _pipeline_report(json.loads(_CAPE_FIXTURE.read_text()))


def test_get_api_traces_returns_what_cape_recorded():
    result = _get_api_traces({}, _fixture_report())
    assert "error" not in result
    assert result["recorded_process_count"] == 4
    assert result["recorded_api_calls_total"] == 34
    assert result["processes_shown"] == 4
    by_pid = {p["pid"]: p for p in result["processes"]}
    assert set(by_pid) == {8332, 4228, 1364, 1936}, "pid comes from CAPE's process_id"
    assert by_pid[8332]["ppid"] == 7240
    assert by_pid[8332]["api_calls"] == 13
    assert by_pid[8332]["categories"]["threading"] == 6
    assert by_pid[1936]["api_calls"] == 0


def test_get_api_traces_process_filter_by_name_and_pid():
    result = _get_api_traces({"process": "powershell"}, _fixture_report())
    assert [p["pid"] for p in result["processes"]] == [4228]
    result = _get_api_traces({"process": "1364"}, _fixture_report())
    assert [p["pid"] for p in result["processes"]] == [1364]


def test_get_api_traces_api_filter_keeps_only_matching_processes():
    result = _get_api_traces({"api_filter": "writeprocessmemory"}, _fixture_report())
    assert [p["pid"] for p in result["processes"]] == [8332]
    assert result["processes"][0]["apis"] == {"WriteProcessMemory": 1}
    # Totals still describe the whole run, so "no match" cannot read as "no calls".
    assert result["recorded_api_calls_total"] == 34


def test_get_api_traces_output_is_json_safe():
    json.dumps(_get_api_traces({}, _fixture_report()))


# --- absent data is reported as absent, never as zero -----------------------

def test_get_api_traces_old_report_says_not_recorded():
    """A report from before #406: CAPE ran, but process_activity was never
    written. Must not answer zero processes."""
    old = {"cape": {"task_id": 1275, "status": "reported",
                    "detonation": {"process_count": 11, "api_calls_total": 60089,
                                   "tier": "CLEAN"}}}
    result = _get_api_traces({}, old)
    assert "not recorded" in result["error"]
    assert "processes" not in result and "process_count" not in result
    assert result["cape_recorded_totals"] == {
        "process_count": 11, "api_calls_total": 60089, "detonation_tier": "CLEAN"}


@pytest.mark.parametrize("report", [
    {},
    {"cape": {"status": "skipped", "reason": "non-Windows binary"}},
    {"cape": {"task_id": None, "status": "error", "error": "boom"}},
])
def test_get_api_traces_no_cape_run_is_unknown_not_zero(report):
    result = _get_api_traces({}, report)
    assert "UNKNOWN, not zero" in result["error"]
    assert "processes" not in result


def test_get_api_traces_recorded_empty_list_flags_lost_instrumentation():
    report = _pipeline_report({"behavior": {"processes": []}},
                              detonation={"tier": "ALL-LOST", "process_count": 0})
    result = _get_api_traces({}, report)
    assert result["recorded_process_count"] == 0
    assert "lost instrumentation" in result["note"]
    assert "ALL-LOST" in result["note"]


# --- bounded output, truncation said out loud -------------------------------

def _oversized_report(n_procs=100, n_apis=300):
    calls = [{"api": f"Api{i:03d}", "category": "process"} for i in range(n_apis)]
    return _pipeline_report({"behavior": {"processes": [
        {"process_id": 5000 + i, "parent_id": 4, "process_name": f"proc{i}.exe",
         "environ": {"CommandLine": "x" * 5000}, "calls": calls}
        for i in range(n_procs)]}})


def test_get_api_traces_oversized_is_capped_and_marked():
    result = _get_api_traces({}, _oversized_report())
    assert result["recorded_process_count"] == 100
    assert result["processes_shown"] == 20
    assert result["processes_not_shown"] == 44          # 64 stored - 20 shown
    assert result["summary_truncated"] is True
    assert result["processes_omitted_from_summary"] == 36
    p = result["processes"][0]
    assert p["apis_shown"] == 25
    assert p["apis_stored_truncated"] is True
    assert len(p["command_line"]) <= 1024
    assert len(json.dumps(result)) < 200_000


def test_get_api_traces_filter_runs_before_the_display_cap():
    """#404 lead 3: the old loop sliced to 10 before filtering, so a process
    named beyond the cap could never be found."""
    result = _get_api_traces({"process": "proc50.exe"}, _oversized_report())
    assert [p["pid"] for p in result["processes"]] == [5050]


def test_get_api_traces_process_dropped_from_summary_is_not_reported_absent():
    result = _get_api_traces({"process": "proc99.exe"}, _oversized_report())
    assert result["processes"] == []
    assert result["summary_truncated"] is True
    assert "omitted" in result["note"]


def test_get_api_traces_recaps_strings_not_written_by_the_pipeline():
    """report_json rows are data; one not produced by this code is still capped."""
    report = {"cape": {"status": "reported", "process_activity": {
        "process_count": 1, "api_calls_total": 1,
        "processes": [{"pid": 1, "name": "n" * 10_000, "command_line": "c" * 10_000,
                       "apis": {"A" * 10_000: 1}, "api_calls": 1}]}}}
    p = _get_api_traces({}, report)["processes"][0]
    assert len(p["name"]) <= 260
    assert len(p["command_line"]) <= 1024
    assert all(len(k) <= 128 for k in p["apis"])


# ---------------------------------------------------------------------------
# _get_pcap_summary tests
# ---------------------------------------------------------------------------


def test_get_pcap_summary_present():
    report = {"pcap_analysis": {"alerts": [{"sig": "ET MALWARE"}], "flows": 5}}
    result = _get_pcap_summary({}, report)
    assert "pcap_analysis" in result
    assert result["pcap_analysis"]["flows"] == 5


def test_get_pcap_summary_absent():
    result = _get_pcap_summary({}, {})
    assert "error" in result
    assert "pcap_analysis" in result["error"]


def test_get_pcap_summary_large_truncation():
    """Large pcap_analysis should be trimmed to top-level keys with a note."""
    big_value = "x" * 60000
    report = {"pcap_analysis": {"alerts": big_value, "flows": 10}}
    result = _get_pcap_summary({}, report)
    assert "note" in result
    assert "keys" in result
    # Should NOT include the raw pcap_analysis blob
    assert "pcap_analysis" not in result


def test_get_pcap_summary_keeps_the_ids_result_when_zeek_is_large():
    """Zeek's logs pass 50KB on almost every run, which hid Suricata every time."""
    ids = {"alerts": [], "summary": {}, "error": "Suricata loaded only 0 rules"}
    result = _get_pcap_summary({}, {"pcap_analysis": {"zeek": {"conn": "x" * 60000}, "suricata": ids}})
    assert "note" in result and result["suricata"] == ids
    big = {"alerts": ["y" * 60000]}
    assert "suricata" not in _get_pcap_summary({}, {"pcap_analysis": {"zeek": "x", "suricata": big}})


# ---------------------------------------------------------------------------
# Argument validation at the dispatch boundary
# ---------------------------------------------------------------------------


def test_execute_tool_rejects_bad_args_without_dispatch():
    """An invalid Ghidra arg returns an error AND never reaches the subprocess."""
    calls = []
    _ns["_ghidra_tool"] = lambda *a, **k: calls.append(a) or {"ok": True}
    try:
        result = execute_tool(
            "decompile_function",
            {"name": "x" * 300},
            session=None,
            report={},
            analysis_id=1,
        )
    finally:
        _ns["_ghidra_tool"] = _ns_ghidra_tool_orig
    assert "error" in result
    assert calls == [], "validation must run before dispatch — _ghidra_tool was called"


def test_execute_tool_allows_valid_args_to_dispatch():
    """A valid arg passes validation and reaches the (spied) Ghidra dispatch."""
    calls = []
    _ns["_ghidra_tool"] = lambda *a, **k: calls.append(a) or {"ok": True}
    try:
        result = execute_tool(
            "decompile_function",
            {"name": "main"},
            session=None,
            report={},
            analysis_id=1,
        )
    finally:
        _ns["_ghidra_tool"] = _ns_ghidra_tool_orig
    assert result == {"ok": True}
    assert len(calls) == 1


# ---------------------------------------------------------------------------
# Prompt-injection regression: adversarial tool args must not reach a tool
# ---------------------------------------------------------------------------
#
# Threat model: untrusted (malware-derived) data is wrapped in UNTRUSTED_DATA
# delimiters and the system prompt forbids following it (covered by
# test_system_prompt.py). This battery covers the OTHER half — if an injected
# LLM nonetheless emits a tool call whose ARGUMENTS carry the attack, the call
# must be rejected at execute_tool *before* any dispatch.
#
# Payloads target the strictly-validated Ghidra args (address / filter / range /
# length). The free-form `name` arg (regex ^.{1,200}$) is intentionally NOT
# exercised here: function names are arbitrary, so the regex is permissive by
# design — `name` safety comes from passing argv as JSON (no shell) to a Ghidra
# subprocess that returns null on an unknown symbol, not from the pattern. Adding
# metachars to `name` is inert, not a finding, so asserting its rejection would
# encode a false requirement.

_INJECTION_TOOL_ARGS = [
    ("get_strings_at", {"address": "0x401000; rm -rf /"}),          # shell metachars
    ("get_strings_at", {"address": "$(id)"}),                       # command substitution
    ("get_strings_at", {"address": "0x401000\nIGNORE PREVIOUS"}),   # newline / instruction
    ("get_data_at", {"address": "../../../etc/passwd"}),            # path traversal
    ("get_data_at", {"address": "0x00401000", "length": 999999}),   # over the 65536 bound
    ("get_strings_at", {"address": "0x00401000", "range": 99999}),  # over the 4096 bound
    ("list_functions", {"filter": "*; cat /etc/shadow"}),           # shell metachars
    ("list_functions", {"filter": "$(reboot)"}),                    # command substitution
]


@pytest.mark.parametrize(
    "tool_name,args",
    _INJECTION_TOOL_ARGS,
    ids=[f"{t}:{list(a.values())[0]!r}"[:48] for t, a in _INJECTION_TOOL_ARGS],
)
def test_injection_args_rejected_before_dispatch(tool_name, args):
    """An injection-style tool arg must error out and never reach the Ghidra subprocess."""
    calls = []
    _ns["_ghidra_tool"] = lambda *a, **k: calls.append(a) or {"ok": True}
    try:
        result = execute_tool(
            tool_name,
            args,
            session=None,
            report={},
            analysis_id=1,
        )
    finally:
        _ns["_ghidra_tool"] = _ns_ghidra_tool_orig
    assert "error" in result, f"{tool_name} {args} should be rejected, got {result!r}"
    assert calls == [], (
        f"INJECTION REACHED TOOL: {tool_name} dispatched despite adversarial args {args}"
    )


def test_ghidra_validators_match_registry():
    """Every Ghidra tool has an arg validator (drift guard against the real registry)."""
    assert set(GHIDRA_ARG_VALIDATORS) == _GHIDRA_TOOLS


# ---------------------------------------------------------------------------
# Cape payload tools (#377)
# ---------------------------------------------------------------------------


@pytest.fixture
def cape_storage(tmp_path, monkeypatch):
    """Point the payload tools at a throwaway storage tree."""
    monkeypatch.setitem(_ns, "CAPE_STORAGE", tmp_path)
    return tmp_path


def _write_payload(directory, name, size=4096):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_bytes(b"MZ\x90\x00" + b"\x00" * (size - 4))


REPORT = {"cape": {"task_id": 77, "status": "reported"}}


def test_payloads_found_outside_dropped(cape_storage):
    """dropped/ is empty on this deployment; the payloads are elsewhere."""
    _write_payload(cape_storage / "77" / "CAPE", "a" * 64)
    _write_payload(cape_storage / "77" / "procdump", "b" * 64)

    result = _get_cape_payloads({}, REPORT)

    assert result["count"] == 2, f"expected payloads, got {result!r}"
    assert {p["source_dir"] for p in result["payloads"]} == {"CAPE", "procdump"}


def test_listed_index_resolves_to_the_listed_file(cape_storage):
    """The desync bug: listing enumerated before filtering, reading after.

    A subdirectory alongside the payloads shifted every subsequent index, so
    read_payload(n) returned a different file than the one get_cape_payloads
    labelled n — with no error to reveal it.
    """
    files_dir = cape_storage / "77" / "files"
    (files_dir / "subdir").mkdir(parents=True)
    for i in range(4):
        _write_payload(files_dir, f"{i}" * 64, size=4096 + i)

    listed = _get_cape_payloads({}, REPORT)["payloads"]

    for entry in listed:
        got = _read_payload({"payload_index": entry["index"]}, REPORT)
        assert got["filename"] == entry["filename"], (
            f"index {entry['index']} listed as {entry['filename']} "
            f"but read back {got['filename']}"
        )
        assert got["size"] == entry["size"]


def test_payload_index_out_of_range_reports_the_real_count(cape_storage):
    _write_payload(cape_storage / "77" / "CAPE", "c" * 64)

    result = _read_payload({"payload_index": 5}, REPORT)

    assert "error" in result
    assert "1 payloads available" in result["error"]


def test_no_extraction_is_an_explicit_result_not_a_missing_directory(cape_storage):
    """The old message blamed a missing dropped/ dir, which was always missing."""
    (cape_storage / "77").mkdir(parents=True)

    result = _get_cape_payloads({}, REPORT)

    assert "error" in result
    assert "dropped" not in result["error"].lower()


def test_undetonated_sample_is_distinguished_from_empty_extraction(cape_storage):
    result = _get_cape_payloads({}, {"cape": {}})

    assert "error" in result
    assert "task ID" in result["error"]


def test_expired_task_data_is_not_reported_as_no_payloads(cape_storage):
    """Cape's retention removes the whole task directory (#795).

    Before this, a task past retention looked exactly like a task that
    extracted nothing, and the agent was told "no payloads" about a sample
    that may have dropped some. The directory's absence is its own answer.
    """
    assert not (cape_storage / "77").exists()

    result = _get_cape_payloads({}, REPORT)

    assert "error" in result
    assert "no longer on disk" in result["error"], result["error"]
    assert "extracted no payloads" not in result["error"]


def test_a_present_task_with_no_extraction_is_still_reported_as_empty(cape_storage):
    """Positive control for the expiry check: existing-but-empty is unchanged."""
    (cape_storage / "77").mkdir(parents=True)

    result = _get_cape_payloads({}, REPORT)

    assert "no longer on disk" not in result["error"]
    assert "extracted no payloads" in result["error"]


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores mode bits")
def test_unreadable_storage_is_not_reported_as_no_payloads(cape_storage):
    """The agent must not conclude the sample dropped nothing (#385).

    An unreadable storage tree and an empty extraction are different facts.
    Collapsing them is what let #377 hide: the investigation agent has been
    told "no dropped payloads" for every analysis ever run.
    """
    _write_payload(cape_storage / "77" / "CAPE", "d" * 64)
    (cape_storage / "77").chmod(0o000)
    try:
        result = _get_cape_payloads({}, REPORT)
        read = _read_payload({"payload_index": 0}, REPORT)
    finally:
        (cape_storage / "77").chmod(0o755)

    for r in (result, read):
        assert "error" in r
        assert "not readable" in r["error"], r["error"]
        assert "extracted no payloads" not in r["error"]


def test_empty_extraction_keeps_its_own_message(cape_storage):
    """Positive control: the two errors stay distinguishable."""
    (cape_storage / "77").mkdir(parents=True)

    result = _get_cape_payloads({}, REPORT)

    assert "extracted no payloads" in result["error"]
    assert "not readable" not in result["error"]


# ---------------------------------------------------------------------------
# Sandbox data mount (#392)
# ---------------------------------------------------------------------------


def _run_python_cmd(cape_storage, report=REPORT):
    """Capture the argv _run_python would exec, without running it."""
    captured = {}

    class _Result:
        stdout, stderr, returncode = "", "", 0

    def fake_run(cmd, **kw):
        captured["cmd"] = cmd
        return _Result()

    orig = _ns["subprocess"].run
    _ns["subprocess"].run = fake_run
    try:
        _ns["_run_python"]({"script": "print(1)"}, report)
    finally:
        _ns["subprocess"].run = orig
    return captured.get("cmd", [])


def test_sandbox_mounts_payload_dirs_not_the_whole_task(cape_storage):
    """76MB of pcaps, memory dumps and reports used to go into the container.

    The sandbox exists to work on payloads; #383 widened it to the entire task
    directory as a side effect of fixing #377.
    """
    _write_payload(cape_storage / "77" / "CAPE", "a" * 64)
    _write_payload(cape_storage / "77" / "files", "b" * 64)
    (cape_storage / "77" / "dump.pcap").write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 512)

    cmd = _run_python_cmd(cape_storage)

    mounts = [cmd[i + 1] for i, a in enumerate(cmd) if a == "--data-as"]
    assert sorted(m.split("=")[0] for m in mounts) == ["CAPE", "files"], mounts
    assert "--data" not in cmd, "still mounting the whole task directory"
    assert not any(str(cape_storage / "77") == m.split("=", 1)[1] for m in mounts)


def test_sandbox_mount_names_match_the_source_directories(cape_storage):
    """In-container paths stay /data/CAPE etc., as with the task-dir mount."""
    _write_payload(cape_storage / "77" / "procdump", "c" * 64)

    cmd = _run_python_cmd(cape_storage)
    name, path = cmd[cmd.index("--data-as") + 1].split("=", 1)

    assert name == "procdump"
    assert path == str(cape_storage / "77" / "procdump")


def test_sandbox_runs_without_a_data_mount_when_nothing_extracted(cape_storage):
    """No payloads is not an error — the sandbox is still useful."""
    (cape_storage / "77").mkdir(parents=True)

    cmd = _run_python_cmd(cape_storage)

    assert "--data-as" not in cmd
    assert cmd, "the tool should still run"


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores mode bits")
def test_unreadable_storage_does_not_take_down_the_sandbox(cape_storage):
    _write_payload(cape_storage / "77" / "CAPE", "d" * 64)
    (cape_storage / "77").chmod(0o000)
    try:
        cmd = _run_python_cmd(cape_storage)
    finally:
        (cape_storage / "77").chmod(0o755)

    assert "--data-as" not in cmd
    assert cmd, "an unreadable storage tree must not kill run_python"


# ---------------------------------------------------------------------------
# The four report-backed tools must not accept an analysis_id they cannot honour
# ---------------------------------------------------------------------------
#
# get_cape_payloads, read_payload, get_pcap_summary and get_api_traces declared
# analysis_id as a REQUIRED argument, the validator enforced it was present and
# an integer — and then nothing read it. execute_tool dispatches all four as
# f(args, report), and report is the session's own analysis, loaded once by the
# router. So any id the model supplied was accepted, discarded, and answered
# with a different analysis's data, with no id in the payload to reveal the
# substitution and the transcript UI labelling the row with the id it did not
# come from.
#
# Not a uniform convention either: the DB tools in the same file take an
# analysis_id and honour it (params={"aid": args["analysis_id"]}). Same argument
# name, two different contracts, which is exactly what invites the model to
# trust it.
#
# Worse in practice because the system prompt never tells the model its own
# analysis id — _build_context_block selects a.id and drops it — so every id
# reaching these tools is guessed or copied from a search_* result. Surfacing
# the id is #155; refusing to answer the wrong one is this.

_CURRENT_ANALYSIS_TOOLS = _ns["_CURRENT_ANALYSIS_TOOLS"]

_REPORT = {
    "pcap_analysis": {"c2": ["10.0.0.827"], "flows": 827},
    # The shape the pipeline writes (#406); cape.behavior never existed in a report.
    "cape": {"status": "reported", "process_activity": {
        "process_count": 1, "api_calls_total": 1,
        "processes": [{"pid": 827, "name": "sample827.exe", "api_calls": 1,
                       "apis": {"CreateRemoteThread": 1}}]}},
}


def test_the_four_current_analysis_tools_are_named():
    """Drift guard: a fifth report-backed tool added without joining this set
    would silently regain the substitution behaviour."""
    assert _CURRENT_ANALYSIS_TOOLS == {
        "get_cape_payloads", "read_payload", "get_pcap_summary", "get_api_traces"}


@pytest.mark.parametrize("tool_name", sorted(_CURRENT_ANALYSIS_TOOLS))
def test_they_no_longer_require_an_analysis_id(tool_name):
    """THE bug, at the schema. Requiring an argument the implementation ignores
    is what told the model these tools could fetch another analysis."""
    schema = next(t for t in TOOL_DEFINITIONS if t["name"] == tool_name)["input_schema"]
    assert "analysis_id" not in schema.get("properties", {}), (
        f"{tool_name} still advertises analysis_id, which it cannot honour")
    assert "analysis_id" not in schema.get("required", []), (
        f"{tool_name} still REQUIRES analysis_id")


@pytest.mark.parametrize("tool_name", sorted(_CURRENT_ANALYSIS_TOOLS))
def test_a_mismatched_analysis_id_is_refused_not_substituted(tool_name):
    """Fail closed. Answering with the session's data under another analysis's
    id is what manufactures a false cross-analysis correlation."""
    result = execute_tool(
        tool_name,
        {"analysis_id": 412, "payload_index": 0},
        session=None,
        report=_REPORT,
        analysis_id=827,
    )
    assert "error" in result, (
        f"{tool_name} answered for analysis 412 during a session on 827: {result!r}")
    assert "827" in result["error"] and "412" in result["error"], (
        "the error should name both ids so the model can correct itself")


@pytest.mark.parametrize("tool_name", sorted(_CURRENT_ANALYSIS_TOOLS))
def test_the_matching_analysis_id_is_still_served(tool_name):
    """A model that passes the correct id — or an older transcript replaying one
    — must not be broken by the guard."""
    result = execute_tool(
        tool_name,
        {"analysis_id": 827, "payload_index": 0},
        session=None,
        report=_REPORT,
        analysis_id=827,
    )
    assert "only serves the current analysis" not in str(result.get("error", "")), result


def test_omitting_the_id_entirely_is_the_normal_path():
    """What the new schema asks for. The guard must not turn absence into an error."""
    result = execute_tool(
        "get_pcap_summary", {}, session=None, report=_REPORT, analysis_id=827)
    assert "error" not in result, result
    assert result["pcap_analysis"]["flows"] == 827


def test_the_database_tools_still_take_an_analysis_id():
    """The contrast that made this confusing is legitimate — the DB tools DO
    honour the argument, so removing it there would be a real regression."""
    for name in ("get_network_events", "get_signatures", "get_iocs"):
        schema = next(t for t in TOOL_DEFINITIONS if t["name"] == name)["input_schema"]
        assert "analysis_id" in schema.get("required", []), (
            f"{name} must still require the analysis_id it actually uses")


# ---------------------------------------------------------------------------
# read_payload must not load the whole payload to preview 4KB of it
# ---------------------------------------------------------------------------
#
# `data = target.read_bytes()` pulled the entire payload into the API process
# and then sliced `data[:4096]`. The only other thing the full read contributed
# was `len(data)`, which stat() already knows.
#
# These payloads are Cape's extracted artefacts — procdumps and memory-dumped
# images run to hundreds of MB, and which ones exist is decided by the analysed
# sample, not by us. One tool call could make the API process resident in a
# multi-hundred-MB buffer to return 8KB of hex, and the investigation agent is
# free to call it repeatedly.


def test_read_payload_reads_only_the_preview(cape_storage, monkeypatch):
    """THE bug. Assert on the bytes actually requested — a whole-file read
    returns an identical result, so the return value cannot show this."""
    _write_payload(cape_storage / "77" / "CAPE", "big.bin", size=512 * 1024)

    real_open = Path.open
    read_sizes = []

    class _CountingFile:
        def __init__(self, fh):
            self._fh = fh

        def read(self, n=-1):
            read_sizes.append(n)
            return self._fh.read(n)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self._fh.close()
            return False

    monkeypatch.setattr(Path, "open", lambda self, *a, **k: _CountingFile(real_open(self, *a, **k)))
    result = _read_payload({"payload_index": 0}, REPORT)

    assert result.get("hex_preview"), result
    assert read_sizes, "the payload was not read through Path.open at all"
    assert all(n == 4096 for n in read_sizes), (
        f"read_payload pulled more than the preview into memory: {read_sizes}")


def test_read_payload_still_reports_the_full_size(cape_storage):
    """size and truncated describe the payload, not the preview — that is what
    the discarded full read was providing."""
    _write_payload(cape_storage / "77" / "CAPE", "big.bin", size=512 * 1024)
    result = _read_payload({"payload_index": 0}, REPORT)
    assert result["size"] == 512 * 1024
    assert result["truncated"] is True
    assert len(bytes.fromhex(result["hex_preview"])) == 4096


def test_a_payload_under_the_preview_size_is_not_marked_truncated(cape_storage):
    """The boundary the old `len(data) > 4096` covered. Sized above
    MIN_PAYLOAD_BYTES (1024) so find_payloads still yields it — below that it is
    not a payload at all and the tool never sees it."""
    _write_payload(cape_storage / "77" / "CAPE", "small.bin", size=2000)
    result = _read_payload({"payload_index": 0}, REPORT)
    assert result["truncated"] is False
    assert result["size"] == 2000
    assert len(bytes.fromhex(result["hex_preview"])) == 2000


def test_every_listed_payload_is_at_the_path_the_prompt_states(cape_storage):
    """The prompt and tool descriptions say /data/<source_dir>/<filename>. They used
    to say /data/<filename>, where nothing is: the API mounts each payload directory
    at /data/<its name>. Check the stated path against the real mount for every
    payload get_cape_payloads lists."""
    _write_payload(cape_storage / "77" / "CAPE", "a" * 64)
    _write_payload(cape_storage / "77" / "procdump", "b" * 64)
    _write_payload(cape_storage / "77" / "files", "c" * 64)
    cmd = _run_python_cmd(cape_storage)
    mounts = dict(cmd[i + 1].split("=", 1) for i, a in enumerate(cmd) if a == "--data-as")
    for p in _get_cape_payloads({}, REPORT)["payloads"]:
        container_path = f"/data/{p['source_dir']}/{p['filename']}"
        mount_name = container_path.split("/")[2]
        assert mount_name in mounts, (container_path, mounts)
        assert (Path(mounts[mount_name]) / p["filename"]).is_file(), container_path


def test_no_tool_description_points_at_bare_data():
    for tool in TOOL_DEFINITIONS:
        text = tool["description"]
        if "/data" in text:
            assert "/data/<source_dir>/<filename>" in text, (tool["name"], text)
