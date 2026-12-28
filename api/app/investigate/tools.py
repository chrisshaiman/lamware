# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
#
# Investigation agent tool definitions and implementations.
#
# Each tool is a function taking validated args and returning a JSON-safe
# dict. TOOL_DEFINITIONS provides Claude tool_use schemas. All DB tools are
# read-only SELECTs. Ghidra and sandbox tools shell out to the isolated
# container wrappers. pin_finding returns a proposal only — the analyst
# confirms via a separate endpoint before anything is saved.

import json
import logging
import shlex
import subprocess
from pathlib import Path

from lamware_shared.cape_payloads import (
    Payload,
    PayloadAccessError,
    find_payloads,
    payload_dirs,
)
from lamware_shared.task_ids import is_safe_task_id
from sqlalchemy import text
from sqlmodel import Session

from ..config import settings
from .tool_validators import validate_tool_args

log = logging.getLogger(__name__)

CAPE_STORAGE = Path("/opt/CAPEv2/storage/analyses")

# get_api_traces output caps. The stored summary is already bounded by the
# pipeline (stages/process_activity.py); these bound what one tool call puts in
# the model's context. Re-capping strings here as well is deliberate: the
# report is sample-influenced data and older rows were not written by this code.
_TRACE_MAX_PROCESSES_SHOWN = 20
_TRACE_MAX_APIS_SHOWN = 25
_TRACE_MAX_APIS_FILTERED = 50
_TRACE_MAX_CATEGORIES_SHOWN = 32
_TRACE_MAX_CMDLINE_CHARS = 1024
_TRACE_MAX_NAME_CHARS = 260
_TRACE_MAX_LABEL_CHARS = 128

TOOL_DEFINITIONS = [
    {
        "name": "search_iocs",
        "description": (
            "Search for an IOC value ACROSS ALL analyses. Returns matching "
            "analyses with family, severity, and source stage. Use to answer 'have "
            "we seen this C2/domain/hash before?'. If you already have an "
            "analysis_id and want that one analysis's IOCs, use get_iocs instead."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "value": {
                    "type": "string",
                    "description": "IOC value or substring (IP, domain, hash, URL)",
                },
                "type": {
                    "type": "string",
                    "description": (
                        "Optional IOC type filter "
                        "(ipv4-addr, domain-name, url, file:hashes.SHA-256, mutex, etc.)"
                    ),
                },
            },
            "required": ["value"],
        },
    },
    {
        "name": "search_techniques",
        "description": "Find analyses using a specific MITRE ATT&CK technique.",
        "input_schema": {
            "type": "object",
            "properties": {
                "technique_id": {
                    "type": "string",
                    "description": "MITRE technique ID (e.g., T1055.003)",
                },
            },
            "required": ["technique_id"],
        },
    },
    {
        "name": "search_analyses",
        "description": (
            "Search analyses by SHA256 hash, filename, or malware family name. "
            "Returns top 20 matches."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search term"},
            },
            "required": ["query"],
        },
    },
    {
        "name": "get_network_events",
        "description": (
            "Get DNS, HTTP, and TCP network events recorded during detonation "
            "of an analysis."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "analysis_id": {"type": "integer"},
                "type": {
                    "type": "string",
                    "description": "Filter by event type (dns, http, tcp, udp)",
                },
            },
            "required": ["analysis_id"],
        },
    },
    {
        "name": "get_signatures",
        "description": "Get Cape behavioral signatures for an analysis, sorted by severity.",
        "input_schema": {
            "type": "object",
            "properties": {"analysis_id": {"type": "integer"}},
            "required": ["analysis_id"],
        },
    },
    {
        "name": "get_capabilities",
        "description": "Get LLM-identified malware capabilities for an analysis.",
        "input_schema": {
            "type": "object",
            "properties": {"analysis_id": {"type": "integer"}},
            "required": ["analysis_id"],
        },
    },
    {
        "name": "get_iocs",
        "description": (
            "Get all IOCs for ONE analysis you already have the id for, optionally "
            "filtered by type. To find which analyses contain a specific IOC value, "
            "use search_iocs instead."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "analysis_id": {"type": "integer"},
                "type": {"type": "string"},
            },
            "required": ["analysis_id"],
        },
    },
    {
        "name": "get_sample_lineage",
        "description": (
            "Get dropped/injected file relationships for an analysis sample."
        ),
        "input_schema": {
            "type": "object",
            "properties": {"analysis_id": {"type": "integer"}},
            "required": ["analysis_id"],
        },
    },
    {
        "name": "decompile_function",
        "description": (
            "Decompile a function from the Ghidra project of the current analysis. "
            "Accepts function name or hex address (e.g., 0x00401000)."
        ),
        "input_schema": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
    },
    {
        "name": "get_xrefs_to",
        "description": (
            "Get all CALLERS of a function — cross-references pointing TO it — in "
            "the Ghidra project. Answers 'what invokes this?'. For the opposite "
            "direction (what this function calls), use get_xrefs_from."
        ),
        "input_schema": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
    },
    {
        "name": "get_xrefs_from",
        "description": (
            "Get all CALLEES of a function — cross-references pointing FROM it — "
            "in the Ghidra project. Answers 'what does this call?'. For the opposite "
            "direction (what invokes it), use get_xrefs_to."
        ),
        "input_schema": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
    },
    {
        "name": "get_strings_at",
        "description": "Get strings near a memory address in the binary.",
        "input_schema": {
            "type": "object",
            "properties": {
                "address": {
                    "type": "string",
                    "description": "Hex address (e.g., 0x00402000)",
                },
                "range": {
                    "type": "integer",
                    "description": "Byte range to search (default 4096)",
                },
            },
            "required": ["address"],
        },
    },
    {
        "name": "list_functions",
        "description": (
            "List functions in the binary, with optional wildcard filter "
            "(e.g., *crypt*). Returns names decompile_function accepts — call this "
            "first to find candidates, then decompile the interesting ones. "
            "Results are capped: when `truncated` is true you have seen `count` of "
            "`total_count` matches, so say 'at least N' rather than 'N', and narrow "
            "with a filter before concluding something is absent."
        ),
        "input_schema": {
            "type": "object",
            "properties": {"filter": {"type": "string"}},
        },
    },
    {
        "name": "get_data_at",
        "description": "Read raw hex bytes at a memory address in the binary.",
        "input_schema": {
            "type": "object",
            "properties": {
                "address": {"type": "string"},
                "length": {
                    "type": "integer",
                    "description": "Bytes to read (default 256)",
                },
            },
            "required": ["address"],
        },
    },
    {
        "name": "get_cape_payloads",
        "description": (
            "List payloads dropped/extracted by Cape during dynamic analysis of "
            "this sample. Returns the indices read_payload expects — call this "
            "first if you do not already know a payload_index. Each entry names "
            "its source_dir: CAPE (payloads Cape's extractors unpacked — usually "
            "the most informative), files (written to disk by the sample), or "
            "procdump (process memory dumps)."
        ),
        "input_schema": {
            "type": "object",
            "properties": {},
            "required": [],
        },
    },
    {
        "name": "read_payload",
        "description": (
            "Read a hex preview (first 4KB) of a specific Cape-extracted payload. "
            "For full payload analysis, use run_python — payloads are mounted at "
            "/data/<source_dir>/<filename> in the sandbox."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "payload_index": {
                    "type": "integer",
                    "description": "Index from get_cape_payloads",
                },
            },
            "required": ["payload_index"],
        },
    },
    {
        "name": "get_pcap_summary",
        "description": (
            "Get Zeek/Suricata PCAP analysis results for the CURRENT analysis."
        ),
        "input_schema": {
            "type": "object",
            "properties": {},
            "required": [],
        },
    },
    {
        "name": "get_api_traces",
        "description": (
            "Get the process tree and per-process API activity CAPE recorded "
            "for the CURRENT analysis: pid, parent pid, name, command line, and "
            "API call COUNTS by category and by API name (not individual calls "
            "or their arguments). Optionally filter by process name substring or "
            "pid, and by API name substring. Shows up to "
            f"{_TRACE_MAX_PROCESSES_SHOWN} processes and the "
            f"{_TRACE_MAX_APIS_SHOWN} most-called APIs per process unless "
            "api_filter is given. An error means the data is unavailable, never "
            "that the sample made no calls."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "process": {"type": "string"},
                "api_filter": {"type": "string"},
            },
            "required": [],
        },
    },
    {
        "name": "run_python",
        "description": (
            "Execute a Python script in an isolated sandbox (no network, "
            f"{settings.sandbox_timeout_seconds}s timeout, {settings.sandbox_memory_mb}MB). "
            "Pre-loaded helpers: "
            "`from helpers.crypto import xor_decrypt, rc4_decrypt, single_byte_xor_scan`; "
            "`from helpers.encoding import b64_decode, b64_variants, hex_to_bytes, "
            "bytes_to_hex, rot13`; "
            "`from helpers.parsing import read_dword_le, read_dword_be, read_qword_le, "
            "extract_strings, pe_overlay_offset, struct_unpack_at`. "
            "Cape payload files for the current analysis are mounted read-only at "
            "/data/<source_dir>/<filename> (both from get_cape_payloads). Nothing else "
            "from the host is in the sandbox; see rule 7 of your instructions."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "script": {
                    "type": "string",
                    "description": f"Python script (max {settings.sandbox_max_script_bytes // 1024}KB)",
                },
            },
            "required": ["script"],
        },
    },
    {
        "name": "pin_finding",
        "description": (
            "Propose a significant finding for the analyst to pin: a new IOC, a "
            "technique attribution, or an important observation. The analyst confirms "
            "or dismisses in the UI. Use as soon as you discover something significant "
            "— don't wait until the end."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "type": {
                    "type": "string",
                    "enum": ["ioc", "technique", "note"],
                },
                "value": {
                    "type": "string",
                    "description": (
                        "IOC value, MITRE technique ID, or note text"
                    ),
                },
                "ioc_type": {
                    "type": "string",
                    "description": (
                        "Required when type=ioc: ipv4-addr, domain-name, url, "
                        "file:hashes.SHA-256, mutex, etc."
                    ),
                },
                "context": {
                    "type": "string",
                    "description": "How/why this was found",
                },
            },
            "required": ["type", "value", "context"],
        },
    },
]

# Schema lookup for argument validation (built once from the tool definitions).
_SCHEMA_BY_NAME = {t["name"]: t["input_schema"] for t in TOOL_DEFINITIONS}


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

# Ghidra tool names that shell out to run-ghidra
_GHIDRA_TOOLS = {
    "decompile_function",
    "get_xrefs_to",
    "get_xrefs_from",
    "get_strings_at",
    "list_functions",
    "get_data_at",
}

# Tools answered from the session's own report/CAPE task rather than the DB.
# The database tools take an analysis_id and honour it; these structurally
# cannot, so they no longer advertise one — see execute_tool.
_CURRENT_ANALYSIS_TOOLS = {
    "get_cape_payloads",
    "read_payload",
    "get_pcap_summary",
    "get_api_traces",
}


def execute_tool(
    tool_name: str,
    args: dict,
    session: Session,
    report: dict,
    analysis_id: int,
) -> dict:
    """Dispatch a tool call. Always returns a JSON-safe dict, never raises."""
    try:
        err = validate_tool_args(tool_name, args, _SCHEMA_BY_NAME)
        if err:
            log.warning("Tool %s rejected by arg validation: %s", tool_name, err)
            return {"error": err}

        if tool_name in _GHIDRA_TOOLS:
            return _ghidra_tool(tool_name, args, report)

        db_tools = {
            "search_iocs": _search_iocs,
            "search_techniques": _search_techniques,
            "search_analyses": _search_analyses,
            "get_network_events": _get_network_events,
            "get_signatures": _get_signatures,
            "get_capabilities": _get_capabilities,
            "get_iocs": _get_iocs,
            "get_sample_lineage": _get_sample_lineage,
        }
        if tool_name in db_tools:
            return db_tools[tool_name](args, session)

        # These four answer from `report`, which the router loaded for THIS
        # session's analysis, and from that analysis's CAPE task id. They cannot
        # serve another analysis, so their schemas no longer accept an id. Any
        # model still sending one — from an older transcript, or copied out of a
        # search_* result — is refused rather than quietly handed the session's
        # own data under someone else's id, which is how a false cross-analysis
        # correlation gets made.
        if tool_name in _CURRENT_ANALYSIS_TOOLS:
            requested = args.get("analysis_id")
            if requested is not None and requested != analysis_id:
                return {"error": (
                    f"{tool_name} only serves the current analysis ({analysis_id}); "
                    f"it cannot fetch analysis {requested}. Use the database tools "
                    f"(get_iocs, get_network_events, get_signatures, "
                    f"get_capabilities, get_sample_lineage) for other analyses."
                )}

        if tool_name == "get_cape_payloads":
            return _get_cape_payloads(args, report)
        if tool_name == "read_payload":
            return _read_payload(args, report)
        if tool_name == "get_pcap_summary":
            return _get_pcap_summary(args, report)
        if tool_name == "get_api_traces":
            return _get_api_traces(args, report)
        if tool_name == "run_python":
            return _run_python(args, report)
        if tool_name == "pin_finding":
            return _pin_finding(args)

        return {"error": f"Unknown tool: {tool_name}"}
    except Exception as e:
        # Full detail (which can carry filesystem paths / host info) goes to the
        # server log only; the model/analyst gets the exception type, not its message.
        log.exception("Tool %s failed", tool_name)
        return {"error": f"{tool_name} failed ({type(e).__name__})"}


# ---------------------------------------------------------------------------
# DB tools (read-only SELECTs)
# ---------------------------------------------------------------------------


def _search_iocs(args: dict, session: Session) -> dict:
    # The optional type filter is always bound (NULL = no filter) rather than
    # concatenated, so the query is a single static string — no SQL built from
    # string fragments.
    sql = text(
        """
        SELECT DISTINCT a.id, a.malware_family_guess, a.severity,
               iv.type, iv.value, ai.source_stage
        FROM analysis_iocs ai
        JOIN ioc_values iv ON ai.ioc_id = iv.id
        JOIN analyses a ON ai.analysis_id = a.id
        WHERE iv.value ILIKE :pattern
          AND (:ioc_type IS NULL OR iv.type = :ioc_type)
        ORDER BY a.id DESC LIMIT 50
        """
    )
    params: dict = {
        "pattern": f"%{args['value']}%",
        "ioc_type": args.get("type"),
    }
    rows = session.exec(sql.bindparams(**params)).all()
    return {
        "matches": [
            {
                "analysis_id": r[0],
                "family": r[1],
                "severity": r[2],
                "ioc_type": r[3],
                "ioc_value": r[4],
                "source_stage": r[5],
            }
            for r in rows
        ],
        "count": len(rows),
    }


def _search_techniques(args: dict, session: Session) -> dict:
    sql = text(
        """
        SELECT a.id, a.malware_family_guess, a.severity,
               tv.technique_id, tv.technique_name, tv.tactics, at2.source_stage
        FROM analysis_techniques at2
        JOIN technique_values tv ON at2.technique_id = tv.id
        JOIN analyses a ON at2.analysis_id = a.id
        WHERE tv.technique_id = :tid
        ORDER BY a.id DESC LIMIT 50
        """
    )
    rows = session.exec(sql.bindparams(tid=args["technique_id"])).all()
    return {
        "matches": [
            {
                "analysis_id": r[0],
                "family": r[1],
                "severity": r[2],
                "technique_id": r[3],
                "technique_name": r[4],
                "tactics": r[5],
                "source_stage": r[6],
            }
            for r in rows
        ],
        "count": len(rows),
    }


def _search_analyses(args: dict, session: Session) -> dict:
    sql = text(
        """
        SELECT a.id, s.sha256, s.filename, a.malware_family_guess,
               a.severity, CAST(a.malscore AS FLOAT), a.started_at
        FROM analyses a
        JOIN samples s ON s.id = a.sample_id
        WHERE s.sha256 ILIKE :pattern
           OR s.filename ILIKE :pattern
           OR a.malware_family_guess ILIKE :pattern
        ORDER BY a.started_at DESC LIMIT 20
        """
    )
    rows = session.exec(sql.bindparams(pattern=f"%{args['query']}%")).all()
    return {
        "matches": [
            {
                "analysis_id": r[0],
                "sha256": r[1],
                "filename": r[2],
                "family": r[3],
                "severity": r[4],
                "malscore": r[5],
                "started_at": r[6].isoformat() if r[6] else None,
            }
            for r in rows
        ],
        "count": len(rows),
    }


def _get_network_events(args: dict, session: Session) -> dict:
    # Schema columns: id, analysis_id, event_type, dns_query, dns_type,
    # dns_answers, http_method, http_url, http_host, http_status,
    # http_user_agent, src_ip, src_port, dst_ip, dst_port, attempts, timestamp
    # `attempts` is selected because without it a tcp row is ambiguous: NULL
    # means one connection, a number means a destination reached that many
    # times, and an investigator counting rows across that boundary would be
    # comparing two different things (#488).
    # Optional event_type filter bound as NULL = no filter (static query).
    sql = text(
        """
        SELECT event_type, dns_query, dns_type, dns_answers,
               http_method, http_url, http_host, http_status, http_user_agent,
               src_ip, src_port, dst_ip, dst_port, attempts, timestamp
        FROM network_events
        WHERE analysis_id = :aid
          AND (:etype IS NULL OR event_type = :etype)
        ORDER BY timestamp ASC NULLS LAST LIMIT 200
        """
    )
    params: dict = {"aid": args["analysis_id"], "etype": args.get("type")}
    rows = session.exec(sql.bindparams(**params)).all()
    return {
        "events": [
            {
                "event_type": r[0],
                "dns_query": r[1],
                "dns_type": r[2],
                "dns_answers": r[3],
                "http_method": r[4],
                "http_url": r[5],
                "http_host": r[6],
                "http_status": r[7],
                "http_user_agent": r[8],
                "src_ip": r[9],
                "src_port": r[10],
                "dst_ip": r[11],
                "dst_port": r[12],
                "attempts": r[13],
                "timestamp": r[14].isoformat() if r[14] else None,
            }
            for r in rows
        ],
        "count": len(rows),
    }


def _get_signatures(args: dict, session: Session) -> dict:
    # Schema columns: id, analysis_id, name, severity, description, source_stage
    sql = text(
        """
        SELECT name, severity, description, source_stage
        FROM signatures
        WHERE analysis_id = :aid
        ORDER BY severity DESC LIMIT 200
        """
    )
    rows = session.exec(sql.bindparams(aid=args["analysis_id"])).all()
    return {
        "signatures": [
            {
                "name": r[0],
                "severity": r[1],
                "description": r[2],
                "source_stage": r[3],
            }
            for r in rows
        ],
        "count": len(rows),
    }


def _get_capabilities(args: dict, session: Session) -> dict:
    # Schema columns: id, analysis_id, description, source_stage, created_at
    sql = text(
        """
        SELECT description, source_stage
        FROM capabilities
        WHERE analysis_id = :aid
        ORDER BY id ASC LIMIT 500
        """
    )
    rows = session.exec(sql.bindparams(aid=args["analysis_id"])).all()
    return {
        "capabilities": [
            {"description": r[0], "source_stage": r[1]}
            for r in rows
        ],
        "count": len(rows),
    }


def _get_iocs(args: dict, session: Session) -> dict:
    # Optional type filter bound as NULL = no filter (static query).
    sql = text(
        """
        SELECT iv.type, iv.value, ai.source_stage, ai.confidence, ai.context
        FROM analysis_iocs ai
        JOIN ioc_values iv ON ai.ioc_id = iv.id
        WHERE ai.analysis_id = :aid
          AND (:ioc_type IS NULL OR iv.type = :ioc_type)
        ORDER BY iv.type, iv.value LIMIT 500
        """
    )
    params: dict = {"aid": args["analysis_id"], "ioc_type": args.get("type")}
    rows = session.exec(sql.bindparams(**params)).all()
    return {
        "iocs": [
            {
                "type": r[0],
                "value": r[1],
                "source_stage": r[2],
                "confidence": r[3],
                "context": r[4],
            }
            for r in rows
        ],
        "count": len(rows),
    }


def _get_sample_lineage(args: dict, session: Session) -> dict:
    # sample_relationships uses parent_id / child_id (both FK to samples.id)
    # analyses.sample_id links the analysis to its sample
    sql = text(
        """
        SELECT
            p.sha256 AS parent_sha256,
            p.filename AS parent_filename,
            c.sha256 AS child_sha256,
            c.filename AS child_filename,
            sr.relationship,
            sr.context,
            sr.discovered_at
        FROM analyses a
        JOIN sample_relationships sr
            ON sr.parent_id = a.sample_id OR sr.child_id = a.sample_id
        JOIN samples p ON p.id = sr.parent_id
        JOIN samples c ON c.id = sr.child_id
        WHERE a.id = :aid
        ORDER BY sr.discovered_at ASC LIMIT 100
        """
    )
    rows = session.exec(sql.bindparams(aid=args["analysis_id"])).all()
    return {
        "relationships": [
            {
                "parent_sha256": r[0],
                "parent_filename": r[1],
                "child_sha256": r[2],
                "child_filename": r[3],
                "relationship": r[4],
                "context": r[5],
                "discovered_at": r[6].isoformat() if r[6] else None,
            }
            for r in rows
        ],
        "count": len(rows),
    }


# ---------------------------------------------------------------------------
# Cape payload tools
# ---------------------------------------------------------------------------


def _cape_task_id(report: dict) -> str | None:
    """Extract the Cape task ID from the pipeline report JSON.

    `task_id` only. This used to try `cape.id` first, copied from the stages,
    where `cape_data` is CAPE's own task record and does have `id`. The
    pipeline's report["cape"] never has: no version of run-pipeline.py in the
    git history wrote it, and none of the 71 stored reports sampled for #409
    carries it.
    """
    cape = report.get("cape") or {}
    tid = cape.get("task_id")
    return str(tid) if tid else None


def _cape_task_expired(task_id: str) -> bool:
    """True when Cape no longer has a directory for the task at all.

    Cape's retention cron (roles/cape, #795) removes a task's directory, row
    and report together once it is older than the configured period. After
    that, ``find_payloads`` returns ``[]`` for the task exactly as it does for
    one that extracted nothing, and the agent would be told "no payloads" about
    a sample that may well have dropped some. "The data is gone" has to be its
    own answer, for the same reason an unreadable tree is (#385).

    Only the task directory's absence is checked here; the shared helpers keep
    their "absent task is empty" contract for callers that run while the
    directory is being written.
    """
    if not is_safe_task_id(task_id):
        return False
    try:
        return not (CAPE_STORAGE / task_id).exists()
    except OSError:
        return False


_EXPIRED_ERROR = (
    "Cape's data for task {task_id} is no longer on disk: Cape keeps an analysis "
    "for a limited time and this one is past it, so whether this sample extracted "
    "payloads is unknown. Do not treat it as evidence of nothing being dropped."
)


def _resolve_payloads(report: dict) -> tuple[list[Payload] | None, dict | None]:
    """Return (payloads, None) on success, (None, error_dict) on failure.

    Both payload tools resolve through here, so the index get_cape_payloads
    hands out is the index read_payload resolves. They previously built their
    own lists — one enumerated before filtering out directories, the other
    after, so the two disagreed whenever a non-file entry was present.
    """
    task_id = _cape_task_id(report)
    if not task_id:
        return None, {"error": "No Cape task ID in report — sample may not have been detonated"}
    if _cape_task_expired(task_id):
        return None, {"error": _EXPIRED_ERROR.format(task_id=task_id)}
    try:
        payloads = find_payloads(task_id, storage=CAPE_STORAGE)
    except PayloadAccessError as exc:
        # Distinct from "extracted nothing": the agent must not conclude the
        # sample dropped no payloads when the truth is that we could not look.
        log.error("Cape payload access denied for task %s: %s", task_id, exc)
        return None, {"error": (
            "Cape's payload storage is not readable by the API service user, so "
            "whether this sample extracted payloads is unknown — this is a "
            "deployment permission problem, not a property of the sample. "
            "Do not treat it as evidence of nothing being dropped."
        )}
    if not payloads:
        return None, {"error": "Cape extracted no payloads during detonation of this sample"}
    return payloads, None


def _get_cape_payloads(args: dict, report: dict) -> dict:
    payloads, err = _resolve_payloads(report)
    if err:
        return err
    return {
        "payloads": [
            {"index": i, "filename": p.path.name, "size": p.size, "source_dir": p.source}
            for i, p in enumerate(payloads)
        ],
        "count": len(payloads),
        "task_id": _cape_task_id(report),
    }


def _read_payload(args: dict, report: dict) -> dict:
    payloads, err = _resolve_payloads(report)
    if err:
        return err

    idx = args["payload_index"]
    if idx < 0 or idx >= len(payloads):
        return {
            "error": (
                f"payload_index {idx} out of range — "
                f"{len(payloads)} payloads available (0–{len(payloads) - 1})"
            )
        }

    target = payloads[idx].path
    # stat + a bounded read. read_bytes() pulled the entire payload into the API
    # process to hand back 4KB of it; procdumps and memory-dumped payloads are
    # routinely hundreds of MB, and the only thing the full read contributed was
    # len(data), which stat() already knows.
    size = target.stat().st_size
    with target.open("rb") as fh:
        preview = fh.read(4096)
    return {
        "filename": target.name,
        "size": size,
        "hex_preview": preview.hex(),
        "truncated": size > 4096,
    }


def _get_pcap_summary(args: dict, report: dict) -> dict:
    pcap = report.get("pcap_analysis")
    if pcap is None:
        return {"error": "No pcap_analysis key in report — PCAP analysis may not have run"}

    # Cap to 50KB to avoid blowing up LLM context
    raw = json.dumps(pcap)
    if len(raw) > 51200:
        top_keys = {}
        for k, v in pcap.items():
            try:
                size = len(json.dumps(v))
            except (TypeError, ValueError):
                size = f"<unserializable: {type(v).__name__}>"
            top_keys[k] = f"<truncated — {size} bytes>"
        trimmed = {
            "note": "pcap_analysis exceeded 50KB — showing top-level keys only",
            "keys": top_keys,
        }
        # Zeek's logs alone pass 50KB on almost every run, which hid the IDS result
        # (or its failure) every time. It is small, so it stays.
        suricata = pcap.get("suricata") if isinstance(pcap, dict) else None
        if isinstance(suricata, dict) and len(json.dumps(suricata)) <= 20480:
            trimmed["suricata"] = suricata
        return trimmed
    return {"pcap_analysis": pcap}


def _trace_str(value: object, limit: int) -> str:
    s = value if isinstance(value, str) else ("" if value is None else str(value))
    return s[:limit]


def _trace_int(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _trace_counts(value: object, limit: int, needle: str = "") -> tuple[dict, int]:
    """(at most `limit` label->count pairs, how many matched before the cap)."""
    if not isinstance(value, dict):
        return {}, 0
    matched = [(k, v) for k, v in value.items()
               if isinstance(k, str) and _trace_int(v) is not None
               and (not needle or needle in k.lower())]
    matched.sort(key=lambda kv: -kv[1])
    return {_trace_str(k, _TRACE_MAX_LABEL_CHARS): v for k, v in matched[:limit]}, len(matched)


def _get_api_traces(args: dict, report: dict) -> dict:
    """Process tree and per-process API activity CAPE recorded (#406).

    Answers from report["cape"]["process_activity"], which the pipeline writes
    from CAPE's behaviour log. It previously read cape.behavior, which no
    producer wrote, and so answered "0 processes" for every analysis. The
    property that matters: when the data is absent this says so, and never
    answers as though the sample made no API calls.
    """
    cape = report.get("cape")
    cape = cape if isinstance(cape, dict) else {}
    activity = cape.get("process_activity")

    if not isinstance(activity, dict):
        status = cape.get("status")
        if status != "reported":
            return {"error": (
                f"CAPE produced no behavioural report for this analysis "
                f"(cape status: {status or 'absent'}). Process and API activity "
                f"is UNKNOWN, not zero — do not conclude the sample made no API calls."
            )}
        out: dict = {"error": (
            "Per-process API activity was not recorded in this analysis's stored "
            "report (it predates the process_activity summary, #406). This is "
            "missing data, not evidence that the sample made no API calls."
        )}
        det = cape.get("detonation")
        if isinstance(det, dict) and _trace_int(det.get("process_count")) is not None:
            out["cape_recorded_totals"] = {
                "process_count": det["process_count"],
                "api_calls_total": _trace_int(det.get("api_calls_total")),
                "detonation_tier": _trace_str(det.get("tier"), 32) or None,
            }
        return out

    raw_procs = activity.get("processes")
    raw_procs = [p for p in raw_procs if isinstance(p, dict)] if isinstance(raw_procs, list) else []

    proc_filter = (args.get("process") or "").strip().lower()
    api_filter = (args.get("api_filter") or "").strip().lower()

    # Both filters run BEFORE the display cap, so a process beyond the first N
    # is findable (the old loop sliced to 10 first, #404 lead 3). With an
    # api_filter, a process is kept only if it called a matching API -- or if
    # its stored API list was capped, because then "no match" is unknown.
    matched = []
    for proc in raw_procs:
        name = _trace_str(proc.get("name"), _TRACE_MAX_NAME_CHARS)
        pid = _trace_int(proc.get("pid"))
        if proc_filter and proc_filter not in name.lower() and proc_filter != str(pid):
            continue
        if api_filter:
            apis, apis_matched = _trace_counts(
                proc.get("apis"), _TRACE_MAX_APIS_FILTERED, api_filter)
            if not apis_matched and not proc.get("apis_truncated"):
                continue
        else:
            apis, apis_matched = _trace_counts(proc.get("apis"), _TRACE_MAX_APIS_SHOWN)
        matched.append((proc, name, pid, apis, apis_matched))

    shown = []
    for proc, name, pid, apis, apis_matched in matched[:_TRACE_MAX_PROCESSES_SHOWN]:
        categories, _ = _trace_counts(proc.get("categories"), _TRACE_MAX_CATEGORIES_SHOWN)
        entry = {
            "pid": pid,
            "ppid": _trace_int(proc.get("ppid")),
            "name": name,
            "command_line": _trace_str(proc.get("command_line"), _TRACE_MAX_CMDLINE_CHARS),
            "api_calls": _trace_int(proc.get("api_calls")),
            "categories": categories,
            "apis": apis,
            "apis_shown": len(apis),
            "apis_distinct": _trace_int(proc.get("apis_distinct")),
            # True when the pipeline's stored list was itself capped, so an API
            # absent from `apis` may still have been called.
            "apis_stored_truncated": bool(proc.get("apis_truncated")),
        }
        if api_filter:
            entry["apis_matching_filter"] = apis_matched
        if proc.get("truncated_fields"):
            entry["truncated_fields"] = proc.get("truncated_fields")
        shown.append(entry)

    result: dict = {
        "source": "CAPE behaviour log, summarised at pipeline time",
        "recorded_process_count": _trace_int(activity.get("process_count")),
        "recorded_api_calls_total": _trace_int(activity.get("api_calls_total")),
        "processes_matched": len(matched),
        "processes_shown": len(shown),
        "processes": shown,
    }
    if len(matched) > len(shown):
        result["processes_not_shown"] = len(matched) - len(shown)
    if activity.get("processes_truncated"):
        result["summary_truncated"] = True
        result["processes_omitted_from_summary"] = _trace_int(activity.get("processes_omitted"))
        result["note"] = (
            "The stored summary keeps only the first processes CAPE recorded; "
            "a process not found here may be among those omitted."
        )
    if result["recorded_process_count"] == 0:
        det = cape.get("detonation") if isinstance(cape.get("detonation"), dict) else {}
        result["note"] = (
            "CAPE recorded no processes. That usually means CAPE lost "
            "instrumentation, not that the sample did nothing"
            + (f" (detonation tier: {_trace_str(det.get('tier'), 32)})." if det.get("tier") else ".")
        )
    return result


# ---------------------------------------------------------------------------
# Python sandbox
# ---------------------------------------------------------------------------


def _run_python(args: dict, report: dict) -> dict:
    script = args["script"]
    if len(script.encode()) > settings.sandbox_max_script_bytes:
        kb = settings.sandbox_max_script_bytes // 1024
        return {"error": f"Script exceeds {kb}KB limit — shorten your script"}

    # shlex.split so that env-var values like "sudo -u pipeline /usr/local/bin/run-sandbox"
    # are split into a proper argv list rather than treated as a single executable name.
    cmd = shlex.split(settings.sandbox_cmd)

    # Mount Cape's extracted payloads if available — nothing extracted is not an
    # error. The whole task directory goes in, not one payload subdir: --data
    # maps to a fixed /data inside the container, so it cannot be repeated, and
    # payloads are spread across CAPE/, files/ and procdump/ (#377). The task
    # directory is still inside run-sandbox's allowlist, and read-only.
    # Mount ONLY the payload directories, each at /data/<name>. The whole task
    # directory used to go in — 76MB of pcaps, memory dumps, evtx and the full
    # Cape report — into the container where LLM-authored code runs, when the
    # sandbox exists to work on payloads (#392). The names match the source
    # directories, so in-container paths are unchanged from that mount.
    #
    # payload_dirs raises on an unreadable storage tree; that must not take down
    # the whole tool, since the sandbox is still useful without a data mount.
    task_id = _cape_task_id(report)
    try:
        if task_id and _cape_task_expired(task_id):
            log.info("Cape task %s is past retention; sandbox runs without a data mount", task_id)
            data_dirs = []
        else:
            data_dirs = payload_dirs(task_id, storage=CAPE_STORAGE) if task_id else []
    except (PayloadAccessError, OSError) as exc:
        log.warning("Cannot read Cape payload dirs for task %s: %s", task_id, exc)
        data_dirs = []
    for d in data_dirs:
        cmd += ["--data-as", f"{d.name}={d}"]

    # Outer backstop = the container's own timeout + 10s margin. The container
    # (run-sandbox, python_sandbox_container_timeout) is the authoritative limit;
    # this just ensures the subprocess can't hang past it.
    outer_timeout = settings.sandbox_timeout_seconds + 10

    try:
        result = subprocess.run(
            cmd,
            input=script,
            capture_output=True,
            text=True,
            timeout=outer_timeout,
        )
    except subprocess.TimeoutExpired:
        return {"error": f"Sandbox timed out (>{outer_timeout}s)"}

    out = result.stdout
    err = result.stderr

    # Cap output sizes
    if len(out) > 1_048_576:
        out = out[:1_048_576] + "\n[output truncated at 1MB]"
    if err and len(err) > 10240:
        err = err[:10240] + "\n[stderr truncated at 10KB]"

    response: dict = {"stdout": out, "exit_code": result.returncode}
    if err:
        response["stderr"] = err
    return response


# ---------------------------------------------------------------------------
# Ghidra tools
# ---------------------------------------------------------------------------


def _ghidra_tool(tool_name: str, args: dict, report: dict) -> dict:
    ghidra = report.get("ghidra") or {}
    project_dir = ghidra.get("project_dir")
    program_name = ghidra.get("program_name")

    if not project_dir or not program_name:
        return {
            "error": (
                "Ghidra project not available — either the Ghidra stage did not run "
                "or the project was not persisted in the report"
            )
        }

    if not Path(project_dir).is_dir():
        return {
            "error": (
                f"Ghidra project directory not found on disk: {project_dir}. "
                "The analysis host may differ from the API host."
            )
        }

    # shlex.split so that env-var values like "sudo -u pipeline /usr/local/bin/run-ghidra"
    # are split into a proper argv list rather than treated as a single executable name.
    cmd = shlex.split(settings.ghidra_cmd) + [
        "--tool", project_dir, program_name,
        tool_name,
        json.dumps(args),
    ]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=130,
        )
    except subprocess.TimeoutExpired:
        return {"error": f"Ghidra tool {tool_name} timed out after 130 seconds"}

    if result.returncode != 0:
        return {
            "error": f"Ghidra exited {result.returncode}",
            "stderr": result.stderr[:4096] if result.stderr else "",
        }

    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        return {
            "error": f"Ghidra returned non-JSON output: {exc}",
            "raw": result.stdout[:2048],
        }


# ---------------------------------------------------------------------------
# pin_finding — proposal only, no DB write
# ---------------------------------------------------------------------------


def _pin_finding(args: dict) -> dict:
    valid_types = {"ioc", "technique", "note"}
    pin_type = args.get("type")
    if pin_type not in valid_types:
        return {
            "error": (
                f"Invalid type '{pin_type}'. Must be one of: "
                + ", ".join(sorted(valid_types))
            )
        }

    if pin_type == "ioc" and not args.get("ioc_type"):
        return {
            "error": (
                "ioc_type is required when type=ioc. "
                "Provide one of: ipv4-addr, domain-name, url, "
                "file:hashes.SHA-256, mutex, etc."
            )
        }

    return {
        "status": "proposed",
        "awaiting_confirmation": True,
        "type": pin_type,
        "value": args["value"],
        "ioc_type": args.get("ioc_type"),
        "context": args["context"],
    }
