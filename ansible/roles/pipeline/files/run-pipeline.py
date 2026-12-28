#!/opt/pipeline/venv/bin/python
"""
Pipeline orchestrator — runs the five-stage malware analysis pipeline.

Stage 1: Triage (always) — containerized YARA/ssdeep/FLOSS via run-triage
Stage 2: Dynamic (always) — submit to Cape API, poll until complete
Stage 3: Memory forensics (triggered) — Volatility 3
Stage 4: Static deep-dive (triggered) — Ghidra headless on dropped PEs
Stage 4.5: LLM interpretation (optional) — agentic Claude analysis of Ghidra output

Usage:
  run-pipeline <sample_path>
  run-pipeline <sample_path> --task-id <id>

Output: /opt/pipeline/reports/<task_id>/report.json

Author: Christopher Shaiman
License: Apache 2.0
"""

import argparse
import hashlib
import json
import logging
import os
import random
import re
import subprocess
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from db_ingest import ingest_to_db, mark_pdf_generated
from ioc_extract import extract_iocs, map_iocs_to_techniques
from lamware_pipeline.cape_guest import derive_machine, machine_of, verify_ran_on
from lamware_pipeline.config import LOCAL_PROFILE, MODEL_FIELDS, PipelineConfig
from lamware_pipeline.correlation import (
    build_mitre_mapping,
    calculate_severity,
    cross_correlate,
    determine_family,
)
from lamware_pipeline.llm_cost import litellm_spend_fetcher, resolve_run_cost
from lamware_pipeline.llm_result import llm_stage_error, llm_stage_unparsed
from lamware_pipeline.report_depth import bound_report_depth
from lamware_pipeline.report_depth import describe as describe_depth_cut
from lamware_shared import safe_write
from pipeline_status import (
    complete_pipeline,
    create_analysis_row,
    reconcile_stale_running,
    update_stage,
)
from stages.cape import (
    CAPE_FREESPACE_FLOOR_MB,
    CapeNotScheduling,
    cape_storage_shortfall_mb,
    derive_filename,
    extract_cape_intel,
    get_cape_signatures,
    poll_cape_task,
    submit_to_cape,
)
from stages.correlated_evidence import evidence_for_interpret
from stages.dotnet import (
    analyse_dotnet_extractions,
    find_dotnet_extractions,
    is_dotnet_binary,
    run_dotnet_analysis,
)
from stages.dotnet_agentic import build_dotnet_interpret_init, dotnet_input_record
from stages.dotnet_tools import is_agentic_dotnet
from stages.ghidra import (
    ROUTED_FLAGS,
    make_ghidra_verifier,
    native_input_record,
    run_ghidra,
    select_native_target,
    select_payload_target,
    should_run_ghidra,
)
from stages.go import is_go_binary, run_go_analysis
from stages.interpret import run_interpret, run_plain_english, run_summarize
from stages.java import is_java_binary, run_java_analysis
from stages.office import is_office_document, run_office_analysis
from stages.pcap import get_cape_pcap, run_pcap_analysis
from stages.powershell import (
    extract_powershell_from_cape,
    is_powershell_script,
    run_powershell_analysis,
)
from stages.pyinstaller import is_pyinstaller_binary, run_pyinstaller_analysis
from stages.script_analysis import is_text_script, read_script_source
from stages.single_shot_init import (
    CONTAINER_SOURCE_CAP,
    build_go_init,
    build_ps_init,
    capped,
)
from stages.triage import (
    derive_package_from_triage,
    derive_tags_from_triage,
    run_triage,
    triage_error,
)
from stages.volatility import (
    run_volatility,
    scan_shellcode_artifacts,
    should_run_volatility,
)

# -------------------------------------------------------------------------
# Logging
# -------------------------------------------------------------------------

log = logging.getLogger("pipeline")



# MITRE ATT&CK technique id, as the summary model must give it (M9).
_TECHNIQUE_ID = re.compile(r"T\d{4}(?:\.\d{3})?")

def setup_logging(verbose: bool = False) -> None:
    """Configure logging to stderr. Call add_file_logging() later for per-task log files."""
    level = logging.DEBUG if verbose else logging.INFO
    fmt = "%(asctime)s %(levelname)s %(message)s"
    datefmt = "%H:%M:%S"
    logging.basicConfig(level=level, format=fmt, datefmt=datefmt,
                        handlers=[logging.StreamHandler(sys.stderr)])


def add_file_logging(log_dir: Path) -> None:
    """Add a per-task file handler once the output directory is known."""
    log_dir.mkdir(parents=True, exist_ok=True)
    handler = logging.FileHandler(log_dir / "pipeline.log", encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s",
                                           datefmt="%H:%M:%S"))
    logging.getLogger().addHandler(handler)


# -------------------------------------------------------------------------
# Configuration
# -------------------------------------------------------------------------
# Non-secret values come from config.json (rendered by Ansible from config.json.j2)
# via PipelineConfig. CAPE_API_KEY is the one secret — it comes from the environment
# (the run-pipeline wrapper sources /opt/pipeline/pipeline.env; for a direct/local run,
# export CAPE_API_KEY yourself). main() guards a live run when it is unset.

CAPE_API_KEY = os.environ.get("CAPE_API_KEY", "")

_PIPELINE_CONFIG = PipelineConfig.load(
    os.environ.get("LAMWARE_PIPELINE_CONFIG", "/opt/pipeline/config.json")
)

# Analysis-tool command paths
CAPE_API_URL = _PIPELINE_CONFIG.cape_api_url
TRIAGE_CMD = _PIPELINE_CONFIG.triage_cmd
VOLATILITY_CMD = _PIPELINE_CONFIG.volatility_cmd
GHIDRA_CMD = _PIPELINE_CONFIG.ghidra_cmd
DOTNET_CMD = _PIPELINE_CONFIG.dotnet_cmd
GO_CMD = _PIPELINE_CONFIG.go_cmd
PYINSTALLER_CMD = _PIPELINE_CONFIG.pyinstaller_cmd
JAVA_CMD = _PIPELINE_CONFIG.java_cmd
OFFICE_CMD = _PIPELINE_CONFIG.office_cmd
POWERSHELL_CMD = _PIPELINE_CONFIG.powershell_cmd
SCREENSHOT_CMD = _PIPELINE_CONFIG.screenshot_cmd
PDF_CMD = _PIPELINE_CONFIG.pdf_cmd
INTERPRET_CMD = _PIPELINE_CONFIG.interpret_cmd
PCAP_CMD = _PIPELINE_CONFIG.pcap_cmd

# Interpret (LLM stage) — scalars + the INTERPRET_CONFIG dict (from the nested submodel)
INTERPRET_ENABLED = _PIPELINE_CONFIG.interpret_enabled
INTERPRET_TIMEOUT = _PIPELINE_CONFIG.interpret_timeout
FORCE_FINAL_GRACE = _PIPELINE_CONFIG.interpret_force_final_grace
SYNTHESIS_RESERVE = _PIPELINE_CONFIG.interpret_synthesis_reserve
INTERPRET_CONFIG = _PIPELINE_CONFIG.interpret.model_dump()
# The LLM profile of this run (ADR-036, ADR-038). main() replaces INTERPRET_CONFIG with
# the profile's before any stage runs; every stage reads INTERPRET_CONFIG at call time.
LLM_PROFILE = _PIPELINE_CONFIG.default_llm_profile
# How it was chosen: "default" (the deployment's default_llm_profile) or "flag".
LLM_PROFILE_SOURCE = "default"


def apply_llm_profile(name: str | None) -> None:
    """Point every LLM stage of this run at `name`'s models, or at the deployment's
    default profile when `name` is None. An unknown name stops the run (exit 1) with
    the defined names, before the sample is touched."""
    global INTERPRET_CONFIG, LLM_PROFILE, LLM_PROFILE_SOURCE
    source = "flag" if name else "default"
    name = name or _PIPELINE_CONFIG.default_llm_profile
    try:
        INTERPRET_CONFIG = _PIPELINE_CONFIG.interpret_for(name).model_dump()
    except ValueError as exc:
        raise SystemExit(f"--llm-profile: {exc}") from None
    LLM_PROFILE, LLM_PROFILE_SOURCE = name, source
    how = "the deployment's default" if source == "default" else "chosen for this run"
    if _PIPELINE_CONFIG.profile_is_cloud(name):
        log.warning("LLM profile %r (%s) is a CLOUD profile: this run sends prompts "
                    "(decompiled code, strings, behaviour) to %s", name, how,
                    ", ".join(sorted({INTERPRET_CONFIG[f] for f in MODEL_FIELDS})))
    elif name != LOCAL_PROFILE:
        log.info("LLM profile %r (%s): %s", name, how,
                 ", ".join(sorted({INTERPRET_CONFIG[f] for f in MODEL_FIELDS})))


def resolve_llm_cost(report: dict) -> dict:
    """LiteLLM's recorded cost of every model call this run made (ADR-037).

    Never fails the run: without the spend key, or with calls the spend log does not
    have, the record says so (`complete: false`) and db_ingest prices from its table.
    """
    key = os.environ.get("LAMWARE_LITELLM_SPEND_KEY", "")
    if not key:
        log.warning("  LLM cost: LAMWARE_LITELLM_SPEND_KEY is not set; priced from the rate table")
        return {"source": "litellm", "complete": False, "error": "no spend key"}
    cost = resolve_run_cost(report, litellm_spend_fetcher(_PIPELINE_CONFIG.litellm_socket, key))
    log.info("  LLM cost (LiteLLM): $%.6f over %d call(s)%s", cost["usd"], cost["calls"],
             "" if cost["complete"] else
             f"; INCOMPLETE: {len(cost['unresolved_call_ids'])} unresolved, "
             f"stages without ids {cost['stages_without_call_ids']}")
    return cost


# The LLM stages, as report keys. A failure is the stage's own "error"; the agentic
# stage can also report one inside its analysis (#821).
LLM_STAGES = ("llm_interpretation", "evasion_analysis", "visual_analysis", "executive_summary")


def llm_failures(report: dict) -> list[str]:
    """The LLM stages that failed in this run, by name. Without the cloud fallback
    (ADR-038, amended 2026-11-28) a failing local model fails, and this is how that
    failure gets seen rather than only logged."""
    failed = []
    for key in LLM_STAGES:
        section = report.get(key)
        if not isinstance(section, dict):
            continue
        if llm_stage_error(section) or llm_stage_unparsed(section):
            # Unparsed (#938): raw text kept, every structured field lost. It used to
            # count as success: a summary with no severity, techniques or IOCs.
            failed.append(key)
        elif key == "executive_summary" and section.get("enabled") is not False \
                and not str(section.get("executive_summary") or "").strip():
            # No summary text, error or not: a reply cut off before the field, or one
            # that never parsed, used to pass as a summary with nothing in it (#908).
            failed.append(key)
    if report.get("plain_english_error"):
        failed.append("plain_english")
    return failed


def alert_llm_failures(report: dict, task_id: str, failed: list[str]) -> bool:
    """Queue one ntfy alert naming the failed stages. It carries the report id, the
    stage names, the profile and the models: never the error text or anything else
    sample-derived (the topic may be public; same rule as pipeline-spool-run).
    Returns whether the alert was queued; never fails the run."""
    if not failed:
        return False
    models = ", ".join(sorted({INTERPRET_CONFIG[f] for f in MODEL_FIELDS}))
    message = (f"Report {task_id}: {', '.join(failed)} failed (profile {LLM_PROFILE}, "
               f"models {models}). The report records each error; no stage fell back to "
               f"another model.")
    try:
        r = subprocess.run(["python3", _PIPELINE_CONFIG.ntfy_enqueue, "lamware: LLM stage failed",
                            message, "--priority", "high", "--tags", "warning"],
                           capture_output=True, timeout=30)
        if r.returncode == 0:
            return True
        log.warning("LLM failure alert not queued (exit %s)", r.returncode)
    except (OSError, subprocess.TimeoutExpired) as exc:
        log.warning("LLM failure alert not queued (%s)", type(exc).__name__)
    return False


def llm_profile_record() -> dict:
    """What this run's report says about its LLM: the profile, cloud or not, and models."""
    return {"name": LLM_PROFILE, "cloud": _PIPELINE_CONFIG.profile_is_cloud(LLM_PROFILE),
            "chosen_by": LLM_PROFILE_SOURCE,
            "models": {f: INTERPRET_CONFIG[f] for f in MODEL_FIELDS}}
# Behavioural evidence for the agentic RE agent (#674); false is the old behaviour.
CORRELATED_EVIDENCE = _PIPELINE_CONFIG.interpret_correlated_evidence

# Cape + report-output scalars
REPORTS_DIR = Path(_PIPELINE_CONFIG.reports_dir)
CAPE_POLL_INTERVAL = _PIPELINE_CONFIG.cape_poll_interval
CAPE_TIMEOUT = _PIPELINE_CONFIG.cape_timeout
CAPE_MACHINE = _PIPELINE_CONFIG.cape_machine
CAPE_OFFICE_MACHINE = _PIPELINE_CONFIG.cape_office_machine
CAPE_MEMORY_DUMP = _PIPELINE_CONFIG.cape_memory_dump

# Malfind shellcode analysis config (Phase 1)
MALFIND_ENABLED = _PIPELINE_CONFIG.malfind_enabled
MALFIND_MAX_CANDIDATES = _PIPELINE_CONFIG.malfind_max_candidates
MALFIND_MIN_SIZE = _PIPELINE_CONFIG.malfind_min_size
MALFIND_MAX_SIZE = _PIPELINE_CONFIG.malfind_max_size
MALFIND_MIN_SCORE = _PIPELINE_CONFIG.malfind_min_score
MALFIND_BENIGN_PROCESSES = _PIPELINE_CONFIG.malfind_benign_processes

# PCAP analysis config
PCAP_ENABLED = _PIPELINE_CONFIG.pcap_enabled
PCAP_TIMEOUT = _PIPELINE_CONFIG.pcap_timeout

# Evasion hunter — LLM analysis of low-activity samples
EVASION_HUNTER_ENABLED = _PIPELINE_CONFIG.evasion_hunter_enabled
EVASION_MAX_SIGNATURES = _PIPELINE_CONFIG.evasion_max_signatures
EVASION_MIN_BINARY_SIZE = _PIPELINE_CONFIG.evasion_min_binary_size

# Volatility performance — ramdisk and parallel execution
VOLATILITY_PARALLEL_WORKERS = _PIPELINE_CONFIG.volatility_parallel_workers

# Volatility trigger signatures — Cape signature names that trigger Stage 3
VOLATILITY_TRIGGERS = _PIPELINE_CONFIG.volatility_triggers

# Standard Volatility plugins (always run when triggered)
VOLATILITY_STANDARD_PLUGINS = [
    "windows.psscan",
    "windows.pstree",
    "windows.malfind",
    "windows.cmdline",
    # windows.netscan removed (#469). It picks structure definitions by Windows
    # build, tops out at 20348, and these guests are build 26100 — so it scanned
    # with Server 2022 offsets, returned 0 rows on every run since this platform
    # was built, and logged success. ~46s per triggered analysis for a
    # guaranteed empty result. Upstream has no table for any Windows 11 build,
    # so this is not waiting on an upgrade.
    "windows.dlllist",
]

# Extra plugins mapped by trigger category
VOLATILITY_EXTRA_PLUGINS = _PIPELINE_CONFIG.volatility_extra_plugins


# -------------------------------------------------------------------------
# Report output
# -------------------------------------------------------------------------

CANONICAL_REPORT = "report.json"


def bound_and_log_depth(report: dict) -> None:
    """Bound the report's nesting depth in place, and log it when that cut
    anything (#702; see lamware_pipeline.report_depth)."""
    line = describe_depth_cut(bound_report_depth(report))
    if line:
        log.warning("[!] %s", line)


def write_json_atomic(path: Path, data: dict) -> None:
    """Write ``data`` as JSON to ``path`` so no reader ever sees a partial file.

    ``open("w")`` truncates first and writes second, so a crash, a full disk or
    an exception inside ``json.dump`` left a truncated report.json where the
    previous one had been (#405). Writing a sibling temp file and
    ``os.replace``-ing it over the target means the destination holds either
    the old bytes or the new ones, never a prefix of the new. The temp file is
    in the same directory because ``os.replace`` is only atomic within one
    filesystem.
    """
    # Via safe_write: the temp name used to be the predictable
    # `.<name>.<pid>.tmp`, opened with a plain open("w"), in a directory every
    # lamware member can write. A link planted at that name was written through,
    # then os.replace'd over report.json.
    safe_write.write_text(path, json.dumps(data, indent=2, default=str), root=path.parent)


def write_report(task_id: str, report: dict, reports_dir: Path,
                 name: str = CANONICAL_REPORT) -> Path:
    """Write a report into the task's directory, atomically.

    ``name`` defaults to the canonical report.json, which only the live
    pipeline writes. A replay passes its own ``report.replay-<stamp>.json`` so
    the evidence from the original run is never the file being replaced.

    The report is depth-bounded first, in place (#702): json.dump with indent
    raised RecursionError from a pstree 495 processes deep, so report.json was
    never written and ingest_to_db, which runs after this, never ran. In place
    so the database row gets the same report the file holds; whatever was
    removed is named in ``report["depth_truncated"]``.
    """
    bound_and_log_depth(report)
    report_dir = reports_dir / task_id
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / name
    write_json_atomic(report_path, report)
    return report_path


def replay_output_names(replayed_at: datetime) -> tuple[str, str]:
    """Return (json_name, pdf_name) for a replay started at ``replayed_at``.

    Microseconds are in the stamp so two replays of one task in the same second
    do not land on the same file — that would be #405 again, one level down.
    """
    stamp = replayed_at.strftime("%Y%m%dT%H%M%S%fZ")
    return f"report.replay-{stamp}.json", f"report.replay-{stamp}.pdf"


def _scan_candidate_artifacts(path: Path, candidate: dict) -> dict:
    """Scan one region's bytes; a failure is recorded on that candidate.

    The bytes are the sample's (#678). An exception here used to propagate out
    of Stage 2.5 — no handler sits around it in run_pipeline — and end the run
    after CAPE had finished, for every region after the failing one too.
    """
    artifacts, error = scan_shellcode_artifacts(path)
    if error:
        candidate["shellcode_artifacts_error"] = error
        log.warning("    [!] artifact scan failed on %s: %s", path.name, error)
    return artifacts


def build_cape_injection_candidates(report: dict) -> list[dict]:
    """Stage 2.5: candidates from CAPE's injection buffers and large payloads.

    Cape captures the exact bytes written during cross-process injection.
    These are ground truth — no need for Volatility to find them. Each buffer
    and payload is scanned for artifacts; one that cannot be scanned keeps its
    candidate, with `shellcode_artifacts_error` saying why.
    """
    cape_injection_candidates = []
    injection_bufs = report.get("cape", {}).get("injection_buffers", [])
    if injection_bufs:
        log.info("\n[Stage 2.5] Processing %s Cape injection buffer(s)...", len(injection_bufs))
        for inj in injection_bufs:
            buf_path = Path(inj["path"])
            if not buf_path.exists():
                continue
            size = inj["size"]
            candidate = {
                "source": "cape_injection",
                "source_pid": inj["source_pid"],
                "source_process": inj["source_process"],
                "pid": inj["target_pid"],
                "process": f"target_of_{inj['source_process']}",
                "injection_address": inj["injection_address"],
                "region_size": size,
                "path": buf_path,
                "cape_confirmed": True,
            }
            # Artifact extraction on all buffers
            artifacts = _scan_candidate_artifacts(buf_path, candidate)
            candidate["shellcode_artifacts"] = artifacts
            api_count = len(artifacts.get("resolved_apis", []))
            path_count = len(artifacts.get("file_paths", []))
            log.info("    %s → pid %s at %s: %s bytes, %s APIs, %s paths", inj['source_process'], inj['target_pid'], inj['injection_address'], size, api_count, path_count)

            # >= 1KB: send to Ghidra + LLM for decompilation
            if size >= 1024:
                candidate["analyze_with_ghidra"] = True
                log.info("      → Queued for Ghidra + LLM analysis (%s bytes)", size)
            else:
                candidate["analyze_with_ghidra"] = False
                log.info("      → Artifact extraction only (%s bytes, < 1KB)", size)

            cape_injection_candidates.append(candidate)

    # Also process Cape's large extracted payloads (unpacked shellcode, > 1KB)
    large_payloads = report.get("cape", {}).get("large_payloads", [])
    if large_payloads:
        log.info("  Cape large payloads: %s (>= 1KB, queued for Ghidra + LLM)", len(large_payloads))
        for lp in large_payloads:
            lp_path = Path(lp["path"])
            if not lp_path.exists():
                continue
            candidate = {
                "source": "cape_payload",
                "pid": 0,
                "process": f"cape_{lp.get('cape_type', 'unknown')}",
                "injection_address": "N/A",
                "region_size": lp["size"],
                "path": lp_path,
                "cape_confirmed": True,
                "analyze_with_ghidra": lp["size"] >= 1024,
                "cape_type": lp.get("cape_type", "unknown"),
                "sha256": lp.get("sha256", ""),
            }
            artifacts = _scan_candidate_artifacts(lp_path, candidate)
            candidate["shellcode_artifacts"] = artifacts
            cape_injection_candidates.append(candidate)
            api_count = len(artifacts.get("resolved_apis", []))
            log.info("    %s (%s bytes, sha=%s...): %s APIs", lp.get('cape_type', '?'), lp['size'], lp['sha256'][:12], api_count)
    return cape_injection_candidates


# -------------------------------------------------------------------------
# Main pipeline
# -------------------------------------------------------------------------

def run_pipeline(sample_path: Path, task_id: str, original_name: str = "",
                  bazaar_family: str = "") -> dict:
    """Execute the multi-stage malware analysis pipeline."""
    import time as _time
    pipeline_start = _time.time()
    stage_timings = {}
    if bazaar_family:
        log.info("  MalwareBazaar family: %s", bazaar_family)

    # A run killed between its row's creation and its completion (reboot, OOM,
    # the intake runner's timeout) leaves the row 'running' forever (#802).
    # Reconcile those before creating this run's row.
    reconcile_stale_running()

    # Create DB row at pipeline start for real-time status tracking
    analysis_id_early = create_analysis_row(task_id, str(sample_path),
                                            filename=original_name)

    def stage_timer(name):
        """Context manager to time a pipeline stage and update status."""
        class Timer:
            def __enter__(self):
                self.start = _time.time()
                update_stage(analysis_id_early, name, "started")
                return self
            def __exit__(self, exc_type, exc_val, *args):
                elapsed = _time.time() - self.start
                stage_timings[name] = round(elapsed, 1)
                if exc_type:
                    update_stage(analysis_id_early, name, "failed",
                                detail=str(exc_val)[:200])
                    log.info("  [%s FAILED in %.0fs]", name, elapsed)
                else:
                    update_stage(analysis_id_early, name, "completed",
                                detail=f"{elapsed:.0f}s")
                    log.info("  [%s completed in %.0fs]", name, elapsed)
        return Timer()

    report = {
        "task_id": task_id,
        "sample": str(sample_path),
        "sample_name": original_name or sample_path.name,
        "started_at": datetime.now(UTC).isoformat(),
        "bazaar_family": bazaar_family,
        "llm_profile": llm_profile_record(),
    }

    output_dir = REPORTS_DIR / task_id
    output_dir.mkdir(parents=True, exist_ok=True)
    add_file_logging(output_dir)

    # Stage 1: Triage (always)
    log.info("\n[Stage 1] Triage: %s", report['sample_name'])
    with stage_timer("triage"):
        triage_result = run_triage(sample_path, output_dir, triage_cmd=TRIAGE_CMD)
        report.update(triage_result)
        _triage_err = triage_error(triage_result)
        if _triage_err:
            # Loud, because everything downstream degrades QUIETLY: Cape is given
            # no package (falls back to auto), no derived filename, and no guest
            # clock — the PE-timestamp anti-evasion needs pe_compile_timestamp.
            # An analysis produced this way is not comparable to one where triage
            # ran, and for five days nothing said so (#576).
            report.setdefault("stage_failures", []).append("triage")
            log.error("  [!!] TRIAGE DID NOT RUN: %s", _triage_err)
            log.error("       Cape gets no package and no guest clock. This "
                      "analysis is NOT comparable to one with triage working.")
        cape_tags = derive_tags_from_triage(triage_result)
        cape_package = derive_package_from_triage(triage_result, filename=original_name or sample_path.name)
        cape_filename = derive_filename(sample_path, cape_package, original_name)
        log.info("  Tags: %s", cape_tags)
        if cape_package:
            log.info("  Package: %s", cape_package)
        # BOTH names, because they now differ: the guest sees a sha256 stem so
        # our curation label cannot reach the behavioural evidence (#634), while
        # the analyst-facing name stays in report["sample_name"].
        _shown = original_name or sample_path.name
        log.info("  Filename (analyst): %s", _shown)
        log.info("  Filename (guest)  : %s", cape_filename)

    # Stage 2: Cape — skip for non-Windows binaries (ELF, Mach-O)
    _triage_mime = report.get("triage", {}).get("file_mime", "")
    _triage_ftype = report.get("triage", {}).get("file_type", "").lower()
    _skip_cape = (
        _triage_mime in ("application/x-mach-binary", "application/x-elf",
                         "application/x-sharedlib", "application/x-executable",
                         "application/x-pie-executable")
        or "elf " in _triage_ftype
        or "mach-o" in _triage_ftype
    )

    _cape_start = _time.time()
    if _skip_cape:
        log.info("\n[Stage 2] Cape: skipped — non-Windows binary (%s)", _triage_mime or _triage_ftype)
        report["cape"] = {"status": "skipped", "reason": f"non-Windows binary: {_triage_mime or _triage_ftype}"}
        cape_data = {}
    else:
        # Calculate guest VM clock from PE compile timestamp to defeat date/time evasion
        cape_clock = ""
        pe_timestamp = report.get("triage", {}).get("pe_compile_timestamp")
        if pe_timestamp:
            try:
                compile_dt = datetime.fromisoformat(pe_timestamp)
                # Set clock to compile time + 7-30 days (plausible execution window)
                offset_days = random.randint(7, 30)  # nosec B311 — jitter for sandbox guest-clock anti-evasion, not security/crypto
                guest_dt = compile_dt + timedelta(days=offset_days)
                # Don't set clock to the future
                now = datetime.now(UTC)
                if guest_dt > now:
                    guest_dt = now - timedelta(days=random.randint(1, 7))  # nosec B311 — jitter for sandbox guest-clock anti-evasion, not security/crypto
                cape_clock = guest_dt.strftime("%m/%d/%Y %H:%M:%S")
                log.info("  Guest clock: %s (PE compiled %s, +%sd)", cape_clock, pe_timestamp[:10], offset_days)
            except Exception as e:
                log.warning("  Could not calculate guest clock: %s", e)

        # Pin the guest. kvm.conf tags BOTH guests x64, so tags alone select
        # neither: unpinned, CAPE used whichever machine was free and the report
        # recorded nowhere which one ran the sample. Two runs of one sample could
        # differ for a reason that left no trace.
        cape_machine = derive_machine(cape_tags, CAPE_MACHINE, CAPE_OFFICE_MACHINE)
        log.info("\n[Stage 2] Cape: submitting with tags=%s, package=%s, machine=%s, memory_dump=%s", cape_tags, cape_package or 'auto', cape_machine, CAPE_MEMORY_DUMP)
        update_stage(analysis_id_early, "cape", "started")
        try:
            # CAPE's scheduler will not start a task while its storage is below
            # cuckoo.conf's free-space floor, and says nothing to the submitter
            # (#795). Refuse here, with the reason, rather than queue a task that
            # sits pending for the whole wait and comes back as a timeout.
            shortfall = cape_storage_shortfall_mb()
            if shortfall is not None:
                raise CapeNotScheduling(
                    f"CAPE's storage is {shortfall} MB below its "
                    f"{CAPE_FREESPACE_FLOOR_MB} MB free-space floor; the scheduler "
                    f"would not start the task (#795)")
            cape_task_id = submit_to_cape(
                sample_path,
                tags=cape_tags,
                package=cape_package,
                filename=cape_filename,
                custom=f"pipeline_task_id={task_id}",
                clock=cape_clock,
                machine=cape_machine,
                memory_dump=CAPE_MEMORY_DUMP,
            )
            log.info("  Cape task ID: %s", cape_task_id)
            cape_data = poll_cape_task(cape_task_id)
            # Which guest ACTUALLY ran it, read back from CAPE rather than
            # assumed from what we asked for. A pinned parameter that silently
            # stops being honoured is the failure this project keeps finding, so
            # it is recorded either way and flagged when it disagrees.
            ran_on = machine_of(cape_data)
            report["cape"] = {
                "task_id": cape_task_id,
                "status": cape_data.get("status", "unknown"),
                "machine_requested": cape_machine,
                "machine_ran_on": ran_on,
                "memory_dump_requested": CAPE_MEMORY_DUMP,
            }
            if cape_data.get("status") in ("timeout", "never_started"):
                report["cape"]["last_cape_status"] = cape_data.get("last_cape_status")
                report["cape"]["waited_seconds"] = cape_data.get("waited_seconds")
            if cape_data.get("status") == "reported":
                mismatch = verify_ran_on(cape_data, cape_machine)
                if mismatch:
                    log.warning("  [!] guest pin not honoured: %s", mismatch)
                    report["cape"]["machine_pin_warning"] = mismatch

            # Extract rich intelligence from Cape's full report
            if cape_data.get("status") == "reported":
                log.info("  Extracting Cape intelligence (signatures, network, configs)...")
                cape_intel = extract_cape_intel(cape_data, output_dir=output_dir)
                report["cape"].update(cape_intel)
                sig_count = len(cape_intel.get("signatures", []))
                ttp_count = len(cape_intel.get("mitre_ttps", []))
                net_keys = list(cape_intel.get("network", {}).keys())
                payloads = cape_intel.get("payloads_extracted", 0)
                injection_bufs = cape_intel.get("injection_buffers", [])
                mutex_count = len(cape_intel.get("mutex_iocs", []))
                log.info("  Signatures: %s, TTPs: %s, Network: %s, Payloads: %s, Mutexes: %s", sig_count, ttp_count, net_keys, payloads, mutex_count)
                if mutex_count:
                    for m in cape_intel["mutex_iocs"][:5]:
                        log.info("    Mutex: %s (%s by %s)", m['name'][:60], m['action'], m['process'])
                if injection_bufs:
                    log.info("  Injection buffers captured: %s", len(injection_bufs))
                    for inj in injection_bufs:
                        log.info("    %s (pid %s) → pid %s at %s (%s bytes)", inj['source_process'], inj['source_pid'], inj['target_pid'], inj['injection_address'], inj['size'])

        except CapeNotScheduling as e:
            log.error("  [!] Cape not submitted: %s", e)
            report["cape"] = {"task_id": None, "status": "never_started", "reason": str(e),
                              "machine_requested": cape_machine,
                              "memory_dump_requested": CAPE_MEMORY_DUMP}
            cape_data = {}
        except Exception as e:
            log.error("  [!] Cape submission failed: %s", e)
            report["cape"] = {"task_id": None, "status": "error", "error": str(e)}
            cape_data = {}
    stage_timings["cape"] = round(_time.time() - _cape_start, 1)
    update_stage(analysis_id_early, "cape", "completed", f"{stage_timings['cape']:.0f}s")
    log.info("  [cape completed in %.0fs]", stage_timings['cape'])

    # Stage 2.5: Process Cape injection buffers
    cape_injection_candidates = build_cape_injection_candidates(report)

    # Stage 2.7: PCAP analysis — Zeek + Suricata on Cape's network capture
    _pcap_start = _time.time()
    update_stage(analysis_id_early, "pcap", "started")
    cape_task_id = report.get("cape", {}).get("task_id")
    pcap_path = get_cape_pcap(cape_task_id) if PCAP_ENABLED else None
    if pcap_path:
        log.info("\n[Stage 2.7] PCAP Analysis: running Zeek + Suricata...")
        pcap_output_dir = str(output_dir / "pcap_analysis")
        pcap_result = run_pcap_analysis(
            pcap_path, pcap_output_dir, pcap_cmd=PCAP_CMD, timeout=PCAP_TIMEOUT,
        )
        report["pcap_analysis"] = pcap_result
        if pcap_result.get("error"):
            log.warning("%s", pcap_result['error'])
        else:
            zeek_summary = pcap_result.get("zeek", {}).get("summary", {})
            suricata_summary = pcap_result.get("suricata", {}).get("summary", {})
            log.info("  Zeek: %s connections, %s DNS, %s HTTP, %s TLS", zeek_summary.get('total_connections', 0), zeek_summary.get('dns_queries', 0), zeek_summary.get('http_transactions', 0), zeek_summary.get('tls_sessions', 0))
            suricata_error = pcap_result.get("suricata", {}).get("error")
            if suricata_error:
                log.warning("  Suricata: %s", suricata_error)
            alerts = suricata_summary.get('unique_alerts', 0)
            if alerts:
                log.info("  Suricata: %s unique alerts", alerts)
                for alert in pcap_result.get("suricata", {}).get("alerts", [])[:5]:
                    log.info("    [%s] %s", alert.get('severity', '?'), alert.get('signature', '?'))
    elif PCAP_ENABLED:
        report["pcap_analysis"] = {"skipped": True, "reason": "no PCAP available"}
    else:
        report["pcap_analysis"] = {"enabled": False}
    stage_timings["pcap"] = round(_time.time() - _pcap_start, 1)
    update_stage(analysis_id_early, "pcap", "completed", f"{stage_timings['pcap']:.0f}s")

    # Stage 3: Volatility (triggered by Cape signatures)
    _vol_start = _time.time()
    update_stage(analysis_id_early, "volatility", "started")
    log.info("\n[Stage 3] Volatility: checking triggers...")
    if should_run_volatility(cape_data, volatility_cmd=VOLATILITY_CMD,
                             volatility_triggers=VOLATILITY_TRIGGERS,
                             get_cape_signatures_fn=get_cape_signatures):
        # Say which it is. "Triggered — running Volatility 3" followed by a
        # report saying the stage was skipped is the same kind of mismatch the
        # stage's own return value was fixed for.
        if CAPE_MEMORY_DUMP:
            log.info("  Triggered — running Volatility 3")
        else:
            log.info("  Triggered, but skipping: memory dumps are disabled "
                     "(cape_memory_dump=false), so there is no dump to analyse")
        # Pass Cape's injection PIDs to guide malfind analysis
        cape_injection_pids = report.get("cape", {}).get("injection_pids", [])
        # The pids the correlation rule joins on, which come from a DIFFERENT
        # CAPE source than injection_pids and need not overlap it at all — on
        # 2026-09-19 they had no overlap and rule_shellcode_self_modified could
        # not resolve a single address (#614).
        cape_buffer_pids = sorted({
            b.get("target_pid") for b in (report.get("cape", {}).get("injection_buffers") or [])
            if b.get("target_pid")})
        if cape_injection_pids:
            log.info("  Cape identified injection PIDs: %s", cape_injection_pids)
        if set(cape_buffer_pids) - set(cape_injection_pids):
            log.info("  Injection-buffer target PIDs not in that list: %s", sorted(set(cape_buffer_pids) - set(cape_injection_pids)))

        import signal

        def _vol_timeout_handler(signum, frame):
            raise TimeoutError("Volatility stage timed out (45 min)")

        old_handler = signal.signal(signal.SIGALRM, _vol_timeout_handler)
        signal.alarm(2700)  # 45 minutes — covers copy + 7 plugins + malfind
        try:
            report["volatility"] = run_volatility(
                cape_data, output_dir,
                volatility_cmd=VOLATILITY_CMD,
                memory_dump_requested=CAPE_MEMORY_DUMP,
                volatility_triggers=VOLATILITY_TRIGGERS,
                volatility_standard_plugins=VOLATILITY_STANDARD_PLUGINS,
                volatility_extra_plugins=VOLATILITY_EXTRA_PLUGINS,
                malfind_enabled=MALFIND_ENABLED,
                malfind_min_size=MALFIND_MIN_SIZE,
                malfind_max_size=MALFIND_MAX_SIZE,
                malfind_min_score=MALFIND_MIN_SCORE,
                malfind_max_candidates=MALFIND_MAX_CANDIDATES,
                malfind_benign_processes=MALFIND_BENIGN_PROCESSES,
                get_cape_signatures_fn=get_cape_signatures,
                cape_injection_pids=cape_injection_pids,
                cape_buffer_pids=cape_buffer_pids,
                # Only genuine injection buffers, not Cape's extracted payloads.
                # This list holds both — "cape_injection" entries from
                # injection_buffers and "cape_payload" entries from
                # large_payloads — so len() > 0 set the flag for any sample that
                # merely dropped a payload, suppressing the malfind fallback for
                # samples that had no injection buffers at all.
                cape_has_injection_buffers=any(
                    c.get("source") == "cape_injection"
                    for c in cape_injection_candidates),
                parallel_workers=VOLATILITY_PARALLEL_WORKERS,
            )
        except TimeoutError:
            log.error("  [!] Volatility stage timed out after 45 minutes")
            report["volatility"] = {"triggered": True, "error": "timeout (45 min)"}
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, old_handler)
    else:
        # Explain why Volatility was skipped
        cape_sigs = get_cape_signatures(cape_data) if cape_data else []
        if not cape_data or cape_data.get("status") != "reported":
            reason = "Cape analysis not available"
        elif not Path(VOLATILITY_CMD).exists():
            reason = "Volatility container not installed"
        elif not cape_sigs:
            reason = "Cape reported no behavioral signatures"
        else:
            reason = (f"Cape signatures ({len(cape_sigs)}) did not match "
                      f"Volatility triggers. Triggers require: injection, "
                      f"hollowing, rootkit, persistence, or packing signatures")
        log.info("  Not triggered — %s", reason)
        report["volatility"] = {"triggered": False, "reason": reason}
    stage_timings["volatility"] = round(_time.time() - _vol_start, 1)
    update_stage(analysis_id_early, "volatility", "completed", f"{stage_timings['volatility']:.0f}s")

    # The cape and volatility sections are final here, and they are the two the
    # guest can nest arbitrarily deep (#702). Bounded now, not only at
    # write_report, because everything from here to the write serialises or
    # walks the whole report: run_summarize's json.dumps raises from 4,997
    # levels, which a pstree that parsed (limit 4,999) can reach, and that
    # raise sat outside any handler. Volatility's insights were computed from
    # the full plugin output inside run_volatility, before this.
    bound_and_log_depth(report)

    # Stage 3.5: Shellcode analysis (dump already extracted during Volatility stage)
    # The two-pass approach runs inside run_volatility: JSON filter right after
    # malfind, then targeted dump while the memory dump still exists.
    shellcode_candidates = []
    vol_data = report.get("volatility", {})
    selected_regions = vol_data.get("_malfind_selected", [])
    malfind_dump_dir_str = vol_data.get("_malfind_dump_dir", "")
    malfind_dump_dir = Path(malfind_dump_dir_str) if malfind_dump_dir_str else output_dir / "malfind_dumps"

    if selected_regions:
        log.info("\n[Stage 3.5] Shellcode analysis: %s candidates from malfind", len(selected_regions))

        # Match selected regions to their dump files for Ghidra analysis
        for region in selected_regions:
            file_output = region.get("file_output", "")
            if file_output:
                dump_file = malfind_dump_dir / file_output
                if dump_file.exists():
                    region["path"] = dump_file
            # Fallback: construct expected filename from PID and start address
            if "path" not in region:
                pattern = f"pid.{region['pid']}.vad.{region['start_vpn']}*"
                matches = list(malfind_dump_dir.glob(pattern))
                if matches:
                    region["path"] = matches[0]

        shellcode_candidates = [r for r in selected_regions if "path" in r]
        if len(shellcode_candidates) < len(selected_regions):
            missing = len(selected_regions) - len(shellcode_candidates)
            log.info("    [!] %s selected regions have no dump file", missing)

    # Merge Cape injection candidates with malfind candidates
    # Cape buffers are ground truth — they go first
    if cape_injection_candidates:
        all_candidates = cape_injection_candidates + shellcode_candidates
        log.info("\n  Total shellcode candidates: %s from Cape + %s from malfind", len(cape_injection_candidates), len(shellcode_candidates))
    else:
        all_candidates = shellcode_candidates
    shellcode_candidates = all_candidates

    # Memory dump cleanup is handled by a cape-owned cron job
    # (`cape-storage-maintenance`, hourly at :15, memory.dmp older than 60 min).
    #
    # The pipeline user intentionally does not have write access to CAPE
    # storage — that is a security boundary, not an oversight. analyses/<id>
    # is cape:lamware drwxr-s--- with an ACL granting lamware r-x, and deleting
    # a file requires write on the DIRECTORY, so `pipeline` cannot and must not.
    #
    # THIS HAS BEEN ADDED AND REMOVED TWICE. 8f126ee (2026-05-09) added a
    # pipeline-side delete; daaa7c3 (2026-05-15) removed it for the reason
    # above. #611 (2026-09-19) added it back and it failed on every run with
    # PermissionError — a reclaim path that never works is worse than none,
    # because it reads as belt-and-braces while doing nothing.
    #
    # test_pipeline_does_not_delete_cape_storage enforces this. If the disk
    # fills, change the CRON's schedule or age threshold; do not move deletion
    # across the boundary.

    # Stage 4: Static analysis (Ghidra for native PE, ILSpy for .NET)
    _ghidra_start = _time.time()
    update_stage(analysis_id_early, "ghidra", "started")

    # Check if this is an Office document — route to olevba
    if is_office_document(report):
        log.info("\n[Stage 4] Office document detected — running macro extraction...")
        office_result = run_office_analysis(sample_path, output_dir, office_cmd=OFFICE_CMD)
        report["office_analysis"] = office_result
        if office_result.get("analysis_success"):
            has_macros = office_result.get("has_macros", False)
            module_count = len(office_result.get("vba_modules", []))
            source_len = len(office_result.get("vba_source", ""))
            auto_exec = office_result.get("auto_exec_triggers", [])
            suspicious = len(office_result.get("suspicious_keywords", []))
            mraptor = office_result.get("mraptor_flags", {})
            if has_macros:
                log.info("  Macros: %s modules, %s chars VBA source", module_count, source_len)
                log.info("  Auto-exec: %s", ', '.join(auto_exec) if auto_exec else 'none')
                log.info("  Suspicious keywords: %s", suspicious)
                log.info("  mraptor: A=%s W=%s X=%s", 'Y' if mraptor.get('auto_exec') else 'N', 'Y' if mraptor.get('write') else 'N', 'Y' if mraptor.get('execute') else 'N')
                if office_result.get("xlm_detected"):
                    log.info("  XLM/Excel 4.0 macros detected (no deobfuscation)")
            else:
                log.info("  Valid Office document but no macros found")
        else:
            log.warning("olevba failed: %s", office_result.get('error', 'unknown'))

        report["ghidra"] = {"triggered": True, "office_routed": True,
                            "analyzed_files": []}
    elif is_powershell_script(report, str(sample_path)):
        log.info("\n[Stage 4] PowerShell script detected — running deobfuscation...")
        ps_result = run_powershell_analysis(sample_path, output_dir, powershell_cmd=POWERSHELL_CMD)
        report["powershell_analysis"] = ps_result
        if ps_result.get("analysis_success"):
            layer_count = ps_result.get("layer_count", 0)
            final_len = len(ps_result.get("final_decoded", ""))
            obfuscation = ps_result.get("obfuscation_techniques", [])
            deobf_ok = ps_result.get("deobfuscation_success", False)
            strings_count = len(ps_result.get("strings_of_interest", []))
            deobf = ps_result.get("deobfuscator") or "deobfuscator"
            if deobf_ok:
                log.info("  %s: %s layers, %s chars decoded", deobf, layer_count, final_len)
            else:
                # Visible, not silent: this said "PSDecode: failed (fallback)" on
                # every run for months because PSDecode was never installed (#766).
                log.warning("  %s: FAILED (%s); %s layers from the fallback decode only", deobf, ps_result.get('deobfuscation_error'), layer_count)
            if obfuscation:
                log.info("  Obfuscation: %s", ', '.join(obfuscation))
            log.info("  Interesting strings: %s", strings_count)
        else:
            log.warning("PowerShell analysis failed: %s", ps_result.get('error', 'unknown'))

        report["ghidra"] = {"triggered": True, "powershell_routed": True,
                            "analyzed_files": []}
    elif is_text_script(report, sample_path):
        script_result = read_script_source(sample_path, report)
        lang = script_result.get("source_language", "unknown")
        log.info("\n[Stage 4] Script file detected (%s) — extracting source...", lang)
        report["script_analysis"] = script_result
        if script_result.get("analysis_success"):
            patterns = script_result.get("detected_patterns", [])
            log.info("  Source: %s chars, language: %s", script_result['file_size'], lang)
            if patterns:
                log.info("  Detected patterns: %s", ', '.join(patterns))
            if script_result.get("truncated"):
                log.info("  Truncated at %s chars", script_result['truncated_at'])
        else:
            log.warning("Script source read failed: %s", script_result.get('error', 'unknown'))

        report["ghidra"] = {"triggered": True, "script_routed": True,
                            "analyzed_files": []}
    # Check if this is a .NET binary — route to ILSpy instead
    elif is_dotnet_binary(report):
        log.info("\n[Stage 4] .NET detected — running ILSpy decompilation...")
        dotnet_result = run_dotnet_analysis(
            sample_path, output_dir, dotnet_cmd=DOTNET_CMD)
        report["dotnet_analysis"] = dotnet_result
        if dotnet_result.get("analysis_success"):
            source_len = dotnet_result.get("decompilation", {}).get("source_length", 0)
            class_count = dotnet_result.get("class_count", 0)
            strings_count = len(dotnet_result.get("strings_of_interest", []))
            log.info("  Decompiled: %s chars C# source, %s classes, %s interesting strings", source_len, class_count, strings_count)
        else:
            log.warning("ILSpy failed: %s", dotnet_result.get('error', 'unknown'))

        report["ghidra"] = {"triggered": True, "dotnet_routed": True,
                            "analyzed_files": []}
    elif is_go_binary(report):
        log.info("\n[Stage 4] Go binary detected — running GoReSym analysis...")
        go_result = run_go_analysis(sample_path, output_dir, go_cmd=GO_CMD)
        report["go_analysis"] = go_result
        if go_result.get("analysis_success"):
            build = go_result.get("build_info", {})
            func_count = go_result.get("functions", {}).get("user_count", 0)
            pkg_count = len(go_result.get("packages", []))
            strings_count = len(go_result.get("strings_of_interest", []))
            log.info("  Go %s, %s user functions, %s packages, %s interesting strings", build.get('go_version', '?'), func_count, pkg_count, strings_count)
            report["ghidra"] = {"triggered": True, "go_routed": True,
                                "analyzed_files": []}
        else:
            # GoReSym failed — likely garble-obfuscated. Fall back to Ghidra
            # for raw pseudocode analysis without function name metadata.
            log.warning("GoReSym failed: %s", go_result.get('error', 'unknown'))
            log.info("  Falling back to Ghidra for obfuscated Go binary...")
            if should_run_ghidra(cape_data, sample_path, ghidra_cmd=GHIDRA_CMD,
                                 get_cape_signatures_fn=get_cape_signatures):
                report["ghidra"] = run_ghidra(
                    cape_data, output_dir, sample_path,
                    ghidra_cmd=GHIDRA_CMD,
                    get_cape_signatures_fn=get_cape_signatures,
                    shellcode_candidates=shellcode_candidates,
                )
                report["ghidra"]["go_goresym_failed"] = True
            else:
                # Force Ghidra even if not triggered — we need SOME analysis
                log.info("  Ghidra not triggered but forcing for Go fallback...")
                report["ghidra"] = run_ghidra(
                    cape_data, output_dir, sample_path,
                    ghidra_cmd=GHIDRA_CMD,
                    get_cape_signatures_fn=get_cape_signatures,
                    shellcode_candidates=shellcode_candidates,
                )
                report["ghidra"]["go_goresym_failed"] = True
    elif is_pyinstaller_binary(report, sample_path):
        log.info("\n[Stage 4] PyInstaller binary detected — extracting and decompiling...")
        pyinstaller_result = run_pyinstaller_analysis(
            sample_path, output_dir, pyinstaller_cmd=PYINSTALLER_CMD)
        report["pyinstaller_analysis"] = pyinstaller_result
        if pyinstaller_result.get("analysis_success"):
            source_len = pyinstaller_result.get("decompilation", {}).get("source_length", 0)
            bundled = pyinstaller_result.get("bundled_count", 0)
            strings_count = len(pyinstaller_result.get("strings_of_interest", []))
            py_ver = pyinstaller_result.get("python_version", "?")
            log.info("  Python %s, %s chars source, %s bundled files, %s interesting strings", py_ver, source_len, bundled, strings_count)
        else:
            log.warning("PyInstaller analysis failed: %s", pyinstaller_result.get('error', 'unknown'))

        report["ghidra"] = {"triggered": True, "pyinstaller_routed": True,
                            "analyzed_files": []}
    elif is_java_binary(report):
        log.info("\n[Stage 4] Java JAR detected — running CFR decompilation...")
        java_result = run_java_analysis(sample_path, output_dir, java_cmd=JAVA_CMD)
        report["java_analysis"] = java_result
        if java_result.get("analysis_success"):
            source_len = java_result.get("decompilation", {}).get("source_length", 0)
            class_count = java_result.get("class_summary_count", 0)
            strings_count = len(java_result.get("strings_of_interest", []))
            main_class = java_result.get("main_class", "?")
            log.info("  Main-Class: %s, %s chars source, %s classes, %s interesting strings", main_class, source_len, class_count, strings_count)
        else:
            log.warning("CFR failed: %s", java_result.get('error', 'unknown'))

        report["ghidra"] = {"triggered": True, "java_routed": True,
                            "analyzed_files": []}
    else:
        # Original sample is not .NET, Go, PyInstaller, or Java — check Cape extractions for .NET payloads
        cape_task_id = report.get("cape", {}).get("task_id")
        dotnet_extractions = find_dotnet_extractions(cape_data, cape_task_id,
                                                      report_dir=output_dir)

        if dotnet_extractions:
            log.info("\n[Stage 4] .NET payload(s) found in Cape extractions (%s):", len(dotnet_extractions))
            # Analyse the largest; every carve is deleted afterwards, even if
            # the analysis raised (#537). extraction_source records where.
            dotnet_result = analyse_dotnet_extractions(
                dotnet_extractions, output_dir, dotnet_cmd=DOTNET_CMD)
            report["dotnet_analysis"] = dotnet_result
            if dotnet_result.get("analysis_success"):
                source_len = dotnet_result.get("decompilation", {}).get("source_length", 0)
                class_count = dotnet_result.get("class_count", 0)
                strings_count = len(dotnet_result.get("strings_of_interest", []))
                log.info("  Decompiled: %s chars C# source, %s classes, %s interesting strings", source_len, class_count, strings_count)
            else:
                log.warning("ILSpy failed: %s", dotnet_result.get('error', 'unknown'))

            # Still run Ghidra on the original native PE sample
            if should_run_ghidra(cape_data, sample_path, ghidra_cmd=GHIDRA_CMD,
                                 get_cape_signatures_fn=get_cape_signatures):
                log.info("  Also running Ghidra on original native PE...")
                report["ghidra"] = run_ghidra(
                    cape_data, output_dir, sample_path,
                    ghidra_cmd=GHIDRA_CMD,
                    get_cape_signatures_fn=get_cape_signatures,
                    shellcode_candidates=shellcode_candidates,
                )
            else:
                report["ghidra"] = {"triggered": True, "dotnet_extraction_found": True,
                                    "analyzed_files": []}
        elif should_run_ghidra(cape_data, sample_path, ghidra_cmd=GHIDRA_CMD,
                               get_cape_signatures_fn=get_cape_signatures):
            log.info("\n[Stage 4] Ghidra: checking triggers...")
            log.info("  Triggered — running Ghidra headless")
            report["ghidra"] = run_ghidra(
                cape_data, output_dir, sample_path,
                ghidra_cmd=GHIDRA_CMD,
                get_cape_signatures_fn=get_cape_signatures,
                shellcode_candidates=shellcode_candidates,
            )
        else:
            log.info("\n[Stage 4] Ghidra: checking triggers...")
            log.info("  Not triggered")
            report["ghidra"] = {"triggered": False}

    # A routed sample is analysed by its own tool, and every routed branch above
    # used to end with analyzed_files: []. That discarded what CAPE unpacked,
    # which for a loader is the malware: formbook's .NET stage is a card game
    # wrapped around six lines of reflective load, while CAPE had extracted a
    # "Formbook Payload" that nothing looked at (#646). The wrapper stays with
    # its analyser; the payloads go to Ghidra.
    _routed = [k for k in ROUTED_FLAGS if report.get("ghidra", {}).get(k)]
    if _routed:
        log.info("\n[Stage 4] %s: running Ghidra on CAPE payloads (not the wrapper)...", _routed[0])
        payload_ghidra = run_ghidra(
            cape_data, output_dir, sample_path,
            ghidra_cmd=GHIDRA_CMD,
            get_cape_signatures_fn=get_cape_signatures,
            shellcode_candidates=shellcode_candidates,
            include_original=False,
        )
        # Keep the routed flag: Stage 4.5 and the UI still read it.
        report["ghidra"] = {**payload_ghidra, **{k: True for k in _routed}}
        n_ok = sum(1 for f in payload_ghidra.get("analyzed_files", [])
                   if f.get("analysis_success"))
        log.info("  Payloads analysed: %s, %s with a loaded program", len(payload_ghidra.get('analyzed_files', [])), n_ok)

    # Check CAPE logs for encoded PowerShell commands (any sample type)
    if not report.get("powershell_analysis"):
        ps_commands = extract_powershell_from_cape(report)
        if ps_commands:
            log.info("\n[Stage 4] Found %s encoded PowerShell command(s) in CAPE logs", len(ps_commands))
            best = max(ps_commands, key=lambda x: len(x.get("decoded", "")))
            log.info("  Largest: %s chars from PID %s", len(best['decoded']), best['pid'])
            # Write decoded script to temp file for container analysis
            import os
            import tempfile
            tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".ps1", dir=str(output_dir),
                                              delete=False, encoding="utf-8")
            tmp.write(best["decoded"])
            tmp.close()
            try:
                ps_result = run_powershell_analysis(
                    Path(tmp.name), output_dir, powershell_cmd=POWERSHELL_CMD)
                ps_result["cape_extracted"] = True
                ps_result["extraction_count"] = len(ps_commands)
                ps_result["extraction_pid"] = best["pid"]
                report["powershell_analysis"] = ps_result
                if ps_result.get("analysis_success"):
                    layer_count = ps_result.get("layer_count", 0)
                    log.info("  PSDecode: %s layers decoded", layer_count)
                else:
                    log.warning("  PowerShell analysis failed: %s", ps_result.get('error', 'unknown'))
            finally:
                os.unlink(tmp.name)

    stage_timings["ghidra"] = round(_time.time() - _ghidra_start, 1)
    update_stage(analysis_id_early, "ghidra", "completed", f"{stage_timings['ghidra']:.0f}s")

    # Cross-tool correlation. Runs BEFORE Stage 4.5 so the investigating agent
    # can be shown its findings (#674), and so before severity, which reads
    # cross_correlations to boost the score for critical findings. Its inputs
    # are the cape and volatility sections and their files on disk, all final
    # by the end of Stage 3; nothing in Stages 3.5-5.5 writes either section.
    log.info("\n[Cross-Correlation] Comparing Cape and Volatility data...")
    report["cross_correlations"] = cross_correlate(report)
    for finding in report["cross_correlations"]:
        severity = finding.get("severity", "info")
        title = finding.get("title", "?")
        sources = " + ".join(finding.get("sources", []))
        log.info("  [%s] %s (%s)", severity.upper(), title, sources)
    # An empty finding list means "nothing correlated" ONLY if every rule had its
    # input. correlation_warnings names the rules that could not run; without it
    # a timed-out malfind read as a sample with no injection.
    corr_warnings = report.get("correlation_warnings") or []
    for warning in corr_warnings:
        log.warning("  [DEGRADED] %s", warning)
    if not report["cross_correlations"]:
        if corr_warnings:
            log.info("  No cross-tool findings — but %s rule input(s) were unavailable, so this is not a clean result", len(corr_warnings))
        else:
            log.info("  No cross-tool findings detected")

    # Stage 4.5: LLM Interpretation (agentic for Ghidra, single-shot for .NET/Go)
    # Common context passed to all LLM init messages for consistency
    _llm_context = {}
    if report.get("bazaar_family"):
        _llm_context["bazaar_family"] = report["bazaar_family"]
    _interp_start = _time.time()
    update_stage(analysis_id_early, "interpret", "started")
    ghidra_data = report.get("ghidra", {})
    dotnet_data = report.get("dotnet_analysis", {})
    go_data = report.get("go_analysis", {})
    pyinstaller_data = report.get("pyinstaller_analysis", {})
    java_data = report.get("java_analysis", {})
    office_data = report.get("office_analysis", {})
    ps_data = report.get("powershell_analysis", {})
    script_data = report.get("script_analysis", {})
    analyzed_files = ghidra_data.get("analyzed_files", [])
    successful = [f for f in analyzed_files if f.get("analysis_success")]

    # The behavioural evidence the eval's `+corr` arm gives the agent, built by
    # the same function (#674): CAPE signatures, Volatility insights and the
    # cross-tool findings computed just above. Every Ghidra target goes to the
    # container's agentic loop, the only path that reads it. The single-shot
    # paths below (Java, Office, PowerShell, scripts, PyInstaller, Go, and .NET
    # in single_shot mode) never read `correlated_evidence`, so they are not
    # sent it. The evasion hunter already carries the signatures in its own
    # init. `_ghidra_evidence_record` goes into llm_interpretation.input.
    _ghidra_evidence, _ghidra_evidence_record = evidence_for_interpret(
        report, CORRELATED_EVIDENCE, agentic=True)

    def _interpret_ghidra_program(target: dict) -> dict:
        """Agentic Ghidra investigation of one loaded program, logged."""
        interp = run_interpret(
            target, output_dir,
            interpret_cmd=INTERPRET_CMD,
            interpret_enabled=INTERPRET_ENABLED,
            interpret_timeout=INTERPRET_TIMEOUT,
            force_final_grace=FORCE_FINAL_GRACE,
            synthesis_reserve=SYNTHESIS_RESERVE,
            interpret_config=INTERPRET_CONFIG,
            ghidra_cmd=GHIDRA_CMD,
            extra_evidence=_ghidra_evidence,
        )
        if interp.get("enabled") and interp.get("analysis"):
            calls = interp.get("tool_calls_used", 0)
            influenced = interp.get("possible_prompt_influence", False)
            family = interp.get("analysis", {}).get("malware_family_guess", "?")
            log.info("  Family guess: %s", family)
            log.info("  Tool calls: %s, Influence flag: %s", calls, influenced)
        elif interp.get("error"):
            log.warning("Error: %s", interp['error'])
        return interp

    # Option (c) of #646: a routed sample whose unpacked payload Ghidra loaded
    # is investigated through the PAYLOAD, not the wrapper. The wrapper's own
    # analysis (dotnet_analysis, office_analysis, ...) stays in the report.
    _routed_by = [k for k in ROUTED_FLAGS if ghidra_data.get(k)]
    payload_target, payload_reason = (
        select_payload_target(ghidra_data, verify=make_ghidra_verifier(GHIDRA_CMD))
        if _routed_by else (None, None))

    if payload_target is not None and INTERPRET_ENABLED:
        log.info("\n[Stage 4.5] LLM Interpretation: %s sample, reading unpacked payload %s (%s functions, %s, %s) instead of the wrapper...", _routed_by[0], payload_target.get('program_name', '?')[:16], payload_target.get('functions_count'), payload_target.get('cape_type') or 'unlabelled', payload_reason)
        report["llm_interpretation"] = _interpret_ghidra_program(payload_target)
        # Say what was read. Without this a .NET sample's interpretation would
        # look like an interpretation of its C#, and the eval could not tell.
        report["llm_interpretation"]["input"] = {
            "kind": "unpacked_payload",
            "program_name": payload_target.get("program_name"),
            "source": payload_target.get("source") or "dropped_pe",
            "functions_count": payload_target.get("functions_count"),
            "cape_type": payload_target.get("cape_type"),
            "chosen_because": payload_reason,
            "wrapper_routed_by": _routed_by[0],
            "correlated_evidence": _ghidra_evidence_record,
        }
    elif dotnet_data.get("analysis_success") and INTERPRET_ENABLED:
        # .NET path. "agentic" (default): a map of the assembly plus tools that
        # read the C# on demand, served by run_interpret from the stored
        # source. "single_shot": the whole stored source in one request (#646).
        _dotnet_mode = INTERPRET_CONFIG.get("dotnet_mode", "agentic")
        log.info("\n[Stage 4.5] LLM Interpretation: analyzing .NET decompilation (%s)...", _dotnet_mode)
        cape_sigs = [s.get("name", "") for s in report.get("cape", {}).get("signatures", [])]
        # Never raises for "agentic": a map the tool sandbox cannot build falls
        # back to the single-shot payload, marked with why.
        dotnet_init = build_dotnet_interpret_init(
            dotnet_data, _llm_context, cape_sigs, _dotnet_mode,
            INTERPRET_CONFIG)
        if dotnet_init.get("dotnet_agentic_failed"):
            log.warning("  agentic .NET map failed, running single-shot instead: %s", dotnet_init['dotnet_agentic_failed'])
        # Decided on the init actually sent, AFTER any fallback: a map that
        # could not be built goes single-shot, which never reads the evidence.
        dotnet_evidence, dotnet_evidence_record = evidence_for_interpret(
            report, CORRELATED_EVIDENCE, agentic=is_agentic_dotnet(dotnet_init))
        report["llm_interpretation"] = run_interpret(
            dotnet_init, output_dir,
            interpret_cmd=INTERPRET_CMD,
            interpret_enabled=INTERPRET_ENABLED,
            interpret_timeout=INTERPRET_TIMEOUT,
            force_final_grace=FORCE_FINAL_GRACE,
            synthesis_reserve=SYNTHESIS_RESERVE,
            interpret_config=INTERPRET_CONFIG,
            ghidra_cmd=GHIDRA_CMD,
            extra_evidence=dotnet_evidence,
        )
        # Which .NET path ACTUALLY produced this — after any fallback — in the
        # shape the payload branch above writes and the eval records (`kind` is
        # the eval's modality name).
        report["llm_interpretation"]["input"] = {
            **dotnet_input_record(dotnet_init, _dotnet_mode),
            "correlated_evidence": dotnet_evidence_record,
        }
        interp = report["llm_interpretation"]
        if interp.get("enabled") and interp.get("analysis"):
            family = interp.get("analysis", {}).get("malware_family_guess", "?")
            log.info("  Family guess: %s", family)
            log.info("  Tool calls: %s", interp.get('tool_calls_used', 0))
        elif interp.get("error"):
            log.warning("Error: %s", interp['error'])

    elif java_data.get("analysis_success") and INTERPRET_ENABLED:
        # Java path — send decompiled Java source directly to LLM
        log.info("\n[Stage 4.5] LLM Interpretation: analyzing Java decompilation...")
        java_init = {
            **_llm_context,
            "analysis_type": "java_cfr",
            "source_language": "java",
            # Same silent second cut the .NET builder had (#507): the container
            # already capped at 100,000 and marked it, and slicing to 50,000
            # here removed that marker. Java builds its payload inline rather
            # than through single_shot_init, so fixing the builders alone left
            # this one behind.
            "decompiled_source": capped(
                java_data.get("decompilation", {}).get("source", ""),
                CONTAINER_SOURCE_CAP, "//"),
            "source_bytes_total": java_data.get("decompilation", {}).get("source_length"),
            "source_truncated_by_analyser": bool(
                java_data.get("decompilation", {}).get("truncated")),
            "main_class": java_data.get("main_class", "?"),
            "class_summary_count": java_data.get("class_summary_count", 0),
            "imports": java_data.get("imports", []),
            "strings_of_interest": java_data.get("strings_of_interest", []),
            "manifest": java_data.get("manifest", {}),
            "file_count": java_data.get("file_count", 0),
            "analysis_success": True,
        }
        report["llm_interpretation"] = run_interpret(
            java_init, output_dir,
            interpret_cmd=INTERPRET_CMD,
            interpret_enabled=INTERPRET_ENABLED,
            interpret_timeout=INTERPRET_TIMEOUT,
            force_final_grace=FORCE_FINAL_GRACE,
            synthesis_reserve=SYNTHESIS_RESERVE,
            interpret_config=INTERPRET_CONFIG,
            ghidra_cmd=GHIDRA_CMD,
        )
        interp = report["llm_interpretation"]
        if interp.get("enabled") and interp.get("analysis"):
            family = interp.get("analysis", {}).get("malware_family_guess", "?")
            log.info("  Family guess: %s", family)
            log.info("  Tool calls: %s", interp.get('tool_calls_used', 0))
        elif interp.get("error"):
            log.warning("Error: %s", interp['error'])

    elif office_data.get("analysis_success") and office_data.get("has_macros") and INTERPRET_ENABLED:
        # Office macro path — send VBA source to LLM for deobfuscation + analysis
        log.info("\n[Stage 4.5] LLM Interpretation: analyzing Office macros...")
        cape_sigs = [s.get("name", "") for s in report.get("cape", {}).get("signatures", [])]
        office_init = {
            **_llm_context,
            "analysis_type": "office_macro",
            "source_language": "vba",
            "vba_source": office_data.get("vba_source", "")[:50000],
            "vba_modules": office_data.get("vba_modules", []),
            "auto_exec_triggers": office_data.get("auto_exec_triggers", []),
            "suspicious_keywords": office_data.get("suspicious_keywords", []),
            "iocs_extracted": office_data.get("iocs_extracted", {}),
            "obfuscation_indicators": office_data.get("obfuscation_indicators", []),
            "mraptor_flags": office_data.get("mraptor_flags", {}),
            "metadata": office_data.get("metadata", {}),
            "xlm_detected": office_data.get("xlm_detected", False),
            "file_format": office_data.get("file_format", ""),
            "cape_signatures": cape_sigs[:20],
            "analysis_success": True,
        }
        report["llm_interpretation"] = run_interpret(
            office_init, output_dir,
            interpret_cmd=INTERPRET_CMD,
            interpret_enabled=INTERPRET_ENABLED,
            interpret_timeout=INTERPRET_TIMEOUT,
            force_final_grace=FORCE_FINAL_GRACE,
            synthesis_reserve=SYNTHESIS_RESERVE,
            interpret_config=INTERPRET_CONFIG,
            ghidra_cmd=GHIDRA_CMD,
        )
        interp = report["llm_interpretation"]
        if interp.get("enabled") and interp.get("analysis"):
            family = interp.get("analysis", {}).get("malware_family_guess", "?")
            log.info("  Family guess: %s", family)
            log.info("  Tool calls: %s", interp.get('tool_calls_used', 0))
        elif interp.get("error"):
            log.warning("Error: %s", interp['error'])

    elif ps_data.get("analysis_success") and INTERPRET_ENABLED:
        # PowerShell path — send decoded script to LLM
        log.info("\n[Stage 4.5] LLM Interpretation: analyzing PowerShell script...")
        cape_sigs = [s.get("name", "") for s in report.get("cape", {}).get("signatures", [])]
        ps_init = build_ps_init(ps_data, _llm_context, cape_sigs)
        report["llm_interpretation"] = run_interpret(
            ps_init, output_dir,
            interpret_cmd=INTERPRET_CMD,
            interpret_enabled=INTERPRET_ENABLED,
            interpret_timeout=INTERPRET_TIMEOUT,
            force_final_grace=FORCE_FINAL_GRACE,
            synthesis_reserve=SYNTHESIS_RESERVE,
            interpret_config=INTERPRET_CONFIG,
            ghidra_cmd=GHIDRA_CMD,
        )
        interp = report["llm_interpretation"]
        if interp.get("enabled") and interp.get("analysis"):
            family = interp.get("analysis", {}).get("malware_family_guess", "?")
            log.info("  Family guess: %s", family)
            log.info("  Tool calls: %s", interp.get('tool_calls_used', 0))
        elif interp.get("error"):
            log.warning("Error: %s", interp['error'])

    elif script_data.get("analysis_success") and INTERPRET_ENABLED:
        # Generic script path — send source directly to LLM for analysis + deobfuscation
        script_lang = script_data.get("source_language", "unknown")
        log.info("\n[Stage 4.5] LLM Interpretation: analyzing %s source...", script_lang)
        cape_sigs = [s.get("name", "") for s in report.get("cape", {}).get("signatures", [])]
        script_init = {
            **_llm_context,
            "analysis_type": "script_analysis",
            "source_language": script_lang,
            "source": script_data.get("source", "")[:50000],
            "file_size": script_data.get("file_size", 0),
            "detected_patterns": script_data.get("detected_patterns", []),
            "truncated": script_data.get("truncated", False),
            "cape_signatures": cape_sigs[:20],
            "analysis_success": True,
        }
        report["llm_interpretation"] = run_interpret(
            script_init, output_dir,
            interpret_cmd=INTERPRET_CMD,
            interpret_enabled=INTERPRET_ENABLED,
            interpret_timeout=INTERPRET_TIMEOUT,
            force_final_grace=FORCE_FINAL_GRACE,
            synthesis_reserve=SYNTHESIS_RESERVE,
            interpret_config=INTERPRET_CONFIG,
            ghidra_cmd=GHIDRA_CMD,
        )
        interp = report["llm_interpretation"]
        if interp.get("enabled") and interp.get("analysis"):
            family = interp.get("analysis", {}).get("malware_family_guess", "?")
            log.info("  Family guess: %s", family)
            log.info("  Tool calls: %s", interp.get('tool_calls_used', 0))
        elif interp.get("error"):
            log.warning("Error: %s", interp['error'])

    elif pyinstaller_data.get("analysis_success") and INTERPRET_ENABLED:
        # PyInstaller path — send Python source directly to LLM (no tools needed)
        log.info("\n[Stage 4.5] LLM Interpretation: analyzing PyInstaller decompilation...")
        py_source = pyinstaller_data.get("decompilation", {}).get("source", "")
        py_imports = pyinstaller_data.get("imports", [])
        py_strings = pyinstaller_data.get("strings_of_interest", [])
        py_init = {
            **_llm_context,
            "analysis_type": "pyinstaller",
            "source_language": "python",
            "decompiled_source": py_source[:50000],
            "imports": py_imports,
            "strings_of_interest": py_strings,
            "bundled_files": pyinstaller_data.get("bundled_files", [])[:50],
            "bundled_count": pyinstaller_data.get("bundled_count", 0),
            "python_version": pyinstaller_data.get("python_version", "?"),
            "analysis_success": True,
        }
        report["llm_interpretation"] = run_interpret(
            py_init, output_dir,
            interpret_cmd=INTERPRET_CMD,
            interpret_enabled=INTERPRET_ENABLED,
            interpret_timeout=INTERPRET_TIMEOUT,
            force_final_grace=FORCE_FINAL_GRACE,
            synthesis_reserve=SYNTHESIS_RESERVE,
            interpret_config=INTERPRET_CONFIG,
            ghidra_cmd=GHIDRA_CMD,
        )
        interp = report["llm_interpretation"]
        if interp.get("enabled") and interp.get("analysis"):
            family = interp.get("analysis", {}).get("malware_family_guess", "?")
            log.info("  Family guess: %s", family)
            log.info("  Tool calls: %s", interp.get('tool_calls_used', 0))
        elif interp.get("error"):
            log.warning("Error: %s", interp['error'])

    elif go_data.get("analysis_success") and INTERPRET_ENABLED:
        # Go path — send GoReSym metadata directly to LLM (no tools needed)
        log.info("\n[Stage 4.5] LLM Interpretation: analyzing Go binary metadata...")
        go_init = build_go_init(go_data, _llm_context)
        report["llm_interpretation"] = run_interpret(
            go_init, output_dir,
            interpret_cmd=INTERPRET_CMD,
            interpret_enabled=INTERPRET_ENABLED,
            interpret_timeout=INTERPRET_TIMEOUT,
            force_final_grace=FORCE_FINAL_GRACE,
            synthesis_reserve=SYNTHESIS_RESERVE,
            interpret_config=INTERPRET_CONFIG,
            ghidra_cmd=GHIDRA_CMD,
        )
        interp = report["llm_interpretation"]
        if interp.get("enabled") and interp.get("analysis"):
            family = interp.get("analysis", {}).get("malware_family_guess", "?")
            log.info("  Family guess: %s", family)
            log.info("  Tool calls: %s", interp.get('tool_calls_used', 0))
        elif interp.get("error"):
            log.warning("Error: %s", interp['error'])

    elif successful:
        # Native PE path — agentic Ghidra investigation of the CANONICAL
        # program (the one run_ghidra ranked and verified), not successful[0]:
        # list position is not a quality signal, and #651's routed path already
        # avoids it (#667's survey). The eval imports select_native_target and
        # sends the agent the same entry (#697).
        native_target, native_reason = select_native_target(ghidra_data)
        log.info("\n[Stage 4.5] LLM Interpretation: analyzing Ghidra output (%s: %s)...", native_reason, str(native_target.get('program_name', '?'))[:16])
        report["llm_interpretation"] = _interpret_ghidra_program(native_target)
        # Say what was read, in the shape the routed branch writes, so reports
        # and the flow view can tell canonical from a fallback.
        report["llm_interpretation"]["input"] = {
            **native_input_record(ghidra_data, native_target, native_reason),
            "correlated_evidence": _ghidra_evidence_record,
        }
    else:
        if INTERPRET_ENABLED and (ghidra_data.get("triggered") or dotnet_data):
            log.info("\n[Stage 4.5] LLM Interpretation: skipped (no successful analysis)")
            report["llm_interpretation"] = {"enabled": True, "reason": "no_analysis_data"}
        else:
            report["llm_interpretation"] = {"enabled": INTERPRET_ENABLED,
                                            "reason": "not_triggered"}
    stage_timings["interpret"] = round(_time.time() - _interp_start, 1)
    update_stage(analysis_id_early, "interpret", "completed", f"{stage_timings['interpret']:.0f}s")

    # Stage 4.6: Log shellcode artifacts summary (no Ghidra needed)
    # Small injection buffers (< 1KB) with artifacts — data already in
    # shellcode_artifacts dict and included in report JSON for the LLM summary.
    shellcode_with_artifacts = [
        af for af in analyzed_files
        if af.get("shellcode_artifacts") and not af.get("analysis_success")
    ]
    if shellcode_with_artifacts and INTERPRET_ENABLED:
        log.info("\n[Stage 4.6] LLM Shellcode Analysis: %s artifact-only candidates", len(shellcode_with_artifacts))
        for sc in shellcode_with_artifacts:
            arts = sc.get("shellcode_artifacts", {})
            apis = arts.get("resolved_apis", [])
            paths = arts.get("file_paths", [])
            if apis or paths:
                log.info("    %s → pid %s: %s APIs, %s paths", sc.get('source_process', '?'), sc.get('pid'), len(apis), len(paths))

    # Stage 4.7: Evasion hunter — when CAPE produces suspiciously low activity,
    # run a focused LLM analysis to identify sandbox evasion techniques.
    cape_sig_count = len(report.get("cape", {}).get("signatures", []))
    sample_size = report.get("triage", {}).get("file_size", 0)
    cape_status = report.get("cape", {}).get("status", "")

    if (EVASION_HUNTER_ENABLED and INTERPRET_ENABLED
            and cape_status == "reported"
            and cape_sig_count < EVASION_MAX_SIGNATURES
            and sample_size > EVASION_MIN_BINARY_SIZE):
        log.info("\n[Stage 4.7] Evasion Hunter: %s signatures on a %sKB binary — investigating sandbox evasion...", cape_sig_count, sample_size // 1024)

        # Build behavioral data for the evasion prompt
        cape_data_local = report.get("cape", {})
        triage = report.get("triage", {})
        beh_processes = []
        # Extract API call summary from Cape signatures
        api_summary = set()
        for sig in cape_data_local.get("signatures", []):
            for data_item in sig.get("data", []):
                if isinstance(data_item, dict):
                    api = data_item.get("api", "")
                    if api:
                        api_summary.add(api)

        evasion_init = {
            **_llm_context,
            "analysis_type": "evasion_hunter",
            "binary_size": sample_size,
            "file_type": triage.get("file_type", "unknown"),
            "signature_count": cape_sig_count,
            "network_activity": "none" if not cape_data_local.get("network", {}).get("dns_queries") else "some",
            "duration": cape_data_local.get("duration", "?"),
            "signatures": [{"name": s.get("name", ""), "description": s.get("description", "")}
                          for s in cape_data_local.get("signatures", [])],
            "api_summary": sorted(api_summary)[:100],
            "processes": beh_processes,
            "yara_matches": [m.get("rule", "") for m in triage.get("yara_matches", [])],
            "sections": triage.get("sections", []),
        }

        report["evasion_analysis"] = run_interpret(
            evasion_init, output_dir,
            interpret_cmd=INTERPRET_CMD,
            interpret_enabled=INTERPRET_ENABLED,
            interpret_timeout=INTERPRET_TIMEOUT,
            force_final_grace=FORCE_FINAL_GRACE,
            synthesis_reserve=SYNTHESIS_RESERVE,
            interpret_config=INTERPRET_CONFIG,
            ghidra_cmd=GHIDRA_CMD,
        )
        evasion = report["evasion_analysis"]
        if evasion.get("enabled") and evasion.get("analysis"):
            ea = evasion["analysis"]
            confidence = ea.get("confidence", "?")
            techniques = ea.get("evasion_techniques", [])
            recommendations = ea.get("sandbox_recommendations", [])
            log.info("  Confidence: %s", confidence)
            log.info("  Evasion techniques: %s", len(techniques))
            for t in techniques[:5]:
                log.info("    %s: %s", t.get('mitre_id', '?'), t.get('technique', '?'))
            if recommendations:
                log.info("  Recommendations: %s", len(recommendations))
                for r in recommendations[:3]:
                    log.info("    - %s", r[:100])
        elif evasion.get("error"):
            log.warning("Evasion hunter error: %s", evasion['error'])
    else:
        report["evasion_analysis"] = {"enabled": False, "reason": "not_triggered"}

    # Stage 5.5: Screenshot analysis — deduplicate + QR detection
    cape_task_id = report.get("cape", {}).get("task_id")
    if cape_task_id:
        shots_dir = Path(f"/opt/CAPEv2/storage/analyses/{cape_task_id}/shots")
        if shots_dir.is_dir() and any(shots_dir.glob("*.png")):
            log.info("\n[Stage 5.5] Screenshot Analysis: dedup + QR detection...")
            try:
                # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args
                # List form, no shell. The command is a module-level constant from
                # deploy config and the arguments are pipeline-derived paths, not
                # sample-controlled input. Mirrors the existing bandit B603 skip.
                screenshot_result = subprocess.run(
                    [SCREENSHOT_CMD, str(shots_dir), str(output_dir)],  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args
                    capture_output=True, text=True, timeout=60,
                )
                if screenshot_result.returncode == 0:
                    try:
                        screenshot_data = json.loads(screenshot_result.stdout)
                        report["screenshots"] = screenshot_data
                        total = screenshot_data.get("total_screenshots", 0)
                        unique = screenshot_data.get("unique_count", 0)
                        qr_count = len(screenshot_data.get("qr_codes", []))
                        evasion = screenshot_data.get("evasion_signal", False)
                        log.info("  %s total → %s unique frames, %s QR codes", total, unique, qr_count)
                        if evasion:
                            log.info("  Evasion signal: all screenshots identical — no visual activity")
                        for qr in screenshot_data.get("qr_codes", []):
                            log.info("  QR [%s]: %s", qr.get('type'), qr.get('value', '')[:80])
                    except json.JSONDecodeError:
                        log.warning("Screenshot analysis returned invalid JSON")
                else:
                    log.warning("Screenshot analysis failed: %s", screenshot_result.stderr[:200])
            except subprocess.TimeoutExpired:
                log.warning("Screenshot analysis timed out (60s)")
            except FileNotFoundError:
                log.warning("Screenshot analysis command not found — deploy screenshot-analysis role")
        else:
            report["screenshots"] = {"total_screenshots": 0, "unique_count": 0,
                                     "note": "No screenshots captured (QEMU screenshots may not be enabled)"}

    # Programmatic analysis — deterministic, runs before LLM
    log.info("\n[Analysis] Programmatic analysis...")
    report["family"] = determine_family(report)
    report["severity"] = calculate_severity(report)
    report["mitre_mapping"] = build_mitre_mapping(report)
    log.info("  Family: %s (source: %s)", report['family'], report.get('_family_source', '?'))
    log.info("  Severity: %s (score: %s)", report['severity'], report.get('_severity_score', '?'))
    log.info("  MITRE techniques: %s", len(report['mitre_mapping']))

    # IOC extraction — pull actionable indicators from all stages
    log.info("\n[IOC Extraction] Scanning all stages for indicators...")
    report["extracted_iocs"] = extract_iocs(report)
    ioc_count = len(report["extracted_iocs"])
    ioc_types = {}
    for ioc in report["extracted_iocs"]:
        t = ioc["type"]
        ioc_types[t] = ioc_types.get(t, 0) + 1
    log.info("  Found %s IOCs: %s", ioc_count, ioc_types)

    # IOC-to-MITRE technique mapping (programmatic rules)
    report["ioc_technique_mappings"] = map_iocs_to_techniques(report, report["extracted_iocs"])
    if report["ioc_technique_mappings"]:
        log.info("  Mapped %s IOCs to MITRE techniques", len(report['ioc_technique_mappings']))

    # Clean internal keys with non-serializable objects (Path) before summary/report
    vol_data = report.get("volatility", {})
    for key in list(vol_data.keys()):
        if key.startswith("_"):
            del vol_data[key]

    # Stage 5: Executive summary (single-shot LLM, after all stages)
    # Stage 5.7: Visual screenshot analysis (multimodal LLM)
    screenshot_data = report.get("screenshots", {})
    if (INTERPRET_ENABLED
            and screenshot_data.get("analysis_success")
            and screenshot_data.get("unique_count", 0) > 0
            and screenshot_data.get("frames_base64")):
        log.info("\n[Stage 5.7] Visual Analysis: analyzing %s unique screenshots...", screenshot_data['unique_count'])
        visual_init = {
            **_llm_context,
            "analysis_type": "visual_analysis",
            "total_screenshots": screenshot_data.get("total_screenshots", 0),
            "unique_count": screenshot_data.get("unique_count", 0),
            "qr_codes": screenshot_data.get("qr_codes", []),
            "frames_base64": screenshot_data.get("frames_base64", []),
        }
        report["visual_analysis"] = run_interpret(
            visual_init, output_dir,
            interpret_cmd=INTERPRET_CMD,
            interpret_enabled=INTERPRET_ENABLED,
            interpret_timeout=INTERPRET_TIMEOUT,
            force_final_grace=FORCE_FINAL_GRACE,
            synthesis_reserve=SYNTHESIS_RESERVE,
            interpret_config=INTERPRET_CONFIG,
            ghidra_cmd=GHIDRA_CMD,
        )
        visual = report["visual_analysis"]
        if visual.get("enabled") and visual.get("analysis"):
            va = visual["analysis"]
            ransom = va.get("ransom_note_detected", False)
            events = len(va.get("notable_events", []))
            evasion = va.get("evasion_signal", False)
            log.info("  Notable events: %s, Ransom note: %s, Evasion signal: %s", events, ransom, evasion)
            if va.get("payment_info"):
                for p in va["payment_info"]:
                    log.info("  Payment [%s]: %s", p.get('type'), p.get('value', '')[:60])
        elif visual.get("error"):
            log.warning("Visual analysis error: %s", visual['error'])

    _summary_start = _time.time()
    update_stage(analysis_id_early, "summary", "started")
    if INTERPRET_ENABLED:
        summary_model = INTERPRET_CONFIG.get("summary_model", INTERPRET_CONFIG.get("model", "?"))
        log.info("\n[Stage 5] Executive Summary: generating with %s...", summary_model)
        report["executive_summary"] = run_summarize(
            report,
            interpret_cmd=INTERPRET_CMD,
            interpret_enabled=INTERPRET_ENABLED,
            interpret_config=INTERPRET_CONFIG,
        )
        summary = report["executive_summary"]
        if summary.get("executive_summary"):
            severity = summary.get("severity", "?")
            findings = len(summary.get("key_findings", []))
            log.info("  Severity: %s, Key findings: %s", severity, findings)
        elif summary.get("error"):
            log.warning("Error: %s", summary['error'])
    else:
        report["executive_summary"] = {"enabled": False, "reason": "disabled_by_config"}
    stage_timings["summary"] = round(_time.time() - _summary_start, 1)
    update_stage(analysis_id_early, "summary", "completed", f"{stage_timings['summary']:.0f}s")

    # Plain English summary for non-technical audiences
    if INTERPRET_ENABLED and report.get("executive_summary", {}).get("executive_summary"):
        log.info("\n[Stage 5.1] Plain English Summary: generating...")
        plain_result = run_plain_english(
            report,
            interpret_cmd=INTERPRET_CMD,
            interpret_enabled=INTERPRET_ENABLED,
            interpret_config=INTERPRET_CONFIG,
        )
        plain_text = plain_result.get("summary", "") if isinstance(plain_result, dict) else plain_result
        report["plain_english_summary"] = plain_text or ""
        if isinstance(plain_result, dict):
            # Usage and model are kept even when the text is empty: the call was made
            # and billed, and its LiteLLM call id is what prices it (ADR-037). An empty
            # reply used to drop both, and the reason with them.
            report["plain_english_usage"] = plain_result.get("usage", {})
            report["plain_english_model"] = plain_result.get("model", "")
        if plain_text:
            log.info("  %s...", plain_text[:100])
        else:
            reason = (plain_result.get("error") if isinstance(plain_result, dict) else "") or "no reply"
            report["plain_english_error"] = reason
            log.warning("  Plain English summary is empty: %s", reason)
    else:
        report["plain_english_summary"] = ""

    # Merge LLM-generated IOC-technique links from executive summary
    llm_links = report.get("executive_summary", {}).get("ioc_technique_links", [])
    if llm_links:
        existing_keys = {(m["ioc_value"], m["technique_id"])
                         for m in report.get("ioc_technique_mappings", [])}
        for link in llm_links:
            # Model output going into a shared DB table (M9): a technique id is
            # T####(.###) or it is not stored.
            if not isinstance(link, dict) or not _TECHNIQUE_ID.fullmatch(
                    str(link.get("technique_id", ""))):
                continue
            key = (link.get("ioc_value", ""), link.get("technique_id", ""))
            if key[0] and key[1] and key not in existing_keys:
                report["ioc_technique_mappings"].append({
                    "ioc_type": link.get("ioc_type", ""),
                    "ioc_value": link["ioc_value"],
                    "technique_id": link["technique_id"],
                    "technique_name": link.get("technique_name", ""),
                    "evidence": link.get("evidence", ""),
                    "method": "llm",
                    "confidence": "medium",
                })
                existing_keys.add(key)
        log.info("  LLM added %s IOC-technique links", len(llm_links))

    # Timing summary
    total_elapsed = round(_time.time() - pipeline_start, 1)
    stage_timings["total"] = total_elapsed
    report["timing"] = stage_timings
    stage_breakdown = " | ".join(
        f"{k}: {v:.0f}s" for k, v in stage_timings.items() if k != "total")
    log.info("[Timing] Total: %.0fs | %s", total_elapsed, stage_breakdown)

    # LiteLLM's cost record goes in the report FILE as well as the row (ADR-037), so
    # it is resolved before the write; resolved after it, only the database had it.
    report["llm_cost"] = resolve_llm_cost(report)

    # A failed LLM stage is alerted, not only logged (ADR-038: fail loudly).
    report["llm_failures"] = llm_failures(report)
    if report["llm_failures"]:
        log.warning("LLM stage(s) failed: %s", ", ".join(report["llm_failures"]))
        report["llm_failures_alerted"] = alert_llm_failures(report, task_id, report["llm_failures"])

    # Write merged report (includes executive summary)
    report["completed_at"] = datetime.now(UTC).isoformat()
    report_path = write_report(task_id, report, REPORTS_DIR)
    log.info("\n[Done] JSON report: %s", report_path)

    # Database ingestion — write structured data to PostgreSQL
    log.info("\n[DB Ingestion] Writing to database...")
    analysis_id = ingest_to_db(report, existing_analysis_id=analysis_id_early)

    # Stage 6: PDF report generation (containerized)
    log.info("\n[Stage 6] PDF Report: generating...")
    _pdf_start = _time.time()
    update_stage(analysis_id_early, "pdf", "started")
    pdf_path = report_path.parent / "report.pdf"
    try:
        # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args
        # List form, no shell; PDF_CMD is a deploy-config constant and the paths are
        # pipeline-derived, not sample-controlled. See the screenshot call above.
        result = subprocess.run(
            [PDF_CMD, str(report_path), str(pdf_path)],  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args
            capture_output=True,
            text=True,
            timeout=120,
            cwd="/tmp",
        )
        if result.returncode == 0:
            log.info("  PDF written to: %s", pdf_path)
            if analysis_id:
                mark_pdf_generated(analysis_id)
        else:
            log.error("  [!] PDF generation failed: %s", result.stderr[:500])
    except subprocess.TimeoutExpired:
        log.error("  [!] PDF generation timed out (120s)")
    except Exception as e:
        log.error("  [!] PDF generation error: %s", e)
    stage_timings["pdf"] = round(_time.time() - _pdf_start, 1)
    update_stage(analysis_id_early, "pdf", "completed", f"{stage_timings['pdf']:.0f}s")

    # Mark pipeline complete — must be AFTER all stages including PDF
    complete_pipeline(analysis_id or analysis_id_early, "completed",
                      stage_timings=stage_timings)

    return report


def run_replay(report_path: Path, stages: list[str] | None = None) -> dict:
    """Re-run analysis stages on a saved report.json.

    Loads collected data from a previous run and re-executes the fast
    post-collection stages. Use this to iterate on reporting, IOC
    extraction, severity logic, and dashboard rendering without waiting
    for Cape/Volatility/Ghidra to re-run.

    Replayable stages (default: all):
      correlate   — cross-tool correlation
      analysis    — programmatic family/severity/MITRE
      iocs        — IOC extraction
      summary     — executive summary (LLM call)
      db          — database ingestion
      pdf         — PDF report generation

    A replay never writes over the run it replays (#405). The original
    report.json, report.pdf and analyses row are the record of a detonation
    that cannot be re-run identically, and replay is a dev tool used precisely
    while the stages are most likely to produce worse output. So:

      report.json  — read only. The result goes to report.replay-<stamp>.json
                     beside it, carrying ``replay_of`` (path + sha256 of the
                     bytes it was built from).
      report.pdf   — untouched. The PDF goes to report.replay-<stamp>.pdf.
      DB           — a NEW analyses row (ingest_to_db with no
                     existing_analysis_id), so the original row is not
                     updated. The new row is not marked pdf_generated: the
                     API serves <task_id>/report.pdf for every row with that
                     task_id, which is the original's PDF, not this one.
    """
    log.info("Replay] Loading %s", report_path)
    original_bytes = report_path.read_bytes()
    report = json.loads(original_bytes)
    report["replay_llm_profile"] = llm_profile_record()
    replayed_at = datetime.now(UTC)
    replay_json_name, replay_pdf_name = replay_output_names(replayed_at)

    task_id = report.get("task_id", report_path.parent.name)
    output_dir = REPORTS_DIR / task_id
    output_dir.mkdir(parents=True, exist_ok=True)
    add_file_logging(output_dir)

    all_stages = ["correlate", "analysis", "iocs", "summary", "db", "pdf"]
    run_stages = stages if stages else all_stages

    log.info("Replay] Task: %s", task_id)
    log.info("Replay] Stages: %s", ', '.join(run_stages))

    if "correlate" in run_stages:
        log.info("\n[Cross-Correlation] Comparing Cape and Volatility data...")
        report["cross_correlations"] = cross_correlate(report)
        for finding in report["cross_correlations"]:
            sev = finding.get("severity", "info")
            title = finding.get("title", "?")
            sources = " + ".join(finding.get("sources", []))
            log.info("  [%s] %s (%s)", sev.upper(), title, sources)
        if not report["cross_correlations"]:
            log.info("  No cross-tool findings detected")

    if "analysis" in run_stages:
        log.info("\n[Analysis] Programmatic analysis...")
        report["family"] = determine_family(report)
        report["severity"] = calculate_severity(report)
        report["mitre_mapping"] = build_mitre_mapping(report)
        log.info("  Family: %s (source: %s)", report['family'], report.get('_family_source', '?'))
        log.info("  Severity: %s (score: %s)", report['severity'], report.get('_severity_score', '?'))
        log.info("  MITRE techniques: %s", len(report['mitre_mapping']))

    if "iocs" in run_stages:
        log.info("\n[IOC Extraction] Scanning all stages for indicators...")
        report["extracted_iocs"] = extract_iocs(report)
        ioc_count = len(report["extracted_iocs"])
        ioc_types = {}
        for ioc in report["extracted_iocs"]:
            t = ioc["type"]
            ioc_types[t] = ioc_types.get(t, 0) + 1
        log.info("  Found %s IOCs: %s", ioc_count, ioc_types)

    if "summary" in run_stages:
        if INTERPRET_ENABLED:
            log.info("\n[Executive Summary] Generating...")
            report["executive_summary"] = run_summarize(
                report,
                interpret_cmd=INTERPRET_CMD,
                interpret_enabled=INTERPRET_ENABLED,
                interpret_config=INTERPRET_CONFIG,
            )
            summary = report["executive_summary"]
            if summary.get("executive_summary"):
                log.info("  Key findings: %s", len(summary.get('key_findings', [])))
            elif summary.get("error"):
                log.warning("Error: %s", summary['error'])

    # Write the replay BESIDE the original, never over it (#405). The stamp on
    # the file and in the body are the same instant so they can be matched.
    report["replayed_at"] = replayed_at.isoformat()
    report["replayed_stages"] = run_stages
    report["replay_of"] = {
        "path": str(report_path),
        "sha256": hashlib.sha256(original_bytes).hexdigest(),
    }
    report["llm_cost"] = resolve_llm_cost(report)   # before the write, as in run_pipeline
    new_report_path = write_report(task_id, report, REPORTS_DIR,
                                   name=replay_json_name)
    log.info("\n[Done] Replay report: %s (original left unchanged: %s)", new_report_path, report_path)

    if "db" in run_stages:
        log.info("\n[DB Ingestion] Writing to database as a new analyses row...")
        # No existing_analysis_id: inserting is what keeps the original row.
        ingest_to_db(report)

    if "pdf" in run_stages:
        log.info("\n[PDF Report] Generating...")
        pdf_path = new_report_path.parent / replay_pdf_name
        try:
            # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args
            # List form, no shell; PDF_CMD is a deploy-config constant and the paths are
            # pipeline-derived, not sample-controlled. See the screenshot call above.
            result = subprocess.run(
                [PDF_CMD, str(new_report_path), str(pdf_path)],  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args
                capture_output=True,
                text=True,
                timeout=120,
                cwd="/tmp",
            )
            if result.returncode == 0:
                # Deliberately no mark_pdf_generated: see the docstring.
                log.info("  PDF written to: %s", pdf_path)
            else:
                log.error("  [!] PDF generation failed: %s", result.stderr[:500])
        except subprocess.TimeoutExpired:
            log.error("  [!] PDF generation timed out (120s)")
        except Exception as e:
            log.error("  [!] PDF generation error: %s", e)

    return report


# The pipeline's own umask, whatever started it (#929). Reports are read by the
# reports group (the API serves them), so they must come out 2750/0640. The
# upload spool runner sets umask 077 for its sidecars, and a run started from a
# root shell inherits root's 077: both made report directories 0700 and files
# 0600, which the API could not read. 027 keeps group read and drops group write
# and anything for other. Containers keep their own modes (the Volatility dumps
# stay 0600).
PIPELINE_UMASK = 0o027


def main():
    os.umask(PIPELINE_UMASK)
    parser = argparse.ArgumentParser(
        prog="run-pipeline",
        description="Run the multi-stage malware analysis pipeline.",
    )
    parser.add_argument("sample", type=Path,
                        help="Path to the malware sample (or report.json with --replay)")
    parser.add_argument("--task-id", default=None,
                        help="Pipeline task ID (auto-generated if not set)")
    parser.add_argument("--filename", default="",
                        help="Original filename (used for Cape submission and reporting)")
    parser.add_argument("--replay", action="store_true",
                        help="Replay mode: re-run post-collection stages on a saved report.json")
    parser.add_argument("--stages", default=None,
                        help="Comma-separated stages to replay (default: all). "
                             "Options: correlate,analysis,iocs,summary,db,pdf")
    parser.add_argument("--bazaar-family", default="",
                        help="MalwareBazaar signature/family name (passed from auto-feeder)")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Enable debug-level logging")
    parser.add_argument("--llm-profile", default=None,
                        help="Which models the LLM stages use (ADR-036): "
                             + ", ".join(_PIPELINE_CONFIG.profile_names())
                             + f". Default: the deployment's, {_PIPELINE_CONFIG.default_llm_profile}.")
    args = parser.parse_args()

    setup_logging(verbose=args.verbose)
    apply_llm_profile(args.llm_profile)

    if not args.sample.exists():
        log.error("Error: file not found: %s", args.sample)
        sys.exit(1)

    if args.replay:
        stages = args.stages.split(",") if args.stages else None
        run_replay(args.sample, stages=stages)
    else:
        if not CAPE_API_KEY:
            raise SystemExit(
                "CAPE_API_KEY not set — source /opt/pipeline/pipeline.env "
                "(or export CAPE_API_KEY) before a live run"
            )
        task_id = args.task_id or uuid.uuid4().hex[:12]
        report = run_pipeline(args.sample, task_id, original_name=args.filename,
                              bazaar_family=args.bazaar_family)

        # Print summary
        triage = report.get("triage", {})
        yara_count = len(triage.get("yara_matches", []))
        cape_status = report.get("cape", {}).get("status", "n/a")
        vol_triggered = report.get("volatility", {}).get("triggered", False)
        ghidra_triggered = report.get("ghidra", {}).get("triggered", False)

        llm_enabled = report.get("llm_interpretation", {}).get("enabled", False)
        llm_family = report.get("llm_interpretation", {}).get("analysis", {}).get("malware_family_guess", "n/a")

        failures = report.get("stage_failures") or []

        log.info("\nSummary:")
        if "triage" in failures:
            # "0 YARA matches" is what this printed while triage was dead — a
            # sentence that reads as a finding rather than an outage.
            log.info("  Triage:     FAILED — %s", report.get('error', 'unknown'))
        else:
            ys = triage.get("yara_status") or {}
            if ys and not ys.get("compiled"):
                # "0 YARA matches" from zero loaded rules read as a finding for
                # five months (#736). Say that YARA did not run.
                log.warning("  Triage:     YARA DID NOT RUN — %s", ys.get('error') or 'no rules compiled')
            elif ys.get("error"):
                log.warning("  Triage:     %s YARA matches from a PARTIAL rule set (%s rules) — %s", yara_count, ys['compiled'], ys['error'])
            else:
                rules = f" ({ys['compiled']} rules)" if ys.get("compiled") else ""
                log.info("  Triage:     %s YARA matches%s", yara_count, rules)
        log.info("  Cape:       %s", cape_status)
        log.info("  Volatility: %s", 'triggered' if vol_triggered else 'not triggered')
        log.info("  Ghidra:     %s", 'triggered' if ghidra_triggered else 'not triggered')
        log.info("  LLM:        %s", llm_family if llm_enabled else 'disabled')

        if failures:
            # Exit non-zero so the outage is visible to whatever ran us.
            # pipeline-spool-run (api role) moves a sample that exits non-zero
            # to the spool quarantine directory with a sidecar and an alert,
            # so it is NOT consumed while the toolchain is broken: it can be
            # re-queued once it is fixed, rather than being silently spent on a
            # degraded analysis — and it no longer sits in the spool being
            # re-run in a loop (#534).
            log.error("\nFAILED STAGES: %s", ', '.join(failures))
            log.error("The report was still written, but do not compare it with "
                      "one produced by a healthy pipeline.")
            sys.exit(1)


if __name__ == "__main__":
    main()
