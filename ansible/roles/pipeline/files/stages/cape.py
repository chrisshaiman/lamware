"""
Stage 2: Cape dynamic analysis — submit samples, poll for results,
extract intelligence from Cape's full analysis report.

Author: Christopher Shaiman
License: Apache 2.0
"""

import hashlib
import json
import os
import re
import shutil
import sys
import time
from pathlib import Path

import requests
from lamware_pipeline.cape_guest import MACHINE_REQUIRED
from lamware_pipeline.config import PipelineConfig
from lamware_pipeline.family import summarise_detections
from lamware_shared import safe_write
from lamware_shared.cape_payloads import CAPE_STORAGE, PAYLOAD_SUBDIRS

from stages.process_activity import summarize_process_activity

# -------------------------------------------------------------------------
# Configuration (loaded from config.json; secret from the environment)
# -------------------------------------------------------------------------

_CFG = PipelineConfig.load(
    os.environ.get("LAMWARE_PIPELINE_CONFIG", "/opt/pipeline/config.json")
)
CAPE_API_URL = _CFG.cape_api_url
CAPE_API_KEY = os.environ.get("CAPE_API_KEY", "")
CAPE_POLL_INTERVAL = _CFG.cape_poll_interval
CAPE_TIMEOUT = _CFG.cape_timeout
CAPE_FREESPACE_FLOOR_MB = _CFG.cape_freespace_floor_mb
#: CAPE's scheduler measures free space here (cuckoo.conf `freespace`) before
#: it starts a task, and below the floor it loops without starting anything and
#: without telling the submitter (#795).
CAPE_STORAGE_PATH = Path("/opt/CAPEv2/storage")

#: CAPE task statuses that mean the scheduler has handed the task to a guest.
#: `pending` is the only pre-start state; anything else means it started.
CAPE_STARTED_STATUSES = frozenset({"running", "completed", "reported", "distributed",
                                   "failed_analysis", "failed_processing",
                                   "failed_reporting", "recovered"})
CAPE_TERMINAL_FAILED_STATUSES = frozenset({"failed_analysis", "failed_processing",
                                           "failed_reporting"})


class CapeNotScheduling(RuntimeError):
    """CAPE's storage is below the floor its scheduler refuses to start under."""


def cape_storage_shortfall_mb(path: Path = CAPE_STORAGE_PATH,
                              floor_mb: int = CAPE_FREESPACE_FLOOR_MB) -> int | None:
    """How far CAPE's storage is below its scheduler's free-space floor, or None.

    CAPE checks this number before starting a task and, below it, loops without
    starting anything and without telling the submitter (#795). A submission
    made then sits `pending` for the whole poll window and used to come back as
    a `timeout` with nothing in it, indistinguishable from a sample that hung.

    Returns the shortfall in MB when the volume is below the floor, None when
    it is not. Storage the pipeline user cannot stat is treated as not blocked:
    a wrong refusal to detonate is the worse failure, and the poll then reports
    `never_started` honestly anyway.
    """
    try:
        free_mb = shutil.disk_usage(path).free >> 20
    except OSError:
        return None
    return floor_mb - free_mb if free_mb < floor_mb else None

#: Emitted by the guest analyzer's complete() for every pid still in INJECT_LIST
#: — injected, never reported LOADED. Matched against debug.log, which carries
#: the guest analysis.log verbatim. Anchored on CAPE's literal strings
#: (analyzer/windows/analyzer.py:350 and :1102); if CAPE rewords either, these
#: stop matching and the guard goes quiet, which is why
#: test_detonation_health.py pins both against real captured log text.
_INJECT_FAILED_RE = re.compile(
    r"Monitor injection attempted but failed for process (\d+)")
_MONITOR_LOADED_RE = re.compile(
    r"Loaded monitor into process with pid (\d+)")

#: CAPE words the two ways a process can leave differently, and the distinction
#: is the whole signal. "has terminated" follows the NtTerminateProcess hook — a
#: real exit the monitor witnessed. "appears to have terminated" is the poller
#: noticing a process is simply gone, with no exit call logged.
#:
#: Task 1103 is the second failure mode: the trace stops dead inside .NET JIT
#: warmup, ten silent seconds pass, the queued memory dump is reported as
#: "doesn't exist anymore", and the poller then finds the process missing. All
#: five runs of the 1117-1121 repro logged "has terminated" and none logged
#: "appears" — so this separates them cleanly.
#:
#: Recorded as an observation, NOT a cause. What ends the process is still open.
_PROCESS_VANISHED_RE = re.compile(
    r"Process with pid (\d+) appears to have terminated")
_PROCESS_EXITED_RE = re.compile(
    r"Process with pid (\d+) has terminated")

#: The sample hollowing a child. capemon logs this from the PARENT when the
#: child's entry point is rewritten, naming the child pid. Every hollowed child
#: is one CAPE intended to instrument, so this is the denominator: how many
#: children should have been observed.
_HOLLOWED_RE = re.compile(
    r"SetThreadContextHandler: Hollow process entry point reset.*?\(process (\d+)\)")

#: Where the child's image was mapped. Below 0x00400000 -- the default preferred
#: base for a 32-bit PE -- instrumentation has never once succeeded: 0 of 55
#: across six malware families, against 148 of 167 (88.6%) at or above it.
#: ASLR puts ~19% of children below the line, which is what sets the loss rate.
#: Recorded because it PREDICTS the tier; the mechanism is still unknown (#606).
_CHILD_IMAGEBASE_RE = re.compile(
    r"CreateProcessHandler: Injection info set for new process (\d+): .*?ImageBase: (0x[0-9A-Fa-f]+)")


def cape_headers() -> dict:
    """Build Cape API auth headers."""
    if not CAPE_API_KEY or CAPE_API_KEY.startswith("PLACEHOLDER"):
        return {}
    return {"Authorization": f"Token {CAPE_API_KEY}"}


_EXT_MAP = {
    "exe": ".exe", "dll": ".dll", "ps1": ".ps1", "bat": ".bat",
    "vbs": ".vbs", "js": ".js", "doc": ".doc", "xls": ".xls",
    "pdf": ".pdf", "zip": ".zip", "rar": ".rar", "jar": ".jar",
    "python": ".py",
}


def derive_extension(sample_path: Path, package: str, original_name: str = "") -> str:
    """The extension Cape and the guest need, from whichever source has one.

    The extension is NOT cosmetic: Cape picks its analysis package from it, and
    Windows decides how to launch the file by it. It is carried through the
    rename below for that reason.
    """
    for candidate in (original_name, sample_path.name):
        if candidate and "." in candidate:
            return Path(candidate).suffix
    return _EXT_MAP.get(package, "")


def derive_filename(sample_path: Path, package: str, original_name: str = "",
                    neutral: bool = True) -> str:
    """The filename the GUEST sees. Content-derived by default (#634).

    Samples used to be submitted under their curation name — `salat.exe`,
    `WarmCookie_36b43e83.exe` — and the guest wrote that name into its own
    process command lines and module paths:

        "C:\\WINDOWS\\sysnative\\regsvr32.exe" C:\\WINDOWS\\TEMP\\WarmCookie_36b43e83.exe.dll

    So every behavioural artefact carried our own label for the sample, and an
    arm shown that evidence was shown the answer. Five of sixteen corpus
    samples leaked their family this way. Technique recall is scored against a
    HELD-OUT key (#491); a model told the family can recall that family's known
    TTPs from training instead of deriving them, and nothing downstream can
    tell the difference — the leaked name really is in the evidence, so a claim
    citing it is genuinely grounded.

    A sha256 stem removes the label without removing information the malware
    could legitimately use: these names were ours, not the sample's own
    distribution name. The extension is preserved because Cape's package
    selection and the guest's launch behaviour both depend on it.

    KNOWN TRADE-OFF: a sample that checks its own filename will behave
    differently under any rename. That is true of the old behaviour too — it
    checked against OUR invented name rather than its real one — so this does
    not lose fidelity we had. `original_name` is still recorded in the report
    as `sample_name` for the analyst; only the guest's view changes.

    Pass neutral=False to submit under the original name, for the case where
    the name is known to be behaviourally load-bearing.
    """
    ext = derive_extension(sample_path, package, original_name)
    if neutral:
        digest = hashlib.sha256(sample_path.read_bytes()).hexdigest()
        return f"{digest}{ext}"
    if original_name:
        return original_name
    name = sample_path.name
    if "." not in name and ext:
        name = f"{name}{ext}"
    return name


def submit_to_cape(sample_path: Path, tags: list[str], package: str = "",
                   filename: str = "", custom: str = "", clock: str = "",
                   machine: str = "", memory_dump: bool = False) -> int:
    """Submit sample to Cape API. Returns task ID.

    Args:
        clock: Guest VM clock setting in 'mm/dd/yyyy HH:MM:SS' format.
               If set, CAPE sets the guest clock before sample execution.
               Used to defeat date/time expiration checks.
        machine: the guest to pin this submission to. REQUIRED -- both guests
               are tagged x64, so tags alone do not select one.
        memory_dump: request a full-VM RAM dump. Off by default; see below.
    """
    if not machine:
        raise ValueError(MACHINE_REQUIRED)
    url = f"{CAPE_API_URL}/tasks/create/file/"
    submit_name = filename or sample_path.name
    data = {
        "tags": ",".join(tags),
        "machine": machine,
        "options": "procmemdump=1,procdump=1",
        "custom": custom,
    }
    # `memory` was hardcoded to "1" here for the life of this function, which is
    # a full-VM RAM dump taken after the analysis ends. At 8.6 GB a run, with
    # conf/memory.conf delete_memdump=no, eight runs filled the disk and CAPE
    # silently stopped scheduling below its freespace=50000 floor while every
    # service still reported active.
    #
    # It is now a deliberate, configured choice rather than a constant, because
    # the Volatility stage is the only consumer and it reads the dump off CAPE's
    # storage. Requesting one without reaping it is what exhausted the disk;
    # NOT requesting one silently disables Volatility. Both are real failures,
    # so neither is hidden behind a default nobody set.
    if memory_dump:
        data["memory"] = "1"
    if package:
        data["package"] = package
    if clock:
        data["clock"] = clock
    with sample_path.open("rb") as fh:
        resp = requests.post(
            url,
            files={"file": (submit_name, fh)},
            data=data,
            headers=cape_headers(),
            timeout=30,
        )
    resp.raise_for_status()
    result = resp.json()
    if result.get("error"):
        raise ValueError(f"Cape submission error: {result.get('error_value', result)}")
    return result["data"]["task_ids"][0]


def poll_cape_task(task_id: int) -> dict:
    """Poll Cape API until the task is reported, fails, or the wait runs out.

    The wait running out is two different facts, and they are reported apart
    (#795): `timeout` when CAPE started the task and it did not finish in time,
    `never_started` when the task was still `pending` throughout, which is what
    a scheduler blocked on its free-space floor looks like from here. A
    terminal CAPE failure status is returned as soon as it is seen rather than
    waited out.
    """
    url = f"{CAPE_API_URL}/tasks/view/{task_id}/"
    start = time.time()
    last_status = ""
    started = False

    while time.time() - start < CAPE_TIMEOUT:
        try:
            resp = requests.get(url, headers=cape_headers(), timeout=10)
            resp.raise_for_status()
            data = resp.json().get("data", {})
            status = data.get("status", "unknown")

            if status != last_status:
                elapsed = int(time.time() - start)
                print(f"  Cape task {task_id}: {status} ({elapsed}s)")
                last_status = status
            if status in CAPE_STARTED_STATUSES:
                started = True

            if status == "reported":
                return data
            if status in CAPE_TERMINAL_FAILED_STATUSES:
                print(f"  [!] Cape task {task_id} ended as {status}", file=sys.stderr)
                return data

        except requests.RequestException as e:
            print(f"  [!] Cape API error: {e}", file=sys.stderr)

        time.sleep(CAPE_POLL_INTERVAL)

    outcome = "timeout" if started else "never_started"
    if started:
        print(f"  [!] Cape timeout after {CAPE_TIMEOUT}s (last status: {last_status})",
              file=sys.stderr)
    else:
        print(f"  [!] Cape never started task {task_id} in {CAPE_TIMEOUT}s "
              f"(last status: {last_status or 'no answer'}); the scheduler is not "
              f"taking work — check free space against cuckoo.conf freespace (#795)",
              file=sys.stderr)
    return {"status": outcome, "id": task_id, "last_cape_status": last_status,
            "waited_seconds": CAPE_TIMEOUT}


def get_cape_signatures(cape_data: dict) -> list[str]:
    """Extract signature names from Cape task data."""
    # Cape stores signatures in the full report, not the task view.
    # Check the storage path for the report JSON.
    task_id = cape_data.get("id") or cape_data.get("task_id")
    if not task_id:
        return []
    report_path = Path(f"/opt/CAPEv2/storage/analyses/{task_id}/reports/report.json")
    if not report_path.exists():
        return []
    report, failure = load_cape_report(report_path)
    if failure:
        # extract_cape_intel reads the same file and records the failure in
        # report["cape"]["error"]; this caller can only return no signatures.
        print(f"  [!] Cape signatures not read: {failure}", file=sys.stderr)
        return []
    sigs = report.get("signatures")
    if not isinstance(sigs, list):
        return []
    return [s.get("name", "") for s in sigs if isinstance(s, dict)]


# What json.load raises for a Cape report.json that is valid JSON but cannot be
# read here, besides JSONDecodeError (a ValueError) and OSError (#702): the
# same set as stages/volatility._UNREADABLE_JSON (#692).
#
#   RecursionError  nesting past the decoder's limit (~5,000 levels, measured
#                   on Python 3.12.13 for Volatility's output; same decoder).
#   ValueError      an integer literal past the 4,300-digit conversion limit.
#   MemoryError     a file the decoder cannot hold.
#
# Cape's report is built from what the guest did, so neither is ruled out.
# Before, both readers caught only JSONDecodeError (plus OSError or KeyError),
# so these raised out of extract_cape_intel into run-pipeline's `except
# Exception` around the whole Cape stage, which replaced report["cape"] with
# {"task_id": None, "status": "error"} — losing the task id the later stages
# (PCAP, Volatility) read.
_UNREADABLE_REPORT = (OSError, ValueError, RecursionError, MemoryError)


def load_cape_report(report_path: Path) -> tuple[dict | None, str | None]:
    """Cape's report.json as a dict, or (None, why) when it cannot be read.

    ``why`` names the exception type only, never its text: a decoder message
    can quote the document, and the document is the guest's.
    """
    try:
        with report_path.open() as f:
            report = json.load(f)
    except _UNREADABLE_REPORT as e:
        return None, f"{type(e).__name__} reading Cape report JSON"
    if not isinstance(report, dict):
        return None, "Cape report JSON is not an object"
    return report, None


def _get_arg(args, name):
    """Extract a named argument from Cape's API call arguments list."""
    if isinstance(args, list):
        for a in args:
            if isinstance(a, dict) and a.get("name") == name:
                return a.get("value", "")
    elif isinstance(args, dict):
        return args.get(name, "")
    return ""


def _parse_size(value: object) -> int | None:
    """Parse a Cape size argument, which may be decimal or hex, into an int.

    Cape is inconsistent: WriteProcessMemory's BufferLength arrives decimal, while
    NtWriteVirtualMemory's NumberOfBytesToWrite is frequently `0x1000`. Returns None
    for anything unparseable so callers can distinguish "not recorded" from "zero"
    — a distinction that matters, because only a KNOWN declared length can prove a
    buffer was truncated.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    text = str(value).strip()
    if not text:
        return None
    try:
        parsed = int(text, 16) if text.lower().startswith("0x") else int(text)
    except ValueError:
        return None
    return parsed if parsed >= 0 else None


def extract_injection_buffers(full_report: dict, output_dir: Path) -> list[dict]:
    """Extract injected shellcode bytes from Cape's WriteProcessMemory traces.

    Cape captures the exact bytes written to another process's memory during
    injection. We extract these directly — no need for Volatility malfind
    to find them in a memory dump.

    Each buffer is written to a file for artifact extraction and optionally
    Ghidra analysis (>= 1KB).

    Returns list of injection records with file paths.
    """
    behavior = full_report.get("behavior", {})
    processes = behavior.get("processes", [])
    injections = []
    seen = set()

    inject_dir = output_dir / "cape_injections"
    inject_dir.mkdir(parents=True, exist_ok=True)

    for proc in processes:
        source_pid = proc.get("process_id", 0)
        source_name = proc.get("process_name", "unknown")
        calls = proc.get("calls", [])

        for call in calls:
            api = call.get("api", "")
            args = call.get("arguments", [])

            # WriteProcessMemory / NtWriteVirtualMemory — cross-process injection
            if api not in ("WriteProcessMemory", "NtWriteVirtualMemory"):
                continue

            target_pid_str = _get_arg(args, "ProcessId")
            base_addr = _get_arg(args, "BaseAddress")
            buffer_data = _get_arg(args, "Buffer")
            # How many bytes the malware ASKED to write, which is not necessarily how
            # many Cape captured — see the truncation check below.
            declared_size = _parse_size(
                _get_arg(args, "BufferLength") or _get_arg(args, "NumberOfBytesToWrite"))

            target_pid = int(target_pid_str) if target_pid_str and str(target_pid_str).isdigit() else 0
            if not target_pid or target_pid == source_pid:
                continue
            if not buffer_data:
                continue

            # Dedup by (target_pid, address)
            key = (target_pid, base_addr)
            if key in seen:
                continue
            seen.add(key)

            # Decode the buffer bytes
            # Cape stores Buffer as a Python escaped string like "\xe8\x89\x00\x00"
            try:
                if isinstance(buffer_data, str):
                    # Decode Python escape sequences (\xe8 → byte 0xe8)
                    raw_bytes = buffer_data.encode("utf-8").decode("unicode_escape").encode("latin-1")
                elif isinstance(buffer_data, bytes):
                    raw_bytes = buffer_data
                else:
                    continue
            except (UnicodeDecodeError, ValueError):
                # Fallback: try latin-1 direct encoding. A malformed buffer in
                # an untrusted report should be skipped, not abort extraction.
                try:
                    raw_bytes = buffer_data.encode("latin-1") if isinstance(buffer_data, str) else buffer_data
                except (UnicodeEncodeError, ValueError):
                    continue

            if len(raw_bytes) < 8:
                continue

            # Write buffer to file
            safe_addr = base_addr.replace("0x", "") if base_addr else "unknown"
            filename = f"inject_{source_pid}_to_{target_pid}_at_{safe_addr}.bin"
            filepath = inject_dir / filename
            # The bytes are the sample's own memory, and the report directory is
            # group-writable (and receives container output): never written
            # through a planted link, at the file or at any directory above it.
            try:
                safe_write.write_bytes(filepath, raw_bytes, root=output_dir)
            except (OSError, ValueError) as e:
                print(f"    [!] injection buffer not written, path refused: {filename}: {e}")
                continue

            import hashlib
            content_hash = hashlib.sha256(raw_bytes).hexdigest()

            # Cape caps how much of a buffer argument it records, so a large injection
            # can arrive SHORTER than the malware asked to write. Nothing downstream
            # could tell the difference: `size` is the captured length, it is what the
            # report shows an analyst, and it is what gates Ghidra analysis
            # (`analyze_with_ghidra: size >= 1024`). A truncated buffer was therefore
            # indistinguishable from a complete one in the path the README calls
            # ground-truth shellcode extraction -- partial shellcode hashed, scanned and
            # reported as whole. The declared length was parsed and discarded.
            truncated = declared_size is not None and declared_size > len(raw_bytes)
            if truncated:
                print(f"    [!] injection buffer TRUNCATED by Cape: captured "
                      f"{len(raw_bytes)} of {declared_size} bytes "
                      f"(pid {source_pid} -> {target_pid} at {base_addr}); "
                      f"treat the extracted payload as partial", flush=True)

            injections.append({
                "source_pid": source_pid,
                "source_process": source_name,
                "target_pid": target_pid,
                "injection_address": base_addr,
                "size": len(raw_bytes),
                # What the malware asked to write (None when Cape did not record it),
                # and whether we got less than that.
                "declared_size": declared_size,
                "truncated": truncated,
                "api": api,
                "path": filepath,
                "filename": filename,
                "content_hash": content_hash,
            })

    # Dedup by content — Emotet injects the same stub into dozens of processes.
    # Keep one representative per unique buffer, track all targets.
    unique = {}
    for inj in injections:
        h = inj["content_hash"]
        if h not in unique:
            unique[h] = {**inj, "all_targets": []}
        unique[h]["all_targets"].append({
            "pid": inj["target_pid"],
            "address": inj["injection_address"],
        })

    deduped = list(unique.values())
    if len(deduped) < len(injections):
        print(f"    Deduped injection buffers: {len(injections)} → {len(deduped)} unique")
        for d in deduped:
            print(f"      {d['source_process']} → {len(d['all_targets'])} targets ({d['size']} bytes)")

    return deduped


def dedupe_tcp_connections(tcp: list, limit: int = 200) -> tuple:
    """(destinations, attempt_total, unique_count) from Cape's raw tcp list.

    Deduplicated by destination, because the raw list is almost entirely
    repetition. Measured across the 12-sample corpus after the DNS fix: 1540
    connection rows resolved to 24 unique destinations — exactly TWO per sample,
    since INetSim answers every lookup with the detonation gateway so all
    traffic lands on :80 and :443 of one address.

    The previous `tcp[:50]` stored fifty near-identical rows to convey two facts
    and silently dropped the rest. Every one of the 12 samples exceeded 50
    (87-219 rows), where before the DNS fix none reached it at all because
    nothing could resolve. A truncated list that reads as a count is the same
    substitution this pipeline keeps finding.

    Deduplicating is smaller AND says more: `attempt_total` survives, where
    truncation hid it.

    `src` is dropped. Ephemeral source ports differ per connection, which is
    what made the rows look distinct while carrying nothing; they are not an
    IOC and no consumer reads them.

    A destination that is NOT the detonation gateway means the sample reached
    for a hardcoded address, bypassing DNS entirely. Deduplication is what keeps
    that visible instead of buried under hundreds of gateway rows — so no cap
    is applied before dedup, only after, and 200 distinct destinations is far
    beyond anything observed.

    Attempts count retries as well as intent: INetSim never completes a real C2
    handshake, so a sample that keeps retrying inflates this. It is not a beacon
    interval and must not be read as one.
    """
    attempts: dict = {}
    for c in tcp:
        if not isinstance(c, dict):
            continue
        dst = f"{c.get('dst', '')}:{c.get('dport', '')}"
        attempts[dst] = attempts.get(dst, 0) + 1
    ordered = [{"dst": dst, "attempts": n}
               for dst, n in sorted(attempts.items(), key=lambda kv: (-kv[1], kv[0]))]
    return ordered[:limit], len(tcp), len(attempts)


def detonation_health(full_report: dict) -> dict:
    """Did CAPE actually OBSERVE the sample?

    Kept separate from extract_cape_intel so it can be tested against a report
    dict; extract_cape_intel reads report.json off CAPE's storage by task id.
    """
    procs = (full_report.get("behavior") or {}).get("processes") or []
    info = full_report.get("info") or {}
    # debug.log is the guest analysis.log verbatim, so the answer travels with
    # the report and needs no second read of CAPE's storage.
    analyzer_log = (full_report.get("debug") or {}).get("log") or ""
    hollowed = sorted({int(p) for p in _HOLLOWED_RE.findall(analyzer_log)})
    loaded = {int(p) for p in _MONITOR_LOADED_RE.findall(analyzer_log)}
    traced = sorted(p for p in hollowed if p in loaded)
    lost = sorted(p for p in hollowed if p not in loaded)

    # Tier is a property of OUR OBSERVATION, not of the sample. The malware runs
    # identically every time -- parent API counts are byte-identical across runs
    # -- and the tier records how many of its hollowed children CAPE managed to
    # watch. Conditioning on it turns an apparently +/-8 instrument into +/-0.5,
    # because the "noise floor" in #518 was tier-mixing, not measurement error.
    #
    #   CLEAN     every hollowed child traced    signatures 34.3 +/- 0.7
    #   PARTIAL   some traced, some lost         signatures 32.2 +/- 0.4
    #   ALL-LOST  none traced                    signatures 20.8 +/- 0.4
    #   NO-HOLLOW sample never reached hollowing -- NOT a success, see below
    #
    # NO-HOLLOW exists because "every hollowed child was traced" is vacuously
    # true when nothing was hollowed. That vacuous pass scored three plainly
    # dead runs as CLEAN before it was caught, which is the same shape as the
    # defect this whole investigation is about.
    if not hollowed:
        tier = "NO-HOLLOW"
    elif not traced:
        tier = "ALL-LOST"
    elif lost:
        tier = "PARTIAL"
    else:
        tier = "CLEAN"

    bases = {int(pid): int(base, 16)
             for pid, base in _CHILD_IMAGEBASE_RE.findall(analyzer_log)}

    return {
        "tier": tier,
        "hollowed_pids": hollowed,
        "traced_pids": traced,
        "lost_pids": lost,
        "child_image_bases": {str(p): hex(bases[p]) for p in hollowed if p in bases},
        "process_count": len(procs),
        "api_calls_total": sum(len(pr.get("calls") or []) for pr in procs),
        "duration_s": info.get("duration"),
        "hit_analysis_timeout": bool(info.get("timeout")),
        "monitor_injection_failed_pids": sorted(
            {int(p) for p in _INJECT_FAILED_RE.findall(analyzer_log)}),
        "monitors_loaded": len(
            {int(p) for p in _MONITOR_LOADED_RE.findall(analyzer_log)}),
        "vanished_pids": sorted(
            {int(p) for p in _PROCESS_VANISHED_RE.findall(analyzer_log)}),
        "clean_exit_pids": sorted(
            {int(p) for p in _PROCESS_EXITED_RE.findall(analyzer_log)}),
    }


def confined_payload_path(raw: str, task_id, storage: Path = CAPE_STORAGE) -> Path | None:
    """A payload path from CAPE's report, if it is a regular file in this task's own
    payload directories (CAPE, files, procdump, dropped); None otherwise.

    The path is CAPE's text, and later stages open it and hand its bytes to Ghidra
    and the model. It was used as given, so a report naming any file the pipeline
    can read (its own config, another task's data) would have it analysed and sent
    on. Checked on the resolved path; a symlink is refused, not followed. Every
    recorded payload path is <storage>/<task>/CAPE/<sha256> (78 of 78, 2026-12-04).
    """
    if not raw or task_id in (None, ""):
        return None
    p = Path(raw)
    try:
        if p.is_symlink() or not p.is_file():
            return None
        real = p.resolve(strict=True)
        rel = real.relative_to((storage / str(task_id)).resolve())
    except (OSError, ValueError):
        return None
    if len(rel.parts) < 2 or rel.parts[0] not in PAYLOAD_SUBDIRS:
        return None
    return real


def extract_cape_intel(cape_data: dict, output_dir: Path = None) -> dict:
    """Extract rich intelligence from Cape's full analysis report.

    Pulls: behavioral signatures with MITRE TTPs, network IOCs (DNS, domains,
    hosts), CAPE config extraction (C2s, keys), payload metadata, and
    injected shellcode buffers from API call traces.
    """
    task_id = cape_data.get("id") or cape_data.get("task_id")
    if not task_id:
        return {}
    report_path = Path(f"/opt/CAPEv2/storage/analyses/{task_id}/reports/report.json")
    if not report_path.exists():
        return {}
    full_report, failure = load_cape_report(report_path)
    if failure:
        return {"error": f"Failed to parse Cape report JSON ({failure})"}

    intel = {}

    # Behavioral signatures with severity and descriptions
    sigs = full_report.get("signatures", [])
    intel["signatures"] = [
        {
            "name": s.get("name", ""),
            "severity": s.get("severity", 0),
            "description": s.get("description", ""),
        }
        for s in sigs
    ]

    # Extract injection PIDs from signature data — Cape knows exactly which
    # processes were involved in injection. These PIDs can guide Volatility's
    # malfind analysis to the most interesting memory regions.
    injection_pids = set()
    injection_details = []
    injection_sig_names = [
        "creates_suspended_process", "resumethread_remote_process",
        "injection_write_process", "injection_write_exe_process",
        "injection_rwx", "injection_module_stomping_probing",
    ]
    for s in sigs:
        if s.get("name", "") not in injection_sig_names:
            continue
        for d in s.get("data", []):
            # Extract PIDs from data entries
            if isinstance(d, dict):
                pid = d.get("pid")
                if pid and isinstance(pid, int):
                    injection_pids.add(pid)
                # Parse text descriptions for target PIDs
                for key in ("thread_resumed", "write_memory", "write_exe_memory"):
                    text = d.get(key, "")
                    if text:
                        injection_details.append(text)
                        # Extract "process ID XXXX" patterns
                        import re
                        pids_in_text = re.findall(r'process ID (\d+)', text)
                        for p in pids_in_text:
                            injection_pids.add(int(p))

    intel["injection_pids"] = sorted(injection_pids)
    intel["injection_details"] = injection_details[:20]

    # MITRE TTPs from Cape signatures (already mapped by Cape)
    ttps = full_report.get("ttps", [])
    cape_mitre = []
    for entry in ttps:
        sig_name = entry.get("signature", "")
        for ttp in entry.get("ttps", []):
            cape_mitre.append({"id": ttp, "source_signature": sig_name})
    intel["mitre_ttps"] = cape_mitre

    # Network IOCs
    net = full_report.get("network", {})
    network_iocs = {}

    dns = net.get("dns", [])
    if dns:
        network_iocs["dns_queries"] = [
            {"domain": d.get("request", ""), "type": d.get("type", ""),
             "answers": d.get("answers", [])}
            for d in dns[:50]
        ]

    domains = net.get("domains", [])
    if domains:
        network_iocs["domains"] = [
            {"domain": d.get("domain", ""), "ip": d.get("ip", "")}
            for d in domains[:50]
        ]

    hosts = net.get("hosts", [])
    if hosts:
        network_iocs["hosts"] = hosts[:50]

    http = net.get("http", [])
    if http:
        network_iocs["http_requests"] = [
            {"url": h.get("uri", ""), "method": h.get("method", ""),
             "host": h.get("host", "")}
            for h in http[:50]
        ]

    tcp = net.get("tcp", [])
    if tcp:
        conns, total, uniq = dedupe_tcp_connections(tcp)
        network_iocs["tcp_connections"] = conns
        network_iocs["tcp_attempts_total"] = total
        network_iocs["tcp_destinations_total"] = uniq

    if network_iocs:
        intel["network"] = network_iocs

    # CAPE config extraction (C2 addresses, encryption keys, campaign IDs)
    cape_data_section = full_report.get("CAPE", {})
    configs = cape_data_section.get("configs", [])
    if configs:
        intel["extracted_configs"] = configs

    # The families CAPE named (YARA on unpacked payloads, behaviour, VirusTotal), with
    # what matched. Dropped here until 2026-12-28, so a named sample read "unknown".
    detections = summarise_detections(full_report)
    if detections:
        intel["detections"] = detections

    # CAPE payloads (unpacked/injected code extracted by Cape)
    payloads = cape_data_section.get("payloads", [])
    if payloads:
        intel["payloads_extracted"] = len(payloads)
        intel["payload_samples"] = [
            {"sha256": p.get("sha256", "")[:20] + "...", "size": p.get("size", 0)}
            for p in payloads[:10]
        ]
        # Save paths of large payloads for Ghidra + LLM analysis. Only paths inside
        # this task's own payload directories (confined_payload_path); the count of
        # any refused is recorded, so a dropped payload is visible, not silent.
        large_payloads, refused = [], 0
        for p in sorted(payloads, key=lambda x: x.get("size", 0), reverse=True):
            if p.get("size", 0) < 1024 or not p.get("path"):
                continue
            real = confined_payload_path(p["path"], task_id)
            if real is None:
                refused += 1
                continue
            large_payloads.append({
                "path": str(real),
                "sha256": p.get("sha256", ""),
                "size": p.get("size", 0),
                "cape_type": p.get("cape_type", "unknown"),
            })
        large_payloads = large_payloads[:5]  # top 5 by size
        if refused:
            intel["payload_paths_refused"] = refused
        if large_payloads:
            intel["large_payloads"] = large_payloads

    # Detonation health — whether CAPE actually OBSERVED the sample, recorded so
    # the report can be judged without re-reading CAPE's storage.
    #
    # observed_behaviour is only a measurement when the sample was instrumented.
    # Across three #518 corpus runs quasarrat scored 55, 17, 45 and warzonerat
    # 51, 30, 51; averaging the low values in as data is what produced the
    # +/-15-25 noise floor.
    #
    # Those low runs are NOT the sample dying. A controlled 5x quasarrat repro on
    # an idle host (tasks 1117-1121) showed the sample behaving identically every
    # time: it hollows two children, CreateProcessW succeeds, and the parent runs
    # 4,112-4,118 calls before a clean NtTerminateProcess. In the one failed run
    # CAPE injected its monitor into both children and neither ever called back
    # LOADED, so 45-90k calls of payload behaviour went unrecorded and the
    # analysis ended with the process list empty. The guest Application event log
    # holds no crash record, so this is lost instrumentation, not a dead sample.
    #
    # Hence two DIRECT signals rather than the api_calls_total heuristic, which
    # only infers the failure. CAPE names the PIDs it lost:
    #
    #   INJECT_LIST gains a pid on injection (analyzer.py:1412) and loses it when
    #   the injected DLL reports LOADED (analyzer.py:1099). Whatever remains at
    #   complete() is logged as "Monitor injection attempted but failed".
    #
    # monitors_loaded is the companion signal: task 1103 lost a child with NO
    # injection warning at all, so a run can be under-instrumented without one.
    # Both are read from debug.log, which is the verbatim guest analysis.log.
    intel["detonation"] = detonation_health(full_report)

    # Process command lines — used by cross_correlate for cmdline spoofing detection
    behavior = full_report.get("behavior", {})
    process_cmdlines = {}
    for proc in behavior.get("processes", []):
        pid = proc.get("process_id", 0)
        cmdline = proc.get("environ", {}).get("CommandLine", "") or proc.get("command_line", "")
        if pid and cmdline:
            process_cmdlines[pid] = cmdline
    if process_cmdlines:
        intel["process_cmdlines"] = process_cmdlines

    # Process tree + per-process API counts for the investigation agent's
    # get_api_traces tool (#406). The API answers from this report only, and
    # until this key existed it read cape.behavior, which nothing wrote, so it
    # reported zero processes for every analysis.
    process_activity = summarize_process_activity(full_report)
    if process_activity is not None:
        intel["process_activity"] = process_activity

    # Mutex IOCs from API traces — CreateMutex/OpenMutex calls with
    # process attribution and create-vs-check distinction.
    mutex_iocs = []
    benign_mutex_prefixes = [
        "\\BaseNamedObjects\\SM0:", "\\Sessions\\", "\\BaseNamedObjects\\DBWinMutex",
        "\\BaseNamedObjects\\_SHuassist.", "\\BaseNamedObjects\\MSCTF.",
        "\\BaseNamedObjects\\ZonesCacheCounterMutex",
        "\\BaseNamedObjects\\ZonesLockedCacheCounterMutex",
        "\\BaseNamedObjects\\CTF.", "\\BaseNamedObjects\\WininetConnectionMutex",
        "\\BaseNamedObjects\\WininetProxyRegistryMutex",
        "\\BaseNamedObjects\\WininetStartupMutex",
        "\\BaseNamedObjects\\RasPbFile",
    ]
    seen_mutexes = set()
    for proc in behavior.get("processes", []):
        pid = proc.get("process_id", 0)
        proc_name = proc.get("process_name", "?")
        for call in proc.get("calls", []):
            api = call.get("api", "")
            if api not in ("NtCreateMutant", "NtOpenMutant",
                           "CreateMutexA", "CreateMutexW",
                           "OpenMutexA", "OpenMutexW"):
                continue
            # Extract mutex name from arguments
            mutex_name = ""
            for arg in call.get("arguments", []):
                if isinstance(arg, dict) and arg.get("name") in ("MutexName", "Name", "lpName"):
                    mutex_name = arg.get("value", "")
                    break
            if not mutex_name:
                continue
            # Skip known Windows noise
            if any(mutex_name.startswith(prefix) for prefix in benign_mutex_prefixes):
                continue
            # Dedup
            dedup_key = (proc_name, mutex_name)
            if dedup_key in seen_mutexes:
                continue
            seen_mutexes.add(dedup_key)
            is_create = "Create" in api or "NtCreateMutant" == api
            mutex_iocs.append({
                "name": mutex_name,
                "process": proc_name,
                "pid": pid,
                "action": "create" if is_create else "check",
                "api": api,
                "timestamp": call.get("time", 0),
            })
    if mutex_iocs:
        intel["mutex_iocs"] = mutex_iocs[:50]

    # Malscore
    intel["malscore"] = full_report.get("malscore", 0)

    # Extract injected shellcode buffers from API traces
    if output_dir:
        injections = extract_injection_buffers(full_report, output_dir)
        if injections:
            intel["injection_buffers"] = [
                {k: str(v) if isinstance(v, Path) else v for k, v in inj.items()}
                for inj in injections
            ]

    return intel
