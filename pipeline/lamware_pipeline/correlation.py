# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""Family/severity/MITRE helpers (pure functions of the report dict).

cross_correlate() now lives in correlation_rules.py and is re-exported here
for backward compatibility. This module retains determine_family(),
calculate_severity(), and build_mitre_mapping() — the family-detection
priority chain, severity scoring, and MITRE ATT&CK mapping helpers.
"""
from .correlation_rules import (  # noqa: F401  (back-compat public re-exports)
    correlation_warnings,
    cross_correlate,
)
from .family import family_evidence

__all__ = [
    "determine_family",
    "calculate_severity",
    "build_mitre_mapping",
    "cross_correlate",
    "correlation_warnings",
]


def determine_family(report: dict) -> str:
    """The family the report's best evidence names, or "unknown".

    Records how it was reached: `_family_source` (the winning source, as before) and
    `family_evidence` (every source's name, what matched, and whether they agree).
    Ranking and matching are in lamware_pipeline.family.
    """
    evidence = family_evidence(report)
    report["family_evidence"] = evidence
    report["_family_source"] = evidence["source"]
    return evidence["family"]


# Family sources that come from a MODEL rather than from code. `evasion_analysis`
# belongs here and is easy to miss: the evasion hunter is a run_interpret() call, so
# its "likely behavior" family and its self-reported `confidence` are both LLM output
# wearing a programmatic-looking key.
_LLM_DERIVED_SOURCES = frozenset({"llm_interpretation", "evasion_analysis"})


def _band(score: int | float) -> str:
    if score >= 30:
        return "critical"
    if score >= 20:
        return "high"
    if score >= 10:
        return "medium"
    return "low"


def calculate_severity(report: dict) -> str:
    """Calculate severity. Returns the PROGRAMMATIC verdict (GHSA-f5q8-v78c-mr55).

    THREAT_MODEL.md §4.3/§5 justify accepting best-effort prompt-injection defence
    with: "LLM output never sets verdicts or triggers pipeline actions... a
    fully-deceived model corrupts a narrative, not a decision."

    That was false. This function scored LLM-produced fields directly — capability
    count (+5), the evasion hunter's self-reported confidence (+15), and a family
    that may itself be LLM-derived (+10). Up to +30 against a `critical` threshold
    of 30: model output alone could set the top verdict, and the inverse could talk
    a real threat down to `low`. A sample that reaches the context can argue about
    its own severity, and the deflation direction is the dangerous one, because a
    `low` verdict is what nobody looks at twice.

    So the two are scored separately:

      _severity_score              deterministic evidence only — DRIVES the verdict
      _severity_score_llm_context  model-asserted signal — recorded, never decisive
      _severity_band_with_llm      what the band WOULD be including it

    The LLM contribution is kept rather than discarded because it is genuinely
    informative; it just cannot be load-bearing. A large gap between the two bands
    is itself worth an analyst's attention — it means the model and the evidence
    disagree, which is either a real find or an injection attempt.

    Scoring sources (programmatic):
    - Cape malscore and behavioral signatures
    - YARA match count and rule severity
    - Known malware family identification, when NOT model-derived
    - Office macro and Go offensive-module detection
    """
    score = 0
    llm_score = 0
    llm_inputs: list[str] = []
    cape = report.get("cape", {})

    # Cape malscore (0-10)
    malscore = cape.get("malscore", 0)
    if isinstance(malscore, (int, float)):
        score += malscore * 3  # 0-30 points

    # High-severity Cape signatures
    for sig in cape.get("signatures", []):
        sev = sig.get("severity", 0)
        if sev >= 3:
            score += 3
        elif sev >= 2:
            score += 1

    # Injection behavior
    injection_bufs = cape.get("injection_buffers", [])
    if injection_bufs:
        score += 10

    # Network C2
    network = cape.get("network", {})
    dns = network.get("dns_queries", [])
    if dns:
        score += 5

    # Cross-correlations
    for finding in report.get("cross_correlations", []):
        if finding.get("severity") == "critical":
            score += 10
        elif finding.get("severity") == "high":
            score += 5

    # --- Additional signals beyond Cape ---

    # Known malware family = at least medium severity — but only when the family
    # came from evidence. determine_family() already records its provenance in
    # `_family_source`, so this needs no new plumbing.
    family = report.get("family", "unknown")
    if family != "unknown":
        if report.get("_family_source") in _LLM_DERIVED_SOURCES:
            llm_score += 10
            llm_inputs.append(
                f"family={family!r} (source: {report.get('_family_source')})")
        else:
            score += 10

    # YARA match count — many matches = well-known malicious
    triage = report.get("triage", {})
    yara_count = len(triage.get("yara_matches", []))
    if yara_count >= 10:
        score += 5
    elif yara_count >= 5:
        score += 3

    # Evasion detected — sandbox-aware samples are typically sophisticated
    # `confidence` is a raw string the evasion-hunter MODEL emitted about its own
    # output (run-pipeline.py: report["evasion_analysis"] = run_interpret(...)).
    # It was the single largest model-controlled contribution at +15.
    evasion = report.get("evasion_analysis", {})
    if evasion.get("enabled") and evasion.get("analysis"):
        confidence = evasion["analysis"].get("confidence", "")
        if confidence == "high":
            llm_score += 15
            llm_inputs.append("evasion confidence=high")
        elif confidence == "medium":
            llm_score += 10
            llm_inputs.append("evasion confidence=medium")

    # Office macro mraptor flags — auto_exec + write + execute = high confidence
    office_data = report.get("office_analysis", {})
    if office_data.get("has_macros"):
        mraptor = office_data.get("mraptor_flags", {})
        if mraptor.get("auto_exec") and mraptor.get("execute"):
            score += 10  # auto-exec + execute = likely malicious
        if mraptor.get("write"):
            score += 3  # file write capability
        if office_data.get("obfuscation_indicators"):
            score += 5  # legitimate macros are rarely obfuscated
        if office_data.get("xlm_detected"):
            score += 5  # XLM macros are almost exclusively malicious

    # PowerShell obfuscation and offensive tool indicators
    ps_data = report.get("powershell_analysis", {})
    if ps_data.get("analysis_success"):
        # Encoded command from CAPE = suspicious
        if ps_data.get("cape_extracted") or ps_data.get("input_mode") == "encoded_command":
            score += 5
        # Heavy obfuscation
        if ps_data.get("layer_count", 0) > 2:
            score += 5
        # Offensive tool patterns
        for s in ps_data.get("strings_of_interest", []):
            if isinstance(s, dict) and s.get("type") in ("offensive_tool", "credential_access"):
                score += 10
                break
        # Download cradle
        for s in ps_data.get("strings_of_interest", []):
            if isinstance(s, dict) and s.get("type") == "download_cradle":
                score += 5
                break

    # Go offensive tool module detected (Sliver, Merlin, etc.)
    go_data = report.get("go_analysis", {})
    for s in go_data.get("strings_of_interest", []):
        if isinstance(s, dict) and s.get("type") == "offensive_tool":
            score += 15
            break

    # Capability COUNT is a number the model chose. "List ten capabilities" is a
    # one-line injection.
    llm = report.get("llm_interpretation", {}).get("analysis", {})
    capabilities = llm.get("capabilities", [])
    if len(capabilities) >= 10:
        llm_score += 5
        llm_inputs.append(f"{len(capabilities)} capabilities")
    elif len(capabilities) >= 5:
        llm_score += 3
        llm_inputs.append(f"{len(capabilities)} capabilities")

    report["_severity_score"] = score
    report["_severity_score_llm_context"] = llm_score
    report["_severity_llm_inputs"] = llm_inputs
    report["_severity_band_with_llm"] = _band(score + llm_score)

    return _band(score)


def build_mitre_mapping(report: dict) -> list[dict]:
    """Build MITRE ATT&CK mapping from Cape TTPs — no LLM needed.

    Cape already maps its behavioral signatures to MITRE technique IDs.
    The LLM can add techniques it discovers in code, but the Cape mapping
    is the authoritative source.
    """
    techniques = {}
    cape = report.get("cape", {})

    for ttp in cape.get("mitre_ttps", []):
        tid = ttp.get("id", "")
        if tid and tid not in techniques:
            techniques[tid] = {
                "id": tid,
                "source_signature": ttp.get("source_signature", ""),
                "sources": ["Cape"],
            }

    # Add any from LLM interpretation (supplementary)
    llm = report.get("llm_interpretation", {})
    analysis = llm.get("analysis", {})
    for t in analysis.get("attack_techniques", []):
        tid = t.get("id", "")
        if tid:
            if tid in techniques:
                if "AI Reverse Engineering" not in techniques[tid]["sources"]:
                    techniques[tid]["sources"].append("AI Reverse Engineering")
            else:
                techniques[tid] = {
                    "id": tid,
                    "name": t.get("name", ""),
                    "sources": ["AI Reverse Engineering"],
                }

    return list(techniques.values())
