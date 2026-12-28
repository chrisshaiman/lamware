# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""The family comes from evidence, and the evidence is recorded.

The shapes are CAPE's own, from task 1358 (2026-12-27): a config keyed by its family,
and `detections` that carry only the hash each name was found on. The pipeline read
neither, so 16 of 17 saved reports with a QuasarRAT config said "unknown".
"""
import copy
import importlib.util
import json
import sys
import types
from pathlib import Path

import pytest
from lamware_eval.runner import init_payload_for
from lamware_pipeline.correlation import calculate_severity, determine_family
from lamware_pipeline.family import (
    SOURCES,
    canonical,
    families_in,
    family_evidence,
    summarise_detections,
)
from stages import cape as cape_mod
from stages.correlated_evidence import correlated_evidence

ROOT = Path(__file__).resolve().parents[2]
TARGET, PAYLOAD, LOADER, MEMORY = "1f" * 32, "81" * 32, "9b" * 32, "17" * 32

CAPE_1358 = {
    "target": {"file": {"sha256": TARGET, "cape_yara": []}},
    "detections": [{"family": "QuasarRAT", "details": [
        {"Yara": PAYLOAD}, {"Yara": LOADER}, {"Yara": MEMORY}]}],
    "CAPE": {
        "configs": [{"QuasarRAT": {"C2": ["198.51.100.7:4782"]},
                     "_associated_config_hashes": [{"md5": "6c", "sha256": PAYLOAD}],
                     "_associated_analysis_hashes": {"sha256": TARGET}}],
        "payloads": [
            {"sha256": PAYLOAD, "size": 356864, "cape_type": "QuasarRAT Payload: 32-bit executable",
             "cape_yara": [{"name": "QuasarRAT"}, {"name": "quasarrat_kingrat"}]},
            {"sha256": LOADER, "size": 90112, "cape_type": "QuasarRAT Payload",
             "cape_yara": [{"name": "quasarrat_kingrat"}]}]},
}
QUASAR_ALERTS = [{"signature": s} for s in (
    "ET MALWARE W32/Quasar 1.3/Venom RAT Connectivity Check 3",
    "ET MALWARE Common RAT Connectivity Check Observed",
    "ET INFO External IP Lookup api.ipify.org")]


def _report(**over) -> dict:
    return {"cape": {"extracted_configs": copy.deepcopy(CAPE_1358["CAPE"]["configs"]),
                     "detections": summarise_detections(CAPE_1358)}, **over}


def _llm(guess: str) -> dict:
    return {"analysis": {"malware_family_guess": guess}}


def _sources(ev: dict) -> dict:
    return {e["source"]: e for e in ev["entries"]}


# --- CAPE's names reach the report and decide -----------------------------------

def test_the_family_is_the_configs_key():
    report = {"cape": {"extracted_configs": copy.deepcopy(CAPE_1358["CAPE"]["configs"])}}
    assert determine_family(report) == "quasarrat"
    assert report["_family_source"] == "cape_config"


@pytest.mark.parametrize("configs, want", [
    ([{"family": "Emotet", "C2": "x"}], "emotet"),               # the old field still works
    ([{"malware": "Emotet"}], "emotet"),
    ([{"C2": "198.51.100.7"}], "unknown"),                       # a flat config names nothing
    ([{"_associated_config_hashes": [{"sha256": PAYLOAD}]}], "unknown"),
    ("not a list", "unknown"), ([None, 3], "unknown"),
])
def test_other_config_shapes(configs, want):
    assert determine_family({"cape": {"extracted_configs": configs}}) == want


def test_extract_cape_intel_carries_the_detections(tmp_path, monkeypatch):
    """The producer link: read by determine_family is worth nothing if not written."""
    f = tmp_path / "report.json"
    f.write_text(json.dumps(CAPE_1358))
    monkeypatch.setattr(cape_mod, "Path", lambda _p: f)
    intel = cape_mod.extract_cape_intel({"id": 1358})
    assert [d["family"] for d in intel["detections"]] == ["QuasarRAT"]
    del intel["extracted_configs"]
    report = {"cape": intel}
    assert determine_family(report) == "quasarrat" and report["_family_source"] == "cape_yara"


def test_a_detection_says_what_matched_and_where():
    m = summarise_detections(CAPE_1358)[0]["matches"]
    assert m[0] == {"by": "Yara", "on": PAYLOAD, "stage": "unpacked payload",
                    "rules": ["QuasarRAT", "quasarrat_kingrat"]}
    assert m[2] == {"by": "Yara", "on": MEMORY, "stage": "process memory"}
    text = _sources(family_evidence(_report()))["cape_yara"]["text"]
    assert "quasarrat_kingrat on 9b9b9b9b9b9b" in text and "process memory" in text


# --- one match is one piece of evidence -------------------------------------------

def test_a_config_and_the_rule_on_the_same_payload_count_once():
    assert family_evidence(_report())["independent"] == 1


def test_a_named_network_alert_is_a_second_piece():
    report = _report(pcap_analysis={"suricata": {"alerts": [
        {"signature": "ET MALWARE Quasar RAT CnC Checkin"}]}})
    ev = family_evidence(report)
    assert ev["independent"] == 2 and ev["disagree"] is False
    assert ev["names"] == {"quasar": ["cape_config", "cape_yara", "suricata"]}


def test_labels_and_models_never_add_to_our_evidence():
    ev = family_evidence(_report(bazaar_family="QuasarRAT", llm_interpretation=_llm("quasar")))
    assert ev["independent"] == 1
    assert _sources(ev)["llm_interpretation"]["shown"] == "bazaar", "the model was told that label"
    assert "shown" not in _sources(family_evidence(_report(llm_interpretation=_llm("quasar"))))["llm_interpretation"]


# --- ranking and disagreement ------------------------------------------------------

def test_our_evidence_beats_the_outside_label_and_the_model_and_says_they_disagree():
    report = _report(bazaar_family="njRAT", llm_interpretation=_llm("nanocore"))
    assert determine_family(report) == "quasarrat"
    ev = report["family_evidence"]
    assert ev["disagree"] is True
    assert ev["names"] == {"quasar": ["cape_config", "cape_yara"], "njrat": ["bazaar"],
                           "nanocore": ["llm_interpretation"]}


def test_without_our_evidence_the_label_then_the_model_is_used_and_named_as_such():
    report = {"bazaar_family": "njRAT", "llm_interpretation": _llm("nanocore")}
    assert determine_family(report) == "njrat" and report["_family_source"] == "bazaar"
    assert report["family_evidence"]["independent"] == 0
    report = {"llm_interpretation": _llm("nanocore")}
    assert determine_family(report) == "nanocore" and report["_family_source"] == "llm_interpretation"


def test_capes_virustotal_name_is_an_outside_label():
    full = {"detections": [{"family": "Emotet", "details": [{"VirusTotal": TARGET}]}]}
    ev = family_evidence({"cape": {"detections": summarise_detections(full)}})
    assert (ev["source"], ev["independent"]) == ("virustotal", 0)


def test_specific_evidence_ranks_above_labels_and_everything_above_models():
    """Only the broad matches (rules on the packed original, AV-style engines) rank
    below a community label. A model's guess is always last."""
    broad = {"yara_rules", "cape_other"}
    order = [("broad" if name in broad else kind) for name, kind in SOURCES]
    assert order == sorted(order, key=["own", "outside", "broad", "model"].index)


def test_different_spellings_do_not_disagree():
    assert canonical("QuasarRAT") == canonical("Quasar") == canonical("xRAT")
    assert canonical("Unknown") == canonical(None) == canonical("n/a") == ""
    assert family_evidence(_report(llm_interpretation=_llm("Quasar")))["disagree"] is False


# --- network alerts ------------------------------------------------------------------

def test_an_alert_that_fits_two_families_or_none_is_kept_without_a_name():
    ev = family_evidence({"pcap_analysis": {"suricata": {"alerts": QUASAR_ALERTS}}})
    assert ev["family"] == "unknown" and ev["entries"] == []
    assert ev["unnamed_malware_alerts"] == [a["signature"] for a in QUASAR_ALERTS[:2]], "ET INFO is not malware"


def test_a_hedged_alert_does_not_name_a_family():
    alerts = [{"signature": "ET MALWARE Possible Emotet Activity"}]
    assert family_evidence({"pcap_analysis": {"suricata": {"alerts": alerts}}})["family"] == "unknown"


# --- whole words -----------------------------------------------------------------------

@pytest.mark.parametrize("text, want", [
    ("displays a decoy window", []),
    ("continues to beacon", []),
    ("may play a role in persistence", []),
    ("creates havoc on the host", []),
    ("Play ransomware", ["play"]),
    ("likely the Conti locker", ["conti"]),
    ("play", ["play"]),
    ("RemcosRAT v4", ["remcos"]),
    ("MALW_Emotet_2023", ["emotet"]),
    ("Windows_Trojan_Raccoon_af6de1", ["raccoon"]),
    ("INDICATOR_SUSPICIOUS_Playback", []),
    ("Cobalt Strike beacon", ["cobaltstrike"]),
    ("a Sliver implant", ["sliver"]),
])
def test_family_names_match_as_words(text, want):
    assert families_in(text) == want


def test_a_models_ordinary_words_do_not_become_ransomware():
    report = {"llm_interpretation": _llm("loader that displays a decoy and continues")}
    assert determine_family(report) == "loader that displays a decoy and continues"
    assert report["family_evidence"]["names"] == {}, "a description is not a name to compare"
    rules = {"triage": {"yara_matches": [{"rule": "PE_Displays_Dialog"}]}}
    assert determine_family(rules) == "unknown"


# --- severity ----------------------------------------------------------------------------

def test_severity_moves_by_the_existing_family_points_and_no_more():
    """A name found by evidence scores +10, as any non-model name always has. So a
    sample CAPE named now scores what it was meant to; a model's name still does not."""
    base = {"cape": {"malscore": 4}}
    scores = {}
    for label, extra in (("none", {}), ("model", {"llm_interpretation": _llm("emotet")}),
                         ("config", {"cape": {"malscore": 4, **_report()["cape"]}})):
        r = {**copy.deepcopy(base), **extra}
        r["family"] = determine_family(r)
        scores[label] = (calculate_severity(r), r["_severity_score"])
    assert scores["none"] == scores["model"] == ("medium", 12)
    assert scores["config"] == ("high", 22)


# --- the name must not reach the model that is being tested (#670) -------------------------

MARK = "zzleakedfamily"


def _marked(ghidra: dict | None = None) -> dict:
    full = json.loads(json.dumps(CAPE_1358).replace("QuasarRAT", MARK).replace("quasarrat_kingrat", MARK))
    report = {"cape": {"extracted_configs": full["CAPE"]["configs"], "detections": summarise_detections(full),
                       "signatures": [{"name": "injection_write_process"}]},
              "ghidra": ghidra or {}, "dotnet_analysis": {
                  "analysis_success": True, "analysis_type": "dotnet_ilspy",
                  "decompilation": {"source": "class A { void B() {} }"}}}
    report["family"] = determine_family(report)
    assert report["family"] == MARK and MARK in json.dumps(report["family_evidence"])
    return report


def test_the_detected_name_reaches_neither_the_eval_nor_productions_agent():
    """An eval replays a finished report, which carries `family`, `family_evidence` and
    CAPE's names. None may be in what the arm is sent. Production's agent runs before
    the name is decided and gets the same `correlated_evidence`."""
    report = _marked()
    init, modality, source, _ = init_payload_for(report)
    assert modality != "native_pe" and init, "nothing was built, so nothing was checked"
    assert MARK not in json.dumps(init, default=str).lower() and MARK not in source.lower()
    assert correlated_evidence(report) and MARK not in json.dumps(correlated_evidence(report)).lower()


# --- what the analyst reads ------------------------------------------------------------------

def _load(filename: str, stubs=()):
    made = [n for n in stubs if n not in sys.modules]
    for n in made:
        stub = types.ModuleType(n)
        stub.markdown = lambda text, **kw: text
        stub.CSS = stub.HTML = lambda *a, **kw: None
        sys.modules[n] = stub
    name = "_family_" + Path(filename).stem.replace("-", "_")
    try:
        spec = importlib.util.spec_from_file_location(name, ROOT / filename)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
        return mod
    finally:
        for n in made + [name]:
            sys.modules.pop(n, None)


def test_the_pdf_shows_the_source_and_the_evidence_escaped():
    gr = _load("ansible/roles/pipeline/files/generate-report.py", ("markdown", "weasyprint"))
    report = _report(llm_interpretation=_llm("nanocore"), triage={"yara_matches": []})
    report["family"] = determine_family(report)
    html = gr.render_header(report)
    assert "configuration extracted" in html and "Sources disagree." in html
    assert ">Cape</span> <strong>quasarrat" in html, "a CAPE name must not print as AI"
    report = {"llm_interpretation": _llm("<img src=x>")}
    report["family"] = determine_family(report)
    html = gr.render_header(report)
    assert "<img" not in html and "AI Reverse Engineering" in html
    assert "Family evidence" not in gr.render_header({"family": "emotet"}), "older reports have none"


def test_the_summary_writer_is_given_the_evidence_on_single_lines():
    try:
        ig = _load("ansible/roles/interpret/files/interpret-ghidra.py")
    except ImportError as e:
        pytest.skip(f"interpret-ghidra.py needs container deps: {e}")
    report = _report(llm_interpretation=_llm("nano\ncore\n# new heading"))
    report["family"] = determine_family(report)
    lines = ig.family_lines(report)
    assert "decided by: cape_config" in lines[0] and "DISAGREE" not in lines[1]
    assert not any("\n" in ln for ln in lines) and any("QuasarRAT" in ln for ln in lines)
    assert len(ig.family_lines({"family": "emotet"})) == 1


def test_a_community_label_outranks_a_rule_on_the_packed_original_but_not_the_model():
    report = {"bazaar_family": "njRAT", "llm_interpretation": _llm("nanocore"),
              "triage": {"yara_matches": [{"rule": "Win_Emotet_Loader"}]}}
    assert determine_family(report) == "njrat" and report["_family_source"] == "bazaar"
    ev = family_evidence(report)
    assert ev["disagree"] and "emotet" in ev["names"], "the weaker match is still shown"
    del report["bazaar_family"]
    assert determine_family(report) == "emotet", "with no label, a rule still beats the model"


def test_the_test_models_fixed_answer_is_not_a_family():
    report = {"llm_interpretation": _llm("stub")}
    assert determine_family(report) == "unknown" and family_evidence(report)["names"] == {}
