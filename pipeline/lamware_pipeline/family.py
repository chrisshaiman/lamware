# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""Which malware family a report's evidence names, and what each name rests on.

Until 2026-12-28 the pipeline dropped the names CAPE had already found. A config
is keyed BY its family (`{"QuasarRAT": {...}, "_associated_config_hashes": ...}`),
and the code looked for a "family" field inside it; CAPE's `detections` were never
copied out of its report. Over 17 saved reports with an extracted QuasarRAT config
the evidence-based name was "unknown" for 16, so the model's guess was stored.

Three kinds of source, and only the first is ours:
  own      matched in this sample by code (config, YARA, network rule, ...)
  outside  somebody else's label (MalwareBazaar, VirusTotal): compared, not copied
  model    an LLM's reading
The name comes from the best own source, then an outside label, then a model.
"""
from __future__ import annotations

import re

# --- names -------------------------------------------------------------------

#: Families recognised inside free text: a rule name, an IDS signature, a model's
#: description. Names CAPE states outright are not limited to this list.
KNOWN_FAMILIES = (
    # C2 frameworks
    "sliver", "merlin", "cobaltstrike", "cobalt strike", "meterpreter", "metasploit",
    "havoc", "brute ratel", "bruteratel", "mythic", "poshc2",
    # Bankers and loaders
    "emotet", "trickbot", "qakbot", "qbot", "icedid", "dridex", "pikabot",
    "smokeloader", "guloader", "bumblebee", "darkgate",
    # RATs
    "asyncrat", "nanocore", "remcos", "agenttesla", "agent tesla", "njrat", "darkcomet",
    "quasar", "warzone", "netwire", "orcus", "xworm", "dcrat", "venom rat", "venomrat",
    "lime rat", "limerat",
    # Stealers
    "formbook", "lokibot", "raccoon", "redline", "vidar", "lumma", "stealc",
    "rhadamanthys", "mystic stealer",
    # Ransomware
    "lockbit", "blackcat", "alphv", "conti", "ryuk", "revil", "royal", "akira", "play",
    "medusa", "clop", "bianlian", "rhysida", "blackbasta",
    # Other
    "amadey", "systembc", "socks5systemz",
)

#: Family names that are also ordinary words. "may play a role" is not Play
#: ransomware, so these need a word beside them that says a family is meant.
ORDINARY_WORDS = frozenset({
    "play", "royal", "havoc", "medusa", "mythic", "merlin", "sliver", "raccoon",
    "warzone", "akira", "bumblebee",
})
_FAMILY_WORD = (r"(?:ransomware|rat|trojan|stealer|loader|backdoor|botnet|bot|c2|framework|"
                r"implant|beacon|agent|malware|family|payload|group|variant|locker)")

#: Different spellings of one family, so two sources that agree are seen to agree.
#: Keys and values are squashed (lower case, letters and digits only). This is for
#: COMPARING names; what is stored is still the source's spelling (#161 is that).
ALIASES = {
    "quasarrat": "quasar", "xrat": "quasar",
    "remcosrat": "remcos", "nanocorerat": "nanocore", "darkcometrat": "darkcomet",
    "warzonerat": "warzone", "avemaria": "warzone", "avemariarat": "warzone",
    "netwirerat": "netwire", "netwirerc": "netwire", "orcusrat": "orcus",
    "bladabindi": "njrat", "qbot": "qakbot", "pinkslipbot": "qakbot",
    "alphv": "blackcat", "sodinokibi": "revil",
    "cobalt": "cobaltstrike", "cobaltstrikebeacon": "cobaltstrike",
    "lummastealer": "lumma", "lummac2": "lumma", "redlinestealer": "redline",
    "raccoonstealer": "raccoon", "vidarstealer": "vidar", "mysticstealer": "mystic",
    "loki": "lokibot", "lokipws": "lokibot",
}

# "stub" is the llm-stub test model's fixed answer, not a family.
_NOT_A_NAME = frozenset({"", "unknown", "n/a", "none", "null", "?", "stub"})


def canonical(name: object) -> str:
    """The spelling names are compared by, or "" when there is no name."""
    text = str(name or "").strip().lower()
    if text in _NOT_A_NAME:
        return ""
    squashed = re.sub(r"[^a-z0-9]", "", text)
    return ALIASES.get(squashed, squashed)


def _name(value: object) -> str:
    text = str(value).strip() if isinstance(value, str) else ""
    return "" if text.lower() in _NOT_A_NAME else text


def _mentions(name: str, text: str) -> bool:
    """`name` stands on its own in `text` (already lower case).

    Letters on either side rule it out, so "play" is not in "display" nor "conti" in
    "continues". Digits, "_" and "." do not (rule names: MALW_Emotet, conti_v2), and
    neither does a family suffix (RemcosRAT).
    """
    n = re.escape(name).replace(r"\ ", r"[\s_-]*")
    end = r"(?:(?:rat|bot|stealer|loader|ransomware|v)(?=\d|\b|_))?(?![a-z])"
    whole = rf"(?<![a-z]){n}{end}"
    # One token is a rule name (Trojan_Raccoon), where the word can only be the family.
    if name not in ORDINARY_WORDS or not re.search(r"\s", text.strip()):
        return re.search(whole, text) is not None
    gap = r"[\s_./-]*"
    return re.search(rf"(?<![a-z]){n}{gap}{_FAMILY_WORD}(?![a-z])|"
                     rf"(?<![a-z]){_FAMILY_WORD}{gap}{n}(?![a-z])", text) is not None


def families_in(text: object, known: tuple[str, ...] = KNOWN_FAMILIES) -> list[str]:
    """The known families `text` mentions, one spelling each, in `known`'s order."""
    low = str(text or "").lower()
    found: dict[str, str] = {}
    for name in known:
        if _mentions(name, low):
            found.setdefault(canonical(name), name.replace(" ", ""))
    return list(found.values())


# --- CAPE's detections ---------------------------------------------------------

def summarise_detections(full_report: dict) -> list[dict]:
    """CAPE's `detections`, with what matched and where, for our report's `cape` block.

    CAPE records only the hash a name was found on. The rule names and whether that
    file is the original sample or an unpacked payload are joined in from its own
    payload list. A YARA hit on a hash in neither place came from process memory.
    """
    target = _dict(_dict(full_report.get("target")).get("file"))
    cape = _dict(full_report.get("CAPE"))
    files = {p.get("sha256"): ("unpacked payload", p) for p in _dicts(cape.get("payloads"))}
    if target.get("sha256"):
        files[target["sha256"]] = ("original file", target)
    out = []
    for block in _dicts(full_report.get("detections")):
        family = _name(block.get("family"))
        if not family:
            continue
        matches = []
        for detail in _dicts(block.get("details"))[:20]:
            for by, on in detail.items():
                stage, info = files.get(on, ("process memory" if by == "Yara" else "", {}))
                match = {"by": str(by), "on": str(on)[:200]}
                if stage:
                    match["stage"] = stage
                rules = [str(y.get("name")) for y in _dicts(info.get("cape_yara")) if y.get("name")]
                if by == "Yara" and rules:
                    match["rules"] = rules[:10]
                matches.append(match)
        out.append({"family": family, "matches": matches})
    return out


# --- evidence ------------------------------------------------------------------

#: Best first. (source, kind)
SOURCES = (
    ("cape_config", "own"),         # the malware's own settings, decoded
    ("cape_yara", "own"),           # code rules on unpacked payloads and memory
    ("suricata", "own"),            # malware network rules
    ("cape_signatures", "own"),     # behaviour signatures that name a family
    ("go_module", "own"),
    ("dotnet_namespace", "own"),
    ("bazaar", "outside"),
    ("virustotal", "outside"),
    # Ours, but weaker than a community label: broad matches, not on unpacked code.
    ("yara_rules", "own"),          # triage rules on the original, usually packed, file
    ("cape_other", "own"),          # ClamAV, similarity engines
    ("evasion_analysis", "model"),
    ("llm_interpretation", "model"),
)
_KIND = dict(SOURCES)
_RANK = {source: i for i, (source, _) in enumerate(SOURCES)}
_CAPE_DETECTOR = {"yara": "cape_yara", "behavior": "cape_signatures", "suricata": "suricata",
                  "virustotal": "virustotal"}

_DOTNET_NAMESPACES = {
    "nanocore": ["NanoCore", "NanoCore.ClientPlugin"],
    "asyncrat": ["AsyncRAT", "AsyncClient"],
    "quasar": ["Quasar.Client", "Quasar.Common"],
    "njrat": ["njRAT", "njRat"],
    "darkcomet": ["DarkComet"],
    "agenttesla": ["AgentTesla"],
    "remcos": ["Remcos"],
    "warzone": ["Warzone", "Ave_Maria"],
    "orcus": ["Orcus"],
}
_GO_TOOLS = (("sliver", "sliver"), ("merlin", "merlin"), ("geacon", "cobaltstrike (geacon)"),
             ("chisel", "chisel"), ("prince", "prince ransomware"), ("skuld", "skuld stealer"))
_GENERIC_RULES = ("meterpreter", "metasploit", "hacktool", "generic", "suspicious")
_YARA_FAMILIES = tuple(f for f in KNOWN_FAMILIES if f not in ("meterpreter", "metasploit")) + ("cobalt",)
#: A signature that hedges does not name a family.
_HEDGED = re.compile(r"\b(possible|possibly|likely|suspected|generic|common|unknown|related)\b", re.I)


def _dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _dicts(value: object) -> list[dict]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _entry(source: str, name: str, stage: str, matched: list[str], keys: set[str]) -> dict:
    return {"source": source, "kind": _KIND[source], "name": name, "canonical": canonical(name),
            "stage": stage, "matched": list(dict.fromkeys(m for m in matched if m))[:10], "_keys": keys}


def _config_entries(cape: dict) -> list[dict]:
    out = []
    for cfg in _dicts(cape.get("extracted_configs")):
        # The family is the KEY; "_associated_*" keys are CAPE's bookkeeping. A flat
        # config ({"C2": "..."}) has no family key: its values are not settings blocks.
        names = [k for k, v in cfg.items() if not str(k).startswith("_") and isinstance(v, dict)]
        names += [n for k in ("family", "malware") if (n := _name(cfg.get(k)))]
        hashes = [str(h.get("sha256")) for h in _dicts(cfg.get("_associated_config_hashes")) if h.get("sha256")]
        for name in filter(None, map(_name, names)):
            out.append(_entry("cape_config", name, "unpacked payload",
                              [f"payload {h[:12]}" for h in hashes], {f"file:{h}" for h in hashes}))
    return out


def _detection_entries(cape: dict) -> list[dict]:
    out = []
    for block in _dicts(cape.get("detections")):
        name = _name(block.get("family"))
        by_source: dict[str, list[dict]] = {}
        for m in _dicts(block.get("matches")):
            by_source.setdefault(_CAPE_DETECTOR.get(str(m.get("by")).lower(), "cape_other"), []).append(m)
        for source, matches in by_source.items():
            matched, keys = [], set()
            for m in matches:
                rules = [str(r) for r in m.get("rules") or []]
                on = str(m.get("on") or "")
                is_hash = re.fullmatch(r"[0-9a-f]{64}", on) is not None
                matched.append(" ".join(filter(None, [
                    "rule " + "/".join(rules) if rules else "a rule" if source == "cape_yara" else str(m.get("by")),
                    f"on {on[:12]}" if is_hash else on[:80]])))
                keys |= {f"rule:{r.lower()}" for r in rules} | ({f"file:{on}"} if is_hash else {f"{source}:{on}"})
            stages = dict.fromkeys(str(m["stage"]) for m in matches if m.get("stage"))
            if name:
                out.append(_entry(source, name, ", ".join(stages), matched, keys))
    return out


def _signature_entries(cape: dict) -> list[dict]:
    named: dict[str, list[str]] = {}
    for sig in _dicts(cape.get("signatures")):
        families = sig.get("families")
        for fam in families if isinstance(families, list) else []:
            if _name(fam):
                named.setdefault(_name(fam), []).append(str(sig.get("name") or "?"))
    # The most-supported name first; a tie keeps CAPE's order.
    return [_entry("cape_signatures", fam, "behaviour", sigs, {f"sig:{s}" for s in sigs})
            for fam, sigs in sorted(named.items(), key=lambda kv: -len(kv[1]))]


def _suricata_entries(report: dict) -> tuple[list[dict], list[str]]:
    """(entries that name a family, malware alerts that do not name exactly one)."""
    suricata = _dict(_dict(report.get("pcap_analysis")).get("suricata"))
    named: dict[str, list[str]] = {}
    unnamed = []
    for alert in _dicts(suricata.get("alerts")):
        sig = str(alert.get("signature") or "")
        if not re.match(r"ET(PRO)? (MALWARE|TROJAN) ", sig):
            continue
        found = families_in(sig)
        if len(found) == 1 and not _HEDGED.search(sig):
            named.setdefault(found[0], []).append(sig)
        else:
            # "W32/Quasar 1.3/Venom RAT Connectivity Check" fits two families.
            unnamed.append(sig)
    return ([_entry("suricata", fam, "network", sigs, {f"ids:{s}" for s in sigs})
             for fam, sigs in named.items()], list(dict.fromkeys(unnamed))[:20])


def _go_entries(report: dict) -> list[dict]:
    go = _dict(report.get("go_analysis"))
    for s in _dicts(go.get("strings_of_interest")) if go.get("analysis_success") else []:
        if s.get("type") == "offensive_tool":
            context = str(s.get("context") or "").lower()
            value = str(s.get("value") or "unknown go tool")
            name = next((fam for word, fam in _GO_TOOLS if word in context), value.split("/")[-1].lower())
            return [_entry("go_module", name, "original file", [value[:80]], {f"go:{value}"})]
    return []


def _dotnet_entries(report: dict) -> list[dict]:
    dotnet = _dict(report.get("dotnet_analysis"))
    source = _dict(dotnet.get("decompilation")).get("source", "") if dotnet.get("analysis_success") else ""
    out = []
    for family, patterns in _DOTNET_NAMESPACES.items():
        hits = [p for p in patterns if isinstance(source, str) and p in source]
        if hits:
            out.append(_entry("dotnet_namespace", family, "decompiled code", hits, {f"ns:{h}" for h in hits}))
    return out


def _yara_entries(report: dict) -> list[dict]:
    named: dict[str, list[str]] = {}
    for match in _dicts(_dict(report.get("triage")).get("yara_matches")):
        rule = str(match.get("rule") or "")
        if any(g in rule.lower() for g in _GENERIC_RULES):
            continue
        for fam in families_in(rule, _YARA_FAMILIES):
            named.setdefault(fam, []).append(rule)
    return [_entry("yara_rules", fam, "original file", [f"rule {r}" for r in rules],
                   {f"rule:{r.lower()}" for r in rules})
            for fam, rules in sorted(named.items(), key=lambda kv: -len(kv[1]))]


def _short_model_name(guess: str) -> str:
    """A short label from a model's description that names no known family."""
    text = re.sub(r"\s*\(.*?\)", "", guess).strip()
    text = re.sub(r"(?i)\b(likely|possibly|probably|variant of|appears to be|based on)\b", "", text)
    return (re.sub(r"\s+", " ", text).strip() or guess)[:50]


def _model_entries(report: dict) -> list[dict]:
    out = []
    evasion = _dict(report.get("evasion_analysis"))
    if evasion.get("enabled"):
        likely = _dict(evasion.get("analysis")).get("likely_behavior_if_not_evading")
        for fam in families_in(likely)[:1]:
            out.append(_entry("evasion_analysis", fam, "", ["model's reading"], set()))
    guess = _name(_dict(_dict(report.get("llm_interpretation")).get("analysis")).get("malware_family_guess"))
    if guess:
        found = families_in(guess)
        entry = _entry("llm_interpretation", found[0] if found else _short_model_name(guess), "",
                       ["model's reading"], set())
        if not found:
            entry["canonical"] = ""   # a description, not a family: nothing to compare
        if _name(report.get("bazaar_family")):
            # Production tells the model this label before it answers, so its
            # agreement with the label is not a second opinion.
            entry["shown"] = "bazaar"
        out.append(entry)
    return out


def _independent(entries: list[dict]) -> int:
    """How many separate pieces of evidence these are.

    A YARA rule that matched a payload and the config decoded from that same payload
    are one: entries sharing a file or a rule are joined.
    """
    groups: list[set[str]] = []
    for e in entries:
        keys = set(e["_keys"]) or {f"{e['source']}:{e['name']}"}
        joined = [g for g in groups if g & keys]
        groups = [g for g in groups if not g & keys] + [keys.union(*joined)]
    return len(groups)


def _text(e: dict) -> str:
    what = {"cape_config": "configuration extracted", "cape_yara": "CAPE YARA", "suricata": "network alert",
            "cape_signatures": "CAPE behaviour signature", "go_module": "Go module",
            "dotnet_namespace": ".NET namespace", "yara_rules": "triage YARA", "cape_other": "CAPE",
            "bazaar": "MalwareBazaar label", "virustotal": "VirusTotal label",
            "evasion_analysis": "AI evasion analysis", "llm_interpretation": "AI reverse engineering"}[e["source"]]
    detail = "; ".join(e["matched"][:3]) if e["kind"] == "own" else ""
    if e.get("shown"):
        detail = "was shown the MalwareBazaar label"
    where = f" [{e['stage']}]" if e["stage"] else ""
    return f"{e['name']}: {what}{where}{' - ' + detail if detail else ''}"


def family_evidence(report: dict) -> dict:
    """Every name the report's sources give, the one chosen, and whether they agree.

    `family`/`source` are what determine_family stores. `independent` counts separate
    pieces of OUR evidence for that name; outside labels and models never add to it.
    `disagree` compares every source that names a family. Outside labels are listed
    and compared even when our own evidence decides.
    """
    cape = _dict(report.get("cape"))
    suricata, unnamed = _suricata_entries(report)
    entries = (_config_entries(cape) + _detection_entries(cape) + suricata + _signature_entries(cape)
               + _go_entries(report) + _dotnet_entries(report) + _yara_entries(report))
    if _name(report.get("bazaar_family")):
        entries.append(_entry("bazaar", _name(report["bazaar_family"]), "", ["community label"], set()))
    entries += _model_entries(report)
    entries.sort(key=lambda e: _RANK[e["source"]])   # stable: a source's own order is kept

    chosen = entries[0] if entries else None
    supporting = [e for e in entries if chosen and e["kind"] == "own"
                  and e["canonical"] and e["canonical"] == chosen["canonical"]]
    names: dict[str, list[str]] = {}
    for e in entries:
        if e["canonical"] and e["source"] not in names.setdefault(e["canonical"], []):
            names[e["canonical"]].append(e["source"])
    return {
        "family": chosen["name"].lower() if chosen else "unknown",
        "source": chosen["source"] if chosen else "none",
        "independent": _independent(supporting),
        "disagree": len(names) > 1,
        "names": names,
        "entries": [{k: v for k, v in e.items() if k != "_keys"} | {"text": _text(e)} for e in entries],
        "unnamed_malware_alerts": unnamed,
    }
