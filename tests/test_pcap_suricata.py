# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""A capture is scanned with a working ruleset, or the report says it was not.

Until 2026-12-27 the pipeline's Suricata ran with no rules: nothing mounted them,
the container could not have read the directory, the config did not define the
networks every rule names, and Suricata exits 0 regardless. Every report said
"0 alerts". The rendered analyzer, wrapper and refresh script are run here with a
fake suricata, podman and curl. Whether the real ruleset loads is checked by the
role on every deploy, in the real container.
"""
import importlib.util
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
import yaml
from jinja2 import Environment, StrictUndefined

ROOT = Path(__file__).resolve().parents[1]
ROLE = ROOT / "ansible/roles/pcap-analysis"
GOOD = "Info: detect: 1 rule files processed. 51846 rules successfully loaded, 0 rules failed, 0"
ALERT = {"event_type": "alert", "src_ip": "192.168.100.10", "dest_ip": "192.168.100.1", "dest_port": 80,
         "alert": {"signature": "ET MALWARE Example CnC", "signature_id": 1, "severity": 1, "category": "c2"}}


def _vars(**over) -> dict:
    env = Environment(undefined=StrictUndefined)
    v = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
    v.update(detonation_network="192.168.100.0/24", detonation_gateway="192.168.100.1", **over)
    for _ in range(3):
        v = {k: env.from_string(x).render(**v) if isinstance(x, str) else x for k, x in v.items()}
    return v


def _render(name: str, dest: Path, **over) -> Path:
    env = Environment(undefined=StrictUndefined, keep_trailing_newline=True)
    dest.write_text(env.from_string((ROLE / "templates" / name).read_text()).render(**_vars(**over)))
    dest.chmod(0o755)
    return dest


def _stub(path: Path, body: str):
    path.write_text(body)
    path.chmod(0o755)


# --- the analyzer ---------------------------------------------------------------

def _analyze(tmp_path, log=GOOD, rc=0, events=(ALERT,), arg=None):
    script = _render("analyze-pcap.py.j2", tmp_path / "analyze-pcap.py")
    eve = "" if events is None else "\n".join(map(json.dumps, events))
    _stub(tmp_path / "suricata", f"""#!{sys.executable}
import sys
a = sys.argv
if "-r" in a and {events is not None}:
    open(a[a.index("-l") + 1] + "/eve.json", "w").write({eve!r})
print({log!r}, file=sys.stderr)
sys.exit({rc})
""")
    _stub(tmp_path / "zeek", "#!/bin/sh\nexit 0\n")
    pcap = tmp_path / "x.pcap"
    pcap.write_bytes(b"x")
    r = subprocess.run([sys.executable, str(script), arg or str(pcap)], capture_output=True, text=True, timeout=60,
                       env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"})
    return r.returncode, json.loads(r.stdout)


def test_a_working_run_reports_its_alerts_and_its_rules(tmp_path):
    s = _analyze(tmp_path)[1]["suricata"]
    assert "error" not in s and s["summary"]["unique_alerts"] == 1
    assert s["rules"]["loaded"] == 51846 and s["rules"]["failed"] == 0


def test_a_quiet_capture_with_working_rules_is_zero_alerts_not_an_error(tmp_path):
    s = _analyze(tmp_path, events=())[1]["suricata"]
    assert "error" not in s and s["summary"] == {"total_alerts": 0, "unique_alerts": 0, "categories": []}


@pytest.mark.parametrize("log, rc, events, want", [
    ("Warning: detect: 1 rule files specified, but no rules were loaded!", 0, (), "loaded only 0 rules"),
    ("1 rule files processed. 201 rules successfully loaded, 51640 rules failed, 0", 0, (), "loaded only 201"),
    ("1 rule files processed. 40000 rules successfully loaded, 11841 rules failed, 0", 0, (), "11841 of 51841"),
    ("Error: conf: bad yaml", 1, None, "exited 1"),
    (GOOD, 0, None, "no event log"),
])
def test_a_run_that_could_not_detect_is_an_error_with_no_count(tmp_path, log, rc, events, want):
    s = _analyze(tmp_path, log=log, rc=rc, events=events)[1]["suricata"]
    assert want in s["error"], s
    assert s["summary"] == {}, "a count beside a failure reads as a clean result"


def test_alerts_raised_by_a_partly_loaded_ruleset_are_kept(tmp_path):
    s = _analyze(tmp_path, log="40000 rules successfully loaded, 11841 rules failed")[1]["suricata"]
    assert s["error"] and [a["signature"] for a in s["alerts"]] == ["ET MALWARE Example CnC"]


def test_check_rules_mode_exits_by_the_same_judgement(tmp_path):
    assert _analyze(tmp_path, arg="--check-rules")[0] == 0
    rc, out = _analyze(tmp_path, log="no rules were loaded!", arg="--check-rules")
    assert rc == 1 and "error" in out


@pytest.mark.parametrize("days, stale", [(3, False), (30, True)])
def test_the_rules_age_is_reported(tmp_path, days, stale):
    spec = importlib.util.spec_from_file_location("ap", _render("analyze-pcap.py.j2", tmp_path / "ap.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    f = tmp_path / "e.rules"
    f.write_text("x")
    t = time.time() - days * 86400 - 60
    os.utime(f, (t, t))
    s = mod.rules_status(GOOD, 0, str(tmp_path))
    assert s["age_days"] == days and s["stale"] is stale and "error" not in s


# --- the config and the mount ------------------------------------------------------

def test_the_config_defines_the_networks_with_the_gateway_outside(tmp_path):
    cfg = yaml.safe_load(_render("suricata.yaml.j2", tmp_path / "s.yaml").read_text())
    groups = cfg["vars"]["address-groups"]
    assert groups["HOME_NET"] == "[192.168.100.0/24,!192.168.100.1]", "INetSim stands in for the internet there"
    assert groups["EXTERNAL_NET"] == "!$HOME_NET"
    assert {"HTTP_PORTS", "SSH_PORTS", "SHELLCODE_PORTS"} <= set(cfg["vars"]["port-groups"])


@pytest.mark.parametrize("check", [False, True])
def test_the_wrapper_mounts_the_rules_read_only_in_the_sandbox(tmp_path, check):
    _stub(tmp_path / "lamware-podman", f"#!/bin/sh\nprintf '%s\\n' \"$@\" >> {tmp_path}/argv\n")
    _stub(tmp_path / "podman", "#!/bin/sh\nexit 0\n")
    inst = tmp_path / "inst"
    (inst / "rules").mkdir(parents=True)
    w = _render("run-pcap-analysis-wrapper.sh.j2", tmp_path / "w", pcap_analysis_install_dir=str(inst),
                image_store_lib_dir=str(tmp_path))
    pcap = tmp_path / "d.pcap"
    pcap.write_bytes(b"x")
    args = ["--check-rules", str(inst / "rules")] if check else [str(pcap), str(tmp_path / "out")]
    r = subprocess.run([str(w), *args], capture_output=True, text=True, timeout=30,
                       env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"})
    assert r.returncode == 0, r.stderr
    argv = (tmp_path / "argv").read_text().splitlines()
    assert f"{inst}/rules:/rules:ro" in argv
    for flag in ("--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "65534:65534"):
        assert flag in argv, flag


def test_the_rules_directory_is_open_to_the_container_and_its_parent_is_not():
    dirs = [t["ansible.builtin.file"] for t in yaml.safe_load((ROLE / "tasks/main.yml").read_text())
            if t.get("ansible.builtin.file", {}).get("mode") in ("0755", "0750") and t.get("loop")]
    rules = next(d for d in dirs if d["mode"] == "0755")
    assert (rules["owner"], rules["group"]) == ("root", "root")
    loops = {t["ansible.builtin.file"]["mode"]: t["loop"] for t in yaml.safe_load((ROLE / "tasks/main.yml").read_text())
             if t.get("ansible.builtin.file") and t.get("loop")}
    assert loops["0755"] == ["rules", "rules-new"]


def test_each_timeout_leaves_room_for_the_one_inside_it():
    v = _vars()
    pipeline = yaml.safe_load((ROOT / "ansible/roles/pipeline/defaults/main.yml").read_text())
    assert 60 + v["pcap_analysis_suricata_timeout"] < int(v["pcap_analysis_container_timeout"]) \
        < pipeline["pipeline_pcap_timeout"]


# --- the refresh -----------------------------------------------------------------

def _refresh(tmp_path, *, rules=12000, live=12000, curl_rc=0, date="Wed, 23 Dec 2026 18:33:49 GMT", loads=True):
    inst, bin_ = tmp_path / "inst", tmp_path / "bin"
    for d in (inst / "rules", inst / "rules-new", bin_):
        d.mkdir(parents=True)
    old = "alert old\n" * live
    if live:
        (inst / "rules/emerging-all.rules").write_text(old)
    _stub(bin_ / "runuser", '#!/bin/sh\nshift 3\nexec "$@"\n')
    _stub(bin_ / "chown", "#!/bin/sh\nexit 0\n")
    _stub(bin_ / "curl", f"#!{sys.executable}\nimport sys\nsys.stdout.write('alert new\\n' * {rules})\n"
                         f"sys.stderr.write({date!r})\nsys.exit({curl_rc})\n")
    _stub(inst / "run-pcap-analysis", f"#!/bin/sh\necho '{{\"loaded\": 1}}'\nexit {0 if loads else 1}\n")
    script = _render("lamware-suricata-rules.sh.j2", tmp_path / "refresh", pcap_analysis_install_dir=str(inst))
    r = subprocess.run([str(script)], capture_output=True, text=True, timeout=60,
                       env={**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}"})
    f = inst / "rules/emerging-all.rules"
    return r, f, (f.read_text() == old if f.exists() else None)


def test_a_good_ruleset_replaces_the_old_and_keeps_its_publication_date(tmp_path):
    r, f, kept = _refresh(tmp_path)
    assert r.returncode == 0, r.stderr
    assert kept is False and time.strftime("%Y-%m-%d", time.gmtime(f.stat().st_mtime)) == "2026-12-23"


@pytest.mark.parametrize("fault, want", [
    ({"curl_rc": 22}, "download failed"),
    ({"rules": 5}, "only 5 rules"),
    ({"rules": 10500, "live": 20000}, "down from 20000"),
    ({"date": ""}, "no publication date"),
    ({"date": "Wed, 23 Dec 2099 18:33:49 GMT"}, "in the future"),
    ({"loads": False}, "does not load"),
])
def test_a_bad_download_never_replaces_the_live_rules(tmp_path, fault, want):
    r, _, kept = _refresh(tmp_path, **fault)
    assert r.returncode != 0 and want in r.stderr, r.stderr
    assert kept is True, "the live rules were replaced"


def test_the_deploy_proves_the_installed_rules_load():
    tasks = yaml.safe_load((ROLE / "tasks/main.yml").read_text())
    names = [t["name"] for t in tasks]
    check = tasks[names.index("Suricata loads the installed rules")]
    assert "--check-rules" in check["ansible.builtin.command"]["cmd"] and "failed_when" not in check
    assert names.index("Build the pcap-analysis image hermetically (ADR-023)") < names.index("Refresh the rules now") \
        < names.index("Suricata loads the installed rules")


# --- a consumer that must not read an error as a run --------------------------------

def test_the_usecase_check_does_not_count_an_error_as_a_run():
    spec = importlib.util.spec_from_file_location("rs", ROOT / "scripts/usecase-check/report-shape.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    ran = lambda s: mod.predicates({"pcap_analysis": {"suricata": s}}, "/nonexistent")["pcap.suricata_ran"]  # noqa: E731
    assert ran({"alerts": [], "summary": {"total_alerts": 0}}) is True
    assert ran({"alerts": [], "summary": {}, "error": "loaded only 0 rules"}) is False
