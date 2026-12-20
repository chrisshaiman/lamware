# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""The smoke test's nuclei scan contacts nothing but its target.

Measured on the host 2026-12-20 through the LAMWARE-EGRESS shadow log: one scan
sent 99 packets from root to the internet (public resolvers 8.8.8.8/8.8.4.4/
1.1.1.1/1.0.0.1, the interactsh server, checkip.amazonaws.com), and nuclei kept
its templates current by itself, unpinned. The pruner is run for real here; the
download pins and the scan flags are structural (memories of that measurement):
the host's egress log is the behavioural check, and the PR records it.
"""
import shlex
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
ROLE = ROOT / "ansible/roles/security-test"
PRUNE = ROLE / "files/prune-nuclei-templates.py"

KEEP_TARGET = """id: keep-target
http:
  - raw:
      - |
        @Host: {{RootURL}}
        GET /x HTTP/1.1
        Host: {{Hostname}}
"""
KEEP_PLAIN = """id: keep-plain
info: {name: x, description: "uses the public API docs"}
http:
  - method: GET
    path: ["{{BaseURL}}/public/ip"]
"""
DROP_VENDOR = """id: drop-vendor
http:
  - raw:
      - |
        @Host: https://api.github.com:443
        GET /user HTTP/1.1
        Authorization: token {{token}}
"""
DROP_PUBLIC_IP = """id: drop-public-ip
variables:
  me: "{{public_ip()}}"
"""


def _tree(tmp_path):
    files = {"http/a/keep-target.yaml": KEEP_TARGET, "http/a/keep-plain.yaml": KEEP_PLAIN,
             "http/b/drop-vendor.yaml": DROP_VENDOR, "http/c/drop-public-ip.yaml": DROP_PUBLIC_IP}
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return tmp_path


def test_the_pruner_removes_templates_that_call_other_hosts_and_lists_them(tmp_path):
    root = _tree(tmp_path)
    r = subprocess.run([sys.executable, "-I", str(PRUNE), str(root)], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0 and "removed 2 template(s)" in r.stdout, r
    left = sorted(str(p.relative_to(root)) for p in root.rglob("*.yaml"))
    assert left == ["http/a/keep-plain.yaml", "http/a/keep-target.yaml"]
    manifest = (root / ".lamware-pruned").read_text().splitlines()
    assert manifest == ["http/b/drop-vendor.yaml\tliteral @Host", "http/c/drop-public-ip.yaml\tpublic_ip()"]


def test_the_pruner_refuses_a_missing_directory(tmp_path):
    r = subprocess.run([sys.executable, "-I", str(PRUNE), str(tmp_path / "nope")], capture_output=True, text=True,
                       timeout=30)
    assert r.returncode == 2


def _tasks():
    out = []
    for t in yaml.safe_load((ROLE / "tasks/main.yml").read_text()):
        out.append(t)
        out.extend(t.get("block", []))
    return out


def test_both_downloads_are_checksummed_against_pinned_values():
    defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
    for key in ("security_test_nuclei_sha256", "security_test_nuclei_templates_sha256"):
        v = defaults[key]
        assert len(v) == 64 and all(c in "0123456789abcdef" for c in v), key
    gets = [t["ansible.builtin.get_url"] for t in _tasks() if "ansible.builtin.get_url" in t]
    assert len(gets) == 2
    assert {g["checksum"] for g in gets} == {"sha256:{{ security_test_nuclei_sha256 }}",
                                             "sha256:{{ security_test_nuclei_templates_sha256 }}"}


def test_the_templates_are_pruned_before_they_are_put_in_place():
    names = [t.get("name", "") for t in _tasks()]
    assert names.index("Remove the templates that send requests to other hosts") \
        < names.index("Put the new templates in place")


def _nuclei_argv():
    src = (ROLE / "templates/security-smoke-test.sh.j2").read_text()
    start = src.index('"$NUCLEI" -u')
    cmd = src[start:src.index("\n", src.index("-o \"$NUCLEI_OUT\"", start))].replace("\\\n", " ")
    return shlex.split(cmd)


def test_the_scan_uses_the_pinned_templates_and_contacts_only_its_target():
    argv = _nuclei_argv()
    assert argv[argv.index("-t") + 1] == "$NUCLEI_TEMPLATES/http/"
    assert "-duc" in argv, "no update check (it fetched templates and versions from GitHub)"
    assert "-ni" in argv, "no interactsh (out-of-band callbacks to a third-party server)"
    assert argv[argv.index("-r") + 1] == "$NUCLEI_RESOLVERS", "its default resolvers are public ones"
    defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
    tasks = {t.get("name"): t for t in _tasks()}
    assert tasks["Point nuclei at the host's resolver"]["ansible.builtin.copy"]["content"] == "127.0.0.53:53\n"
    assert defaults["security_test_nuclei_templates_dir"] == "{{ security_test_install_dir }}/nuclei-templates"
