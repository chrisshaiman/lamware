# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""llama.cpp leaves the podman bridge: host network, loopback only, non-root.

On the bridge, podman re-inserted CNI-FORWARD (accept everything from the container)
above LAMWARE-FORWARD at every container start (seen at the 2026-12-19 reboot) and
kept a DNAT a reboot could orphan (#580); llama-server ran as host root while
parsing detonation screenshots. The unit is rendered and parsed here; check 40 runs
against a fake host.
"""
import shlex
import subprocess
from pathlib import Path

import jinja2
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ROLE = ROOT / "ansible/roles/llama-cpp"


def _argv():
    env = jinja2.Environment(undefined=jinja2.ChainableUndefined)  # noqa: S701 - unit file
    unit = env.from_string((ROLE / "templates/llama-cpp.service.j2").read_text()).render(
        llamacpp_port=11435, _llamacpp_uid="998", _llamacpp_gid="997", llamacpp_auth_file="/etc/lamware/k")
    line = next(ln for ln in unit.replace("\\\n", " ").splitlines() if ln.startswith("ExecStart="))
    return shlex.split(line.split("=", 1)[1])


def test_the_server_runs_on_the_host_network_on_loopback_as_its_own_account():
    argv = _argv()
    assert "--network=host" in argv
    assert not any(a == "-p" or a.startswith("--publish") for a in argv), "no published port, no DNAT"
    assert argv[argv.index("--user") + 1] == "998:997"
    assert argv[argv.index("--host") + 1] == "127.0.0.1"
    assert "--cap-drop=ALL" in argv and "--security-opt=no-new-privileges" in argv


def test_the_account_is_created_and_may_read_only_the_key():
    tasks = yaml.safe_load((ROLE / "tasks/main.yml").read_text())
    names = [t.get("name", "") for t in tasks]
    user = next(t for t in tasks if t.get("name", "").startswith("Create the llamacpp account"))["ansible.builtin.user"]
    assert user["system"] is True and user["shell"] == "/usr/sbin/nologin" and user["create_home"] is False
    acl = next(t for t in tasks if t.get("name", "").startswith("The llamacpp account may read the API key"))
    a = acl["ansible.posix.acl"]
    assert (a["etype"], a["permissions"], a["follow"]) == ("user", "r", False)
    assert names.index("Create the llamacpp account (the server runs as it, not as root)") \
        < names.index("Install llama-cpp unit")


SMOKE = (ROOT / "ansible/roles/security-test/templates/security-smoke-test.sh.j2").read_text()


def _run40(tmp, *, uid="998", listeners="127.0.0.1:11435", mode="host", fwd4="-A FORWARD -j LAMWARE-FORWARD",
           fwd6="-A FORWARD -j LAMWARE-FORWARD", running=True):
    env = jinja2.Environment()  # noqa: S701 - shell
    env.filters["bool"] = bool
    body = env.from_string(SMOKE).render()
    body = body[body.index('echo "[40/41]'):body.index("# Summary + ntfy alert on failure")]
    proc = tmp / "proc" / "4242"
    proc.mkdir(parents=True)
    (proc / "status").write_text(f"Name:\tllama-server\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
    body = body.replace("/proc/", str(tmp / "proc") + "/")
    b = tmp / "bin"
    b.mkdir()
    stubs = {
        "pgrep": "#!/bin/bash\n" + ("echo 4242\n" if running else "exit 1\n"),
        "id": "#!/bin/bash\necho 998\n",
        "ss": "#!/bin/bash\n" + "".join(f"echo 'LISTEN 0 512 {x} 0.0.0.0:*'\n" for x in listeners.split(",") if x),
        "podman": f"#!/bin/bash\necho {mode}\n",
        "iptables": f"#!/bin/bash\necho '{fwd4}'\n",
        "ip6tables": f"#!/bin/bash\necho '{fwd6}'\n",
    }
    for n, t in stubs.items():
        (b / n).write_text(t)
        (b / n).chmod(0o755)
    script = 'pass() { echo "PASS: $1"; }\nfail() { echo "FAIL: $1"; }\n' + body
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30,
                          env={"PATH": f"{b}:/usr/bin:/bin"}).stdout


def test_check40_passes_on_the_intended_host(tmp_path):
    assert "PASS: llama.cpp: uid llamacpp" in _run40(tmp_path)


@pytest.mark.parametrize("kw, want", [
    ({"uid": "0"}, "runs-as-uid-0-not-llamacpp"),
    ({"listeners": "0.0.0.0:11435"}, "listeners=[0.0.0.0:11435]"),
    ({"listeners": "127.0.0.1:11435,[::]:11435"}, "listeners=["),
    ({"mode": "bridge"}, "not-host-network"),
    ({"fwd4": "-A FORWARD -m comment --comment \"CNI firewall plugin rules\" -j CNI-FORWARD"}, "iptables-FORWARD-rule1="),
    ({"fwd6": "-A FORWARD -j LIBVIRT_FWX"}, "ip6tables-FORWARD-rule1="),
    ({"running": False}, "probe is blind"),
])
def test_check40_fails_each_way_it_should(tmp_path, kw, want):
    out = _run40(tmp_path, **kw)
    assert "FAIL" in out and want in out, out
