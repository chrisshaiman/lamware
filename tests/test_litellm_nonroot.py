# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""LiteLLM's process runs as the litellm account, not root (#602).

LiteLLM holds the provider keys and the master key and parses every model reply; it
ran as uid 0 on the host network. The unit is rendered and parsed here, the role's
tasks are read as YAML, and check 41 runs against a fake host.
"""
import shlex
import subprocess
from pathlib import Path

import jinja2
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ROLE = ROOT / "ansible/roles/litellm"


def _argv():
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)  # noqa: S701 - unit file
    env.filters["mandatory"] = lambda v: v
    unit = env.from_string((ROLE / "templates/litellm.service.j2").read_text()).render(
        litellm_install_dir="/opt/litellm", litellm_image="img@sha256:x", litellm_listen_address="127.0.0.1",
        litellm_port=4000, _litellm_uid="982", _litellm_gid="972")
    line = next(ln for ln in unit.replace("\\\n", " ").splitlines() if ln.startswith("ExecStart="))
    return shlex.split(line.split("=", 1)[1])


def test_the_proxy_runs_as_its_own_account_with_no_privileges():
    argv = _argv()
    assert argv[argv.index("--user") + 1] == "982:972"
    assert "--cap-drop=ALL" in argv and "--security-opt=no-new-privileges" in argv and "--read-only" in argv
    assert argv[argv.index("--host") + 1] == "127.0.0.1"


def test_no_tmpfs_points_into_a_path_the_image_no_longer_has():
    """The 1.106 image kept its packages under /usr/lib/python3.13; 1.108 under /app/.venv.
    A tmpfs at the old path mounted nothing anyone used."""
    tmpfs = [a for a in _argv() if a.startswith("/") and ":size=" in a]
    assert tmpfs == ["/tmp:size=100m"], tmpfs


def _tasks():
    return yaml.safe_load((ROLE / "tasks/main.yml").read_text())


def test_the_account_exists_before_the_config_and_the_unit():
    tasks = _tasks()
    names = [t.get("name", "") for t in tasks]
    user = next(t for t in tasks if t.get("name", "").startswith("Create the litellm account"))["ansible.builtin.user"]
    assert user["system"] is True and user["shell"] == "/usr/sbin/nologin" and user["create_home"] is False
    first = names.index("Create the litellm account (the proxy runs as it, not as root)")
    assert first < names.index("Deploy LiteLLM config") < names.index("Deploy LiteLLM systemd service")


def _file_task(name):
    t = next(t for t in _tasks() if t.get("name") == name)
    return t.get("ansible.builtin.template") or t.get("ansible.builtin.file")


def test_the_config_is_readable_by_the_group_and_the_env_file_by_root_only():
    """Group, not ACL: the template's mode would zero an ACL mask on the next deploy."""
    cfg = _file_task("Deploy LiteLLM config")
    assert (cfg["owner"], cfg["group"], cfg["mode"]) == ("root", "{{ litellm_user }}", "0640")
    d = _file_task("Create LiteLLM config directory")
    assert (d["owner"], d["group"], d["mode"]) == ("root", "{{ litellm_user }}", "0710")
    env = _file_task("Deploy LiteLLM environment file (contains API key)")
    assert (env["owner"], env["group"], env["mode"]) == ("root", "root", "0600")


# --- check 41 against a fake host ---------------------------------------------------

SMOKE = (ROOT / "ansible/roles/security-test/templates/security-smoke-test.sh.j2").read_text()
GOOD = {"cfg": "root:litellm 640", "env": "root:root 600"}


def _run41(tmp, *, uid="982", child_uid="982", cfg=GOOD["cfg"], env=GOOD["env"], acl="", members="",
           pid="4242"):
    j = jinja2.Environment()  # noqa: S701 - shell
    j.filters["bool"] = bool
    body = j.from_string(SMOKE).render()
    body = body[body.index('echo "[41/42]'):body.index("# Summary + ntfy alert on failure")]
    for p, u in (("4242", uid), ("4300", child_uid)):
        d = tmp / "proc" / p
        d.mkdir(parents=True)
        (d / "status").write_text(f"Name:\tx\nUid:\t{u}\t{u}\t{u}\t{u}\n")
        (d / "cgroup").write_text("0::/machine.slice/libpod-abc.scope/container\n")
    cg = tmp / "cg/machine.slice/libpod-abc.scope/container"
    cg.mkdir(parents=True)
    (cg / "cgroup.procs").write_text("4242\n4300\n")
    body = body.replace("/proc/", f"{tmp}/proc/").replace("/sys/fs/cgroup/", f"{tmp}/cg/")
    b = tmp / "bin"
    b.mkdir()
    stubs = {
        "podman": f"#!/bin/bash\necho {pid}\n",
        "id": "#!/bin/bash\necho 982\n",
        "stat": f'#!/bin/bash\ncase "${{@: -1}}" in *config.yaml) echo "{cfg}";; *litellm.env) echo "{env}";; esac\n',
        "getfacl": f"#!/bin/bash\nprintf '%s' '{acl}'\n",
        "getent": f"#!/bin/bash\necho 'litellm:x:972:{members}'\n",
    }
    for n, t in stubs.items():
        (b / n).write_text(t)
        (b / n).chmod(0o755)
    script = 'pass() { echo "PASS: $1"; }\nfail() { echo "FAIL: $1"; }\n' + body
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30,
                          env={"PATH": f"{b}:/usr/bin:/bin"}).stdout


def test_check41_passes_on_the_intended_host(tmp_path):
    assert "PASS: LiteLLM: every process uid litellm" in _run41(tmp_path)


@pytest.mark.parametrize("kw, want", [
    ({"uid": "0"}, "runs-as-uid-0-not-litellm"),
    ({"child_uid": "0"}, "pid-4300-uid-0"),
    ({"cfg": "root:root 644"}, "config=[root:root 644]"),
    ({"cfg": "root:litellm 644"}, "config=[root:litellm 644]"),
    ({"env": "root:litellm 640"}, "env=[root:litellm 640]"),
    ({"acl": "user:pipeline:r--\n"}, "acl-on-config-or-env"),
    ({"members": "pipeline"}, "group-members=[pipeline]"),
    ({"pid": ""}, "probe is blind"),
    ({"pid": "0"}, "probe is blind"),
])
def test_check41_fails_each_way_it_should(tmp_path, kw, want):
    out = _run41(tmp_path, **kw)
    assert "FAIL" in out and want in out, out
