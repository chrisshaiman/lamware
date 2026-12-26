# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""llama-server requires an API key, and every caller sends it without printing it.

It listened on loopback with no key, so any local account could use the model
directly. Checked from the parsed roles and templates, and security-test check 33
run against a fake host.
"""
import re
import subprocess
from pathlib import Path

import jinja2
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ROLES = ROOT / "ansible/roles"
LC_TASKS = yaml.safe_load((ROLES / "llama-cpp/tasks/main.yml").read_text())


def _task(tasks, name):
    return next(t for t in tasks if isinstance(t, dict) and t.get("name") == name)


def test_the_server_is_started_with_the_key_file():
    env = jinja2.Environment(undefined=jinja2.ChainableUndefined)  # noqa: S701
    env.filters["mandatory"] = lambda v: v
    unit = env.from_string(
        (ROLES / "llama-cpp/templates/llama-cpp.service.j2").read_text()).render(
        llamacpp_auth_file="/etc/lamware/llamacpp-api-key")
    assert "-v /etc/lamware/llamacpp-api-key:/run/llamacpp-api-key:ro" in unit
    assert "--api-key-file /run/llamacpp-api-key" in unit


def test_the_key_is_generated_once_and_readable_by_pipeline_only():
    gen = _task(LC_TASKS, "Generate the llama.cpp API key once (kept across deploys)")
    assert gen["args"]["creates"] == "{{ llamacpp_auth_file }}"
    assert "umask 077" in gen["ansible.builtin.shell"]
    perm = _task(LC_TASKS, "The key is root's, readable by the pipeline group (eval runner) only")
    f = perm["ansible.builtin.file"]
    assert (f["owner"], f["group"], f["mode"]) == ("root", "pipeline", "0640")


def test_every_task_that_carries_the_key_hides_its_arguments():
    """A failing task can print its arguments; one carrying the key must not."""
    for role in ("llama-cpp", "litellm"):
        for t in yaml.safe_load((ROLES / role / "tasks/main.yml").read_text()):
            if not isinstance(t, dict):
                continue
            text = yaml.safe_dump(t)
            # The key's uses: its slurped content, the decoded fact, and the slurp itself.
            carries = re.search(r"_llamacpp_key_file\.content|_litellm_llamacpp_key\.content"
                                r"|_litellm_llamacpp_api_key\b", text) \
                or "ansible.builtin.slurp" in t
            if carries:
                assert t.get("no_log") is True, f"{role}: {t.get('name')} can print the key"


def test_a_probe_without_the_key_must_be_refused():
    t = _task(LC_TASKS, "Without the key, the server refuses (401)")["ansible.builtin.uri"]
    assert t["status_code"] == 401 and "headers" not in t


def test_every_llamacpp_alias_sends_the_key():
    cfg = (ROLES / "litellm/templates/config.yaml.j2").read_text()
    assert "sk-none" not in cfg
    blocks = cfg.split("- model_name:")
    llama = [b for b in blocks if "litellm_llamacpp_" in b and "api_base" in b]
    assert len(llama) == 4
    assert all('api_key: "os.environ/LLAMACPP_API_KEY"' in b for b in llama)
    env = (ROLES / "litellm/templates/litellm.env.j2").read_text()
    assert "LLAMACPP_API_KEY={{ _litellm_llamacpp_api_key }}" in env


# --- check 33 against a fake host ---------------------------------------------------

SMOKE = (ROLES / "security-test/templates/security-smoke-test.sh.j2").read_text()


def _run33(tmp, *, health="200", props="401", perms="root:pipeline 640", cape_reads=False):
    env = jinja2.Environment()  # noqa: S701 - shell
    env.filters["bool"] = bool
    out = env.from_string(SMOKE).render()
    body = out[out.index('echo "[33/42]'):out.index('echo "[34/42]')]
    b = tmp / "bin"
    b.mkdir()
    stubs = {
        # runuser -u USER -- curl ... URL  |  runuser -u cape -- test -r FILE
        "runuser": ('#!/bin/bash\nshift 3\n'
                    f'case "$1" in test) exit {0 if cape_reads else 1} ;; esac\n'
                    f'case "${{@: -1}}" in */health) printf {health} ;; */props) printf {props} ;; esac\n'),
        "stat": f"#!/bin/bash\necho '{perms}'\n",
    }
    for n, t in stubs.items():
        (b / n).write_text(t)
        (b / n).chmod(0o755)
    script = 'pass() { echo "PASS: $1"; }\nfail() { echo "FAIL: $1"; }\n' + body
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30,
                          env={"PATH": f"{b}:/usr/bin:/bin"}).stdout


def test_check33_passes_on_the_intended_host(tmp_path):
    assert "PASS: llama.cpp: /props refused without the key" in _run33(tmp_path)


@pytest.mark.parametrize("kw, want", [
    ({"props": "200"}, "props-without-key=200"),          # no key required: the old server
    ({"health": "000"}, "health=000(control)"),             # server down: not proof of anything
    ({"perms": "root:root 644"}, "key-file-not-root:pipeline-640"),
    ({"cape_reads": True}, "cape-reads-the-key"),
])
def test_check33_fails_each_way_it_should(tmp_path, kw, want):
    out = _run33(tmp_path, **kw)
    assert "FAIL" in out and want in out, out
