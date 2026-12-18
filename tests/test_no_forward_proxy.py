# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""privoxy, a cape2.sh leftover forward proxy, is purged and check 39 watches for any.

A local forward proxy lets any account send HTTP(S) out as the proxy's user, around
a per-account egress allowlist. Check 39 runs against fake dpkg-query and ss.
"""
import subprocess
from pathlib import Path

import jinja2
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SMOKE = (ROOT / "ansible/roles/security-test/templates/security-smoke-test.sh.j2").read_text()


def test_the_cape_role_purges_privoxy_every_deploy():
    tasks = yaml.safe_load((ROOT / "ansible/roles/cape/tasks/main.yml").read_text())
    t = next(t for t in tasks if isinstance(t, dict) and t.get("name", "").startswith("Purge privoxy"))
    apt = t["ansible.builtin.apt"]
    assert (apt["name"], apt["state"], apt["purge"]) == ("privoxy", "absent", True)
    assert "when" not in t, "it must run on every deploy, so a CAPE reinstall cannot bring it back"


def _run39(tmp, *, installed=False, listeners=("0.0.0.0:22",)):
    env = jinja2.Environment()  # noqa: S701 - shell
    env.filters["bool"] = bool
    body = env.from_string(SMOKE).render()
    body = body[body.index('echo "[39/39]'):body.index("# Summary + ntfy alert on failure")]
    b = tmp / "bin"
    b.mkdir()
    (b / "dpkg-query").write_text("#!/bin/bash\n" + ("printf 'install ok installed'\n" if installed else "exit 1\n"))
    lines = "\\n".join(f"LISTEN 0 128 {addr} 0.0.0.0:*" for addr in listeners)
    (b / "ss").write_text(f"#!/bin/bash\nprintf '{lines}\\n'\n" if listeners else "#!/bin/bash\n:\n")
    for f in b.iterdir():
        f.chmod(0o755)
    script = 'pass() { echo "PASS: $1"; }\nfail() { echo "FAIL: $1"; }\n' + body
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30,
                          env={"PATH": f"{b}:/usr/bin:/bin"}).stdout


def test_check39_passes_with_no_proxy(tmp_path):
    assert "PASS: forward proxy: none installed" in _run39(tmp_path)


@pytest.mark.parametrize("kw, want", [
    ({"installed": True}, "privoxy-installed"),
    ({"listeners": ("0.0.0.0:22", "127.0.0.1:8118")}, "listening=[127.0.0.1:8118]"),
    ({"listeners": ("0.0.0.0:22", "[::1]:3128")}, "listening=[[::1]:3128]"),
    ({"listeners": ()}, "probe is blind"),
])
def test_check39_fails_each_way_it_should(tmp_path, kw, want):
    out = _run39(tmp_path, **kw)
    assert "FAIL" in out and want in out, out
