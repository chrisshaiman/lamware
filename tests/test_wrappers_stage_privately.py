# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""The analysis wrappers stage their input where only the pipeline can reach it.

Seven wrappers mounted their `mktemp -d` directory itself, chmod'ed 755 (or a+rX)
with the sample 644 inside, so the container's nobody could read it. Under
pipeline-spool.service TMPDIR is unset and mktemp lands in the shared /tmp, so any
local account could read the live sample while the stage ran. They now mount a
subdirectory of mktemp's private 0700 directory, as run-triage does.

Each REAL rendered wrapper is run with a fake lamware-podman that, at the moment
the container would start, records the mounted input directory, its parent's
mode, and what is in it. A fresh TMPDIR stands in for the shared /tmp.
"""
import json
import os
import subprocess
from pathlib import Path

import pytest

jinja2 = pytest.importorskip("jinja2")

ROLES = Path(__file__).resolve().parents[1] / "ansible/roles"
WRAPPERS = {   # template -> container mount point of the staged input
    "dotnet-analysis/templates/run-dotnet-analysis-wrapper.sh.j2": "/sample",
    "go-analysis/templates/run-go-analysis-wrapper.sh.j2": "/sample",
    "java-analysis/templates/run-java-analysis-wrapper.sh.j2": "/sample",
    "office-macro-analysis/templates/run-office-analysis-wrapper.sh.j2": "/sample",
    "powershell-analysis/templates/run-powershell-analysis-wrapper.sh.j2": "/sample",
    "pyinstaller-analysis/templates/run-pyinstaller-analysis-wrapper.sh.j2": "/sample",
    "screenshot-analysis/templates/run-screenshot-analysis-wrapper.sh.j2": "/shots",
}

FAKE_PODMAN = r'''#!/usr/bin/env python3
import json, os, stat, sys
args = sys.argv[1:]
mounts = [args[i + 1] for i, a in enumerate(args[:-1]) if a == "-v"]
want = os.environ["WANT_MOUNT"]
src = next(m.split(":")[0] for m in mounts if m.split(":")[1] == want)
parent = os.path.dirname(src)
json.dump({"src": src, "parent": parent,
           "parent_mode": oct(stat.S_IMODE(os.stat(parent).st_mode)),
           "src_mode": oct(stat.S_IMODE(os.stat(src).st_mode)),
           "files": sorted(os.listdir(src))}, open(os.environ["PODMAN_LOG"], "w"))
'''


@pytest.mark.parametrize("template, mount", WRAPPERS.items(), ids=lambda x: x.split("/")[0])
def test_the_staged_input_is_reachable_only_by_the_pipeline(tmp_path, template, mount):
    lib = tmp_path / "lib"
    lib.mkdir()
    (lib / "lamware-podman").write_text(FAKE_PODMAN)
    (lib / "lamware-podman").chmod(0o755)
    ctx = {"image_store_lib_dir": str(lib)}
    src = jinja2.Environment(undefined=jinja2.ChainableUndefined).from_string(  # noqa: S701 - shell
        (ROLES / template).read_text()).render(**ctx)
    script = tmp_path / "wrapper.sh"
    script.write_text(src)
    shared_tmp = tmp_path / "shared-tmp"          # stands in for the shared /tmp
    shared_tmp.mkdir(mode=0o1777)
    out = tmp_path / "out"
    out.mkdir()
    if mount == "/shots":
        inp = tmp_path / "shots"
        inp.mkdir()
        (inp / "0001.png").write_bytes(b"\x89PNG")
    else:
        inp = tmp_path / "sample.bin"
        inp.write_bytes(b"MZ sample")
    log = tmp_path / "podman.json"
    env = {**os.environ, "TMPDIR": str(shared_tmp), "WANT_MOUNT": mount, "PODMAN_LOG": str(log)}
    subprocess.run(["bash", str(script), str(inp), str(out)], env=env,
                   capture_output=True, text=True, timeout=60)
    assert log.exists(), f"{template}: the container was never started"
    seen = json.loads(log.read_text())
    assert Path(seen["parent"]).parent == shared_tmp, seen        # mktemp's dir, then the mount
    assert seen["parent_mode"] == "0o700", f"{template}: the mount's parent is {seen['parent_mode']}"
    assert seen["files"], f"{template}: nothing staged"
