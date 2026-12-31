# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""The guests' emulator is built from pinned source, by an account that can do nothing else (ADR-043).

The patcher and the argument rewriting are run for real. The role is checked for the
order that keeps the old emulator from coming back, and for the build's isolation;
that the result runs our guests is only seen on the host (docs/RUNBOOK_QEMU.md).
"""
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ROLE = ROOT / "ansible/roles/qemu-patched"
DEFAULTS = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
MAIN = yaml.safe_load((ROLE / "tasks/main.yml").read_text())
BUILD = yaml.safe_load((ROLE / "tasks/build.yml").read_text())
BLOCK = next(t for t in BUILD if "block" in t)


def _load(path):
    spec = importlib.util.spec_from_file_location(path.stem.replace("-", "_"), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


PATCHER = _load(ROLE / "files/patch-qemu.py")


CPU_10_0 = """    case 1:
        *edx = env->features[FEAT_1_EDX];
        if (threads_per_pkg > 1) {
            uint32_t num;

            *ebx |= MIN(num, 255) << 16;
        }
    if (x86_threads_per_pkg(&env->topo_info) > 1) {
        env->features[FEAT_1_EDX] |= CPUID_HT;

        if (!IS_INTEL_CPU(env)) {
"""


def _source(tmp_path, drop=None):
    """A tree holding each string the patcher looks for, unless its pattern is dropped."""
    for name, pattern, _ in PATCHER.replacements("X", "X"):
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        if name == "target/i386/cpu.c":
            p.write_text(CPU_10_0)
        elif pattern != drop:
            with p.open("a") as f:
                f.write(re.sub(r"\\(.)", r"\1", pattern) + "\n")
        else:
            p.touch()
    return tmp_path


def _patch(tree, *args):
    return subprocess.run([sys.executable, "-I", str(ROLE / "files/patch-qemu.py"), str(tree), *args],
                          capture_output=True, text=True, timeout=30)


def test_every_name_a_guest_could_read_is_replaced(tmp_path):
    r = _patch(_source(tmp_path), "GIGABYTE", "GIGABYTE")
    assert r.returncode == 0, r.stderr
    left = [f"{p}: {ln}" for p in tmp_path.rglob("*") if p.is_file() for ln in p.read_text().splitlines()
            if re.search(r"QEMU|BOCHS|bochs|BXPC|KVMKVM", ln)]
    assert not left, left


@pytest.mark.parametrize("pattern", [r"QEMU HARDDISK", r"BXPC", r"KVMKVMKVM\\0\\0\\0"])
def test_a_name_upstream_moved_stops_the_build(tmp_path, pattern):
    r = _patch(_source(tmp_path, drop=pattern), "GIGABYTE", "GIGABYTE")
    assert r.returncode == 1 and "NOT FOUND" in r.stderr, r.stderr


def test_a_brand_that_would_break_out_of_the_c_string_is_refused(tmp_path):
    assert _patch(_source(tmp_path), 'A"; x', "GIGABYTE").returncode == 2


def test_the_pci_vendor_id_is_left_alone():
    """The saved guests refuse to load if it changes."""
    assert not any("pci" in name for name, _, _ in PATCHER.replacements("X", "X"))


def test_the_processors_ht_bit_is_set_for_the_guest_but_not_reported_as_a_feature(tmp_path):
    """Same CPUID for the guest, and libvirt's exact check of the saved guest passes."""
    assert _patch(_source(tmp_path), "GIGABYTE", "GIGABYTE").returncode == 0
    cpu = (tmp_path / "target/i386/cpu.c").read_text()
    assert "env->features[FEAT_1_EDX] |= CPUID_HT" not in cpu
    assert re.search(r"threads_per_pkg > 1\) \{\n            uint32_t num;\n\n            \*edx \|= CPUID_HT;", cpu), cpu
    (tmp_path / "target/i386/cpu.c").write_text("moved upstream\n")
    assert _patch(tmp_path, "GIGABYTE", "GIGABYTE").returncode == 1


def test_a_new_emulator_has_to_start_every_saved_guest_through_libvirt():
    names = [t.get("name", "") for t in MAIN]
    start = names.index("Start each saved guest with the new emulator, as CAPE does")
    assert names.index("Restart libvirtd to pick up patched QEMU machine types") < start
    assert names[start + 1] == "Fail if a saved guest does not start"
    assert "snapshot-revert" in MAIN[start]["ansible.builtin.shell"]


def test_cape_is_reconnected_after_every_libvirtd_restart():
    names = [t.get("name", "") for t in MAIN]
    assert names.index("Restart libvirtd to pick up patched QEMU machine types") < names.index(
        "Reconnect CAPE to the restarted libvirtd")


def test_the_build_runs_between_preserving_the_old_one_and_installing_it():
    """Preserving copies /usr/bin's emulator over ours: after the build, it would
    bring the old one back."""
    names = [t.get("name", "") for t in MAIN]
    build = names.index("Build the emulator the guests run (ADR-043)")
    assert names.index("Preserve the DSDT-patched emulator outside dpkg's control") < build
    assert build < names.index("Install patched QEMU binary from the preserved copy (after apt reinstall)")


def test_every_input_is_pinned_and_checked():
    assert re.fullmatch(r"[0-9a-f]{40}", DEFAULTS["qemu_patched_commit"])
    for s in DEFAULTS["qemu_patched_sources"]:
        assert re.fullmatch(r"[0-9a-f]{64}", s["sha256"]) and s["url"].startswith("https://gitlab.com/qemu-project/")
    fetch = next(t for t in BLOCK["block"] if t["name"] == "Fetch the pinned source")["ansible.builtin.shell"]
    assert "runuser -u {{ qemu_patched_fetch_user }} -- curl" in fetch
    assert fetch.index('"$got" = {{ item.sha256 }}') < fetch.index('mv -T "$f.new" "$f"')
    assert "umask 022" in fetch and 'chmod 0644 "$f"' in fetch, "the build's throwaway account must be able to read them"


def test_the_build_has_no_network_no_capabilities_and_no_account():
    argv = next(t for t in BLOCK["block"] if t["name"].startswith("Build it as a throwaway"))["ansible.builtin.command"]["argv"]
    for p in ("DynamicUser=yes", "PrivateNetwork=yes", "CapabilityBoundingSet=", "NoNewPrivileges=yes",
              "ProtectSystem=strict", "ProtectHome=yes", "InaccessiblePaths=-/opt"):
        assert f"--property={p}" in argv, p


def test_the_old_emulator_is_kept_and_no_running_guest_loses_its_own():
    names = [t["name"] for t in BLOCK["block"]]
    install = names.index("Install the new emulator")
    assert names.index("Refuse to replace the emulator under a running guest") < install
    assert names.index("Keep the emulator this replaces") < install
    keep = BLOCK["block"][names.index("Keep the emulator this replaces")]["ansible.builtin.copy"]["dest"]
    assert "stat.checksum" in keep, "a second deploy would overwrite the last good one"


def test_features_no_guest_uses_stay_out():
    recipe = (ROLE / "files/build-qemu.sh").read_text()
    assert "--without-default-features" in recipe and "--disable-tcg" in recipe
    enabled = set(re.findall(r"--enable-([a-z-]+)", recipe))
    assert not enabled & {"vhost-net", "vhost-user", "virtfs", "xen", "spice", "slirp", "gtk", "tcg", "usb-redir"}, enabled
    assert {"kvm", "seccomp", "tpm", "vnc", "linux-aio"} <= enabled


def test_the_snapshot_test_keeps_the_guests_real_disk():
    """With "backing":null left in, Windows runs from memory and then crashes, on any version."""
    prep = _load(ROOT / "scripts/qemu-snapshot-test/prepare-args.py")
    log = "\n".join([
        "2026 starting up libvirt version: 10", "/usr/bin/qemu-system-x86_64 \\", "-name guest=clean \\",
        "-chardev socket,id=charmonitor,fd=33 \\", "-mon chardev=charmonitor \\",
        """-blockdev '{"driver":"file","filename":"/var/lib/libvirt/images/a.qcow2","node-name":"s"}' \\""",
        """-blockdev '{"node-name":"f","driver":"qcow2","file":"s","backing":null}' \\""",
        """-netdev '{"type":"tap","fd":"34","id":"hostnet0"}' \\""", "-msg timestamp=on", "char device redirected"])
    args = prep.on_copies(prep.last_command(log))
    disks = [json.loads(a) for a in args if a.startswith("{")]
    assert disks == [{"driver": "file", "filename": "@DISK@", "node-name": "s"},
                     {"node-name": "f", "driver": "qcow2", "file": "s"}]
    assert "hubport,id=hostnet0,hubid=0" in args and not any("tap" in a or "charmonitor" in a for a in args)
