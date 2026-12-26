# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""Two host settings measured after the 2026-12-25 reboot, pinned in the hardening role.

Structural (the role's YAML): the behavioural checks are on the host after the
hardening deploy, `timedatectl` synchronised against ntp.ovh.net and `fwupdmgr`
answering, and are recorded in the PR.
  - NTP: konstruktoid.hardening's default servers (2.pool.ntp.org, time.nist.gov)
    got no reply from this host at all; ntp.ovh.net did.
  - fwupd: the Redfish plugin's probe of 169.254.0.17:443 held fwupd's start for
    61 s, past D-Bus's 25 s activation timeout, so every fwupdmgr call failed.
"""
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
ROLE = ROOT / "ansible/roles/hardening"
TASKS = yaml.safe_load((ROLE / "tasks/main.yml").read_text())


def _task(prefix):
    return next(t for t in TASKS if isinstance(t, dict) and t.get("name", "").startswith(prefix))


DEFAULTS = yaml.safe_load((ROLE / "defaults/main.yml").read_text())


def test_the_providers_ntp_server_comes_first():
    assert _task("Apply konstruktoid.hardening baseline")["vars"]["ntp"] == "{{ hardening_ntp_servers }}"
    ntp = DEFAULTS["hardening_ntp_servers"]
    assert ntp[0] == "ntp.ovh.net", ntp
    assert "time.nist.gov" not in ntp, "never answered this host"


def test_a_server_change_is_applied_and_the_clock_must_synchronise():
    """konstruktoid only reloads systemd after writing timesyncd.conf; the role
    restarts timesyncd when it uses other servers, then waits for a synced clock."""
    names = [t.get("name", "") for t in TASKS if isinstance(t, dict)]
    base = names.index("Apply konstruktoid.hardening baseline (production settings)")
    read, restart, wait = (names.index(n) for n in (
        "Read the NTP servers timesyncd is using", "Restart timesyncd when it is not using the configured servers",
        "Wait for the clock to synchronise"))
    assert base < read < restart < wait
    r = TASKS[restart]
    assert r["ansible.builtin.systemd_service"]["state"] == "restarted"
    assert "hardening_ntp_servers | join(' ')" in r["when"]
    w = TASKS[wait]
    assert "== 'yes'" in w["until"] and w["retries"] * w["delay"] >= 60


def test_fwupds_redfish_plugin_is_disabled_and_fwupd_restarted_if_running():
    t = _task("Disable fwupd's Redfish plugin")
    ini = t["community.general.ini_file"]
    assert (ini["path"], ini["section"], ini["option"], ini["value"]) == \
        ("/etc/fwupd/fwupd.conf", "fwupd", "DisabledPlugins", "redfish")
    handlers = {h["name"]: h for h in yaml.safe_load((ROLE / "handlers/main.yml").read_text())}
    assert t["notify"] == "Restart fwupd" and "try-restart" in handlers["Restart fwupd"]["ansible.builtin.command"]
