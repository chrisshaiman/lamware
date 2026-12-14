# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""ADR-020 amendment (2026-12-13): IPv6 is off on every interface.

The provider's netplan gave the public interface a static IPv6 address and route;
systemd-networkd re-enabled IPv6 for it despite sysctl.conf. Behavioural: the
netplan editor runs on copies of real netplan shapes, the generated-config check
runs against fake networkd files, and check 38 runs against a fake `ip`.
"""
import os
import subprocess
import sys
from pathlib import Path

import jinja2
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ROLE = ROOT / "ansible/roles/networking"
EDITOR = ROLE / "files/netplan-ipv6-off.py"
TASKS = yaml.safe_load((ROLE / "tasks/ipv6_off.yml").read_text())

HOST_SHAPE = """network:
  version: 2
  ethernets:
    enp3s0f0:
      match:
        macaddress: "aa:bb:cc:dd:ee:ff"
      addresses:
      - "2604:2dc0:200:2208::/64"
      dhcp4: true
      accept-ra: false
      set-name: "enp3s0f0"
      routes:
      - on-link: true
        to: "default"
        via: "2604:2dc0:200:22ff:ff:ff:ff:ff"
"""


def _edit(tmp, text, *args):
    f = tmp / "50-cloud-init.yaml"
    f.write_text(text)
    os.chmod(f, 0o600)
    p = subprocess.run([sys.executable, str(EDITOR), str(f), *args], capture_output=True, text=True)
    return p, f


def test_the_host_shape_loses_ipv6_and_keeps_ipv4(tmp_path):
    p, f = _edit(tmp_path, HOST_SHAPE)
    assert p.returncode == 0 and p.stdout.strip() == "CHANGED", p.stderr
    iface = yaml.safe_load(f.read_text())["network"]["ethernets"]["enp3s0f0"]
    assert "addresses" not in iface and "routes" not in iface
    assert iface["link-local"] == []
    assert iface["dhcp4"] is True and iface["match"] == {"macaddress": "aa:bb:cc:dd:ee:ff"}
    assert iface["set-name"] == "enp3s0f0"
    assert oct(f.stat().st_mode & 0o777) == "0o600"
    again = subprocess.run([sys.executable, str(EDITOR), str(f)], capture_output=True, text=True)
    assert again.stdout.strip() == "UNCHANGED"


def test_ipv4_addresses_and_routes_are_kept(tmp_path):
    text = """network:
  version: 2
  ethernets:
    eth0:
      addresses: ["192.0.2.10/24", "2001:db8::10/64"]
      routes:
      - {to: default, via: 192.0.2.1}
      - {to: "::/0", via: "2001:db8::1"}
      dhcp6: true
"""
    p, f = _edit(tmp_path, text)
    iface = yaml.safe_load(f.read_text())["network"]["ethernets"]["eth0"]
    assert iface["addresses"] == ["192.0.2.10/24"]
    assert iface["routes"] == [{"to": "default", "via": "192.0.2.1"}]
    assert iface["dhcp6"] is False and iface["link-local"] == []


def test_check_mode_reports_and_writes_nothing(tmp_path):
    p, f = _edit(tmp_path, HOST_SHAPE, "--check")
    assert "CHANGED" in p.stdout and f.read_text() == HOST_SHAPE


def test_a_file_that_is_not_netplan_is_refused(tmp_path):
    p, _ = _edit(tmp_path, "foo: bar\n")
    assert p.returncode == 2


def _task(name):
    return next(t for t in TASKS if t.get("name") == name)


def test_the_backup_comes_before_the_edit_and_the_check_after_generate():
    names = [t["name"] for t in TASKS]
    assert names.index("Keep a copy of the netplan files before their first edit (rollback)") \
        < names.index("Remove IPv6 addresses, routes and link-local from netplan") \
        < names.index("Generate the networkd config from netplan (validates it)") \
        < names.index("Check the generated config keeps IPv4 and has no IPv6")
    assert not [t for t in TASKS if "netplan apply" in yaml.safe_dump(t)], "no live apply in a deploy"


def _gencheck(tmp, files):
    env = jinja2.Environment()  # noqa: S701 - shell
    env.filters["mandatory"] = lambda v: v
    script = env.from_string(
        _task("Check the generated config keeps IPv4 and has no IPv6")["ansible.builtin.shell"]).render(
        ansible_default_ipv4={"interface": "enp3s0f0"})
    d = tmp / "run"
    d.mkdir()
    for name, body in files.items():
        (d / name).write_text(body)
    script = script.replace("/run/systemd/network", str(d))
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True)


GOOD = "[Match]\nName=enp3s0f0\n[Network]\nDHCP=ipv4\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n"


def test_the_generated_config_check_passes_ipv4_only(tmp_path):
    p = _gencheck(tmp_path, {"10-netplan-enp3s0f0.network": GOOD})
    assert p.returncode == 0 and "keeps IPv4" in p.stdout, p.stdout


@pytest.mark.parametrize("files, want", [
    ({"10-netplan-enp3s0f0.network": GOOD.replace("DHCP=ipv4\n", "")}, "has no IPv4"),
    ({"10-netplan-enp3s0f0.network": GOOD + "Address=2604:2dc0::1/64\n"}, "IPv6 still configured"),
    ({"10-netplan-enp3s0f0.network": GOOD.replace("LinkLocalAddressing=no", "LinkLocalAddressing=ipv6")}, "IPv6 still configured"),
    ({"10-netplan-other.network": GOOD}, "no generated config for enp3s0f0"),
])
def test_the_generated_config_check_fails_each_way(tmp_path, files, want):
    p = _gencheck(tmp_path, files)
    assert p.returncode == 1 and want in p.stdout, p.stdout


# --- check 38 against a fake `ip` and /proc --------------------------------------------

SMOKE = (ROOT / "ansible/roles/security-test/templates/security-smoke-test.sh.j2").read_text()


def _run38(tmp, *, v6_global="", v6_route="", disabled="1", v4=True):
    env = jinja2.Environment()  # noqa: S701 - shell
    env.filters["bool"] = bool
    body = env.from_string(SMOKE).render()
    body = body[body.index('echo "[38/38]'):body.index("# Summary + ntfy alert on failure")]
    proc = tmp / "proc/sys/net/ipv6/conf/enp3s0f0"
    proc.mkdir(parents=True)
    (proc / "disable_ipv6").write_text(disabled + "\n")
    body = body.replace("/proc/sys/net/ipv6/conf/", str(tmp / "proc/sys/net/ipv6/conf") + "/")
    b = tmp / "bin"
    b.mkdir()
    (b / "ip").write_text(f'''#!/bin/bash
case "$*" in
  "-4 route show default") {"echo 'default via 192.0.2.1 dev enp3s0f0 proto dhcp'" if v4 else ":"} ;;
  "-4 -o addr show scope global") {"echo '2: enp3s0f0 inet 192.0.2.10/24'" if v4 else ":"} ;;
  "-6 -o addr show scope global") {f"echo '2: enp3s0f0    inet6 {v6_global} scope global'" if v6_global else ":"} ;;
  "-6 route show default") {f"echo '{v6_route}'" if v6_route else ":"} ;;
esac
''')
    (b / "ip").chmod(0o755)
    script = 'pass() { echo "PASS: $1"; }\nfail() { echo "FAIL: $1"; }\n' + body
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30,
                          env={"PATH": f"{b}:/usr/bin:/bin"}).stdout


def test_check38_passes_with_ipv6_off(tmp_path):
    assert "PASS: IPv6: off on enp3s0f0" in _run38(tmp_path)


@pytest.mark.parametrize("kw, want", [
    ({"v6_global": "2604:2dc0:200:2208::/64"}, "global-ipv6=[enp3s0f0=2604:2dc0:200:2208::/64]"),
    ({"v6_route": "default via 2604:2dc0::1 dev enp3s0f0"}, "ipv6-default-route="),
    ({"disabled": "0"}, "enp3s0f0-disable_ipv6-not-1"),
    ({"v4": False}, "probe is blind"),
])
def test_check38_fails_each_way_it_should(tmp_path, kw, want):
    out = _run38(tmp_path, **kw)
    assert "FAIL" in out and want in out, out
