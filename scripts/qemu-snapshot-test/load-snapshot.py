#!/usr/bin/env python3
# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""Load a copy of a guest's saved state into a QEMU binary, use Windows, take screenshots.

Started by run.sh in a unit with no network. LOOK AT THE SCREENSHOTS: "running"
only says that the virtual CPU is, and a crashed Windows has a running CPU too.

usage: load-snapshot.py <qemu binary> <guest> <tag>   (in the work directory)
"""
import json
import re
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

QEMU, GUEST, TAG = sys.argv[1:4]
WORK = Path.cwd()
LOG = WORK / f"{TAG}.log"


def state_offset(path: Path) -> int:
    """Where QEMU's own stream starts in a libvirt save file."""
    with path.open("rb") as f:
        head = f.read(36)
    if head[:16] != b"LibvirtQemudSave":
        sys.exit(f"{path} is not a libvirt save file")
    return 92 + struct.unpack("<5I", head[16:36])[1]


class Guest:
    def __init__(self) -> None:
        self.tpm_socket, qmp = WORK / f"{TAG}.tpm", WORK / f"{TAG}.qmp"
        self.tpm = subprocess.Popen(
            [WORK / "swtpm", "socket", "--tpm2", "--tpmstate", f"dir={WORK}/{TAG}-tpm",
             "--ctrl", f"type=unixio,path={self.tpm_socket}", "--terminate"])
        time.sleep(1)
        fill = {"@DISK@": str(WORK / f"{TAG}.qcow2"), "@VARS@": str(WORK / f"{TAG}_VARS.fd"),
                "@TPM@": str(self.tpm_socket)}
        args = [re.sub("|".join(fill), lambda m: fill[m[0]], a)
                for a in json.loads((WORK / f"{GUEST}.args.json").read_text())]
        self.proc = subprocess.Popen(
            [QEMU, *args, "-display", "none", "-qmp", f"unix:{qmp},server=on,wait=off", "-incoming", "defer"],
            stdout=LOG.open("w"), stderr=subprocess.STDOUT)
        for _ in range(100):
            if self.proc.poll() is not None:
                self.fail("it exited at start")
            try:
                sock = socket.socket(socket.AF_UNIX)
                sock.connect(str(qmp))
                break
            except OSError:
                time.sleep(0.1)
        self.chan = sock.makefile("rw")
        self.chan.readline()
        self.do("qmp_capabilities")

    def fail(self, why: str) -> None:
        print(f"{TAG}: FAILED, {why}\n{LOG.read_text()[-900:]}")
        self.proc.kill()
        self.tpm.kill()
        sys.exit(1)

    def do(self, command: str, **arguments):
        try:
            self.chan.write(json.dumps({"execute": command, "arguments": arguments}) + "\n")
            self.chan.flush()
            while True:
                line = self.chan.readline()
                if not line:
                    self.fail(f"it stopped during {command}")
                reply = json.loads(line)
                if "error" in reply:
                    self.fail(f"{command}: {reply['error']['desc']}")
                if "return" in reply:
                    return reply["return"]
        except OSError:
            self.fail(f"it stopped during {command}")

    def key(self, name: str) -> None:
        self.do("send-key", keys=[{"type": "qcode", "data": name}])
        time.sleep(0.2)

    def mouse(self, x: int, y: int, click: bool = False) -> None:
        self.do("input-send-event", events=[
            {"type": "abs", "data": {"axis": "x", "value": x}}, {"type": "abs", "data": {"axis": "y", "value": y}}])
        for down in (True, False) if click else ():
            time.sleep(0.2)
            self.do("input-send-event", events=[{"type": "btn", "data": {"button": "left", "down": down}}])

    def screenshot(self, name: str) -> None:
        self.do("screendump", filename=str(WORK / f"{TAG}-{name}.png"), format="png")


def main() -> None:
    saved = WORK / f"{GUEST}.memsnap"
    g = Guest()
    started = time.time()
    g.do("migrate-incoming", uri=f"file:{saved},offset={state_offset(saved):#x}")
    while (status := g.do("query-migrate").get("status")) != "completed":
        if status == "failed" or time.time() - started > 120:
            g.fail(f"loading the saved state: {status}")
        time.sleep(0.2)
    version = g.do("query-version")["qemu"]
    print(f"{TAG}: QEMU {version['major']}.{version['minor']}.{version['micro']} loaded the saved state")
    g.do("cont")
    time.sleep(8)
    for i in range(8):
        g.mouse(4000 + 2500 * i, 9000 + 1500 * i)
    g.screenshot("1-desktop")
    g.mouse(int(32767 * 418 / 1280), int(32767 * 776 / 800), click=True)   # the Start button
    time.sleep(6)
    g.screenshot("2-start")
    for c in "winver":
        g.key(c)
    time.sleep(6)
    g.screenshot("3-search")
    g.key("ret")
    time.sleep(30)
    g.screenshot("4-program")
    (WORK / f"{TAG}.pci").write_text(g.do("human-monitor-command", **{"command-line": "info pci"}))
    print(f"{TAG}: {g.do('query-status')['status']}; now look at {TAG}-*.png")
    g.do("quit")
    g.proc.wait(30)
    g.tpm.terminate()


main()
