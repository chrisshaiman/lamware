#!/usr/bin/env python3
# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""Turn a guest's last libvirt command line into one that runs on copies, with no network.

usage: prepare-args.py <libvirt qemu log> <output json>
@DISK@, @VARS@ and @TPM@ are filled in by load-snapshot.py.
"""
import json
import re
import shlex
import sys

DROP = ("-mon", "-incoming", "-vnc", "-audiodev")


def last_command(log: str) -> list[str]:
    start = log[log.rindex("starting up libvirt"):]
    lines = []
    for line in start[start.index("qemu-system-x86_64 \\"):].splitlines()[1:]:
        if not line.startswith("-"):
            break
        lines.append(line.rstrip(" \\"))
        if not line.endswith("\\"):
            break
    return shlex.split(" ".join(lines))


def on_copies(args: list[str]) -> list[str]:
    out, i = [], 0
    while i < len(args):
        key = args[i]
        value = args[i + 1] if i + 1 < len(args) and not re.match(r"-[a-z]", args[i + 1]) else None
        i += 1 if value is None else 2
        if key in DROP or (value and ("charmonitor" in value or '"qom-type":"secret"' in value)):
            continue
        if key == "-name":
            value = "guest=test"
        elif key == "-netdev":
            value = "hubport,id=hostnet0,hubid=0"
        elif key == "-chardev" and "chrtpm" in value:
            value = "socket,id=chrtpm,path=@TPM@"
        elif key == "-blockdev":
            if '"driver":"file"' in value and "/nvram/" in value:
                value = re.sub(r'"filename":"[^"]+"', '"filename":"@VARS@"', value)
            elif '"driver":"file"' in value and "/images/" in value:
                value = re.sub(r'"filename":"[^"]+"', '"filename":"@DISK@"', value)
            # The copy is an overlay. With "backing":null left in, the guest's disk is
            # empty, and it runs from memory for a few seconds and then crashes.
            if '"driver":"qcow2"' in value:
                value = re.sub(r',?"backing":[^,}]+', "", value)
        out += [key] if value is None else [key, value]
    return out


if __name__ == "__main__":
    with open(sys.argv[1], errors="replace") as f:
        result = on_copies(last_command(f.read()))
    with open(sys.argv[2], "w") as f:
        json.dump(result, f)
