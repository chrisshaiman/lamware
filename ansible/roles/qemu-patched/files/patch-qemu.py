#!/usr/bin/env python3
# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""Give a QEMU source tree the hardware names our guests' saved state was made with.

These are the replacements CAPE's kvm-qemu.sh makes (replace_qemu_clues_public at
CAPEv2 ebf1b1d), except one. CAPE's script does not notice a replacement that
matches nothing, so an upstream rename would silently leave a "QEMU" string in the
guest; here that stops the build.

NOT applied: the PCI vendor id (0x1b36 to 0x8086). The emulator the snapshots were
taken with did not have it, and QEMU refuses to load a snapshot whose devices
changed identity. It can only come together with new snapshots.

The last two put one line back where 9.2 had it. The guest sees the same processor
either way: CPUID's HT bit is set because it has several cores. But 10.0 sets it
among the features it reports to libvirt, the saved `clean` guest is checked against
an exact list that does not have it, and libvirt refuses to start it
("guest CPU doesn't match specification: extra features: ht").

usage: patch-qemu.py <source dir> <hardware brand> <bios vendor>
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

DISK, DVD = "SAMSUNG MZ76E120", "HL-PQ-SV WB8"


def replacements(brand: str, bios: str) -> list[tuple[str, str, str]]:
    return [
        ("hw/ide/core.c", r"QEMU HARDDISK", DISK),
        ("hw/scsi/scsi-disk.c", r"QEMU HARDDISK", DISK),
        ("hw/ide/core.c", r"QEMU DVD-ROM", DVD),
        ("hw/ide/atapi.c", r"QEMU DVD-ROM", DVD),
        ("hw/scsi/scsi-disk.c", r"QEMU CD-ROM", DVD),
        ("hw/usb/dev-wacom.c", r"QEMU PenPartner tablet", f"{brand} PenPartner tablet"),
        ("hw/scsi/scsi-disk.c", r's->vendor = g_strdup\("QEMU"\);', f's->vendor = g_strdup("{brand}");'),
        ("hw/ide/atapi.c", r'padstr8\(buf \+ 8, 8, "QEMU"\);', f'padstr8(buf + 8, 8, "{brand}");'),
        ("hw/ide/core.c", r"QEMU MICRODRIVE", f"{brand} MICRODRIVE"),
        ("target/i386/kvm/kvm.c", r"KVMKVMKVM\\0\\0\\0", "GenuineIntel"),
        ("block/bochs.c", r'"bochs"', f'"{brand}"'),
        ("include/hw/acpi/aml-build.h", r'"BOCHS "', '"ALASKA"'),
        ("include/hw/acpi/aml-build.h", r"BXPC", bios),
        ("target/i386/cpu.c", r"\n        env->features\[FEAT_1_EDX\] \|= CPUID_HT;\n", "\n"),
        ("target/i386/cpu.c",
         r"(\*edx = env->features\[FEAT_1_EDX\];\n        if \(threads_per_pkg > 1\) \{\n)(            uint32_t num;)",
         r"\1\2\n\n            *edx |= CPUID_HT;"),
    ]


def patch(root: Path, brand: str, bios: str) -> list[str]:
    """Apply every replacement; return the ones that matched nothing."""
    missed = []
    for name, pattern, new in replacements(brand, bios):
        path = root / name
        text = path.read_text(encoding="utf-8", errors="surrogateescape")
        text, n = re.subn(pattern, lambda m, new=new: m.expand(new) if r"\1" in new else new, text)
        if n == 0:
            missed.append(f"{name}: {pattern}")
        path.write_text(text, encoding="utf-8", errors="surrogateescape")
    return missed


def main(argv: list[str]) -> int:
    if len(argv) != 3 or not all(re.fullmatch(r"[A-Za-z0-9 ._-]{1,8}", v) for v in argv[1:]):
        print(__doc__, file=sys.stderr)
        return 2
    missed = patch(Path(argv[0]), argv[1], argv[2])
    for m in missed:
        print(f"NOT FOUND {m}: upstream changed it; the guest would see QEMU's own name", file=sys.stderr)
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
