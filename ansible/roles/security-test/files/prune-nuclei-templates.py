#!/usr/bin/env python3
# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""Remove the nuclei templates that send requests to hosts other than the target.

The security smoke test scans lamware's own web front end. Some templates also
call out from the host:

  - a request whose ``@Host:`` is a literal URL, not the target: the
    token-validation templates send a token they found to the vendor's API to
    check it (a found secret leaving the host), and MOVEit's CVE-2023-34362
    chain asks checkip.amazonaws.com for the host's public address;
  - the ``public_ip()`` helper, which asks checkip.amazonaws.com.

Run as root on the host, they were outbound traffic from root on every smoke
test (seen in the LAMWARE-EGRESS shadow log, 2026-12-20). Once egress is
enforced that traffic is refused, so these templates could not confirm a
finding anyway. Removed at install, by rule rather than by list, so a template
bump is pruned the same way. The removed files are listed in
``.lamware-pruned`` in the template directory.

Usage: prune-nuclei-templates.py <template-dir>
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

# A request line pinning the host to a literal URL or name; `@Host: {{...}}`
# (the target, or a value derived from it) is kept.
LITERAL_HOST = re.compile(r"^\s*@Host:\s*(?!\{\{)\S", re.MULTILINE)
PUBLIC_IP = re.compile(r"\bpublic_?ip\s*\(", re.IGNORECASE)

MANIFEST = ".lamware-pruned"


def reasons(text: str) -> list[str]:
    """Why a template calls out, or [] if it only talks to the target."""
    out = []
    if LITERAL_HOST.search(text):
        out.append("literal @Host")
    if PUBLIC_IP.search(text):
        out.append("public_ip()")
    return out


def prune(root: Path) -> list[tuple[str, list[str]]]:
    """Delete every calling-out template under root; return (path, reasons)."""
    removed = []
    for path in sorted(root.rglob("*.yaml")):
        if path.is_symlink() or not path.is_file():
            continue
        why = reasons(path.read_text(encoding="utf-8", errors="replace"))
        if why:
            path.unlink()
            removed.append((str(path.relative_to(root)), why))
    (root / MANIFEST).write_text("".join(f"{p}\t{', '.join(w)}\n" for p, w in removed), encoding="utf-8")
    return removed


def main(argv: list[str]) -> int:
    if len(argv) != 1 or not Path(argv[0]).is_dir():
        print("usage: prune-nuclei-templates.py <template-dir>", file=sys.stderr)
        return 2
    removed = prune(Path(argv[0]))
    print(f"removed {len(removed)} template(s) that send requests to other hosts")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
