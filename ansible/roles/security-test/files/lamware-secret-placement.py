#!/usr/bin/env python3
# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""Every secret on the host is only in the files that need it (security check 43).

Check 24 proved this for LiteLLM's master key alone. On 2026-12-26 a leftover file
from May turned out to hold another live credential, readable by an account that
had no business reading it; nothing looked for that. This reads each secret from
its canonical source, searches the host for every file that contains it, and
reports any copy outside the secret's allowlist.

It prints secret NAMES and file PATHS, never a value. The values stay in memory.

Spec (JSON): {"roots": [...], "prune": [...], "max_bytes": N,
              "secrets": [{"name", "source", "kind", "allowed": [glob, ...]}]}
  kind: "env:KEY"           the KEY=value line of an env file
        "yaml:a.b.c"        a nested key of a YAML file
        "file"              the whole file, stripped
        "pem"               the longest base64 line of a PEM file
        "urlpass:env:KEY"   the password inside a URL held in an env file
        "regex:PATTERN"     group 1 of PATTERN searched in the file
        "json-values"       every value in a flat JSON object, one secret per key
A source that cannot be read, or yields nothing, makes the check blind: it fails.

Output, one line per secret: "OK name", "OUTSIDE name: path, path" or "BLIND name: why".
Exit 0 only when every secret is OK.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import sys
import urllib.parse
from pathlib import Path

MIN_LEN = 8  # shorter values match too much text to mean anything


def _env(path: str, key: str) -> str | None:
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip().strip("'\"")
    return None


def read_secret(source: str, kind: str) -> dict[str, str]:
    """{suffix: value} for one spec entry; raises on an unreadable source."""
    if kind.startswith("env:"):
        return {"": _env(source, kind[4:]) or ""}
    if kind.startswith("urlpass:env:"):
        url = _env(source, kind[len("urlpass:env:"):]) or ""
        return {"": urllib.parse.urlsplit(url).password or ""}
    if kind.startswith("yaml:"):
        import yaml
        node = yaml.safe_load(Path(source).read_text(encoding="utf-8"))
        for part in kind[5:].split("."):
            node = (node or {}).get(part)
        return {"": str(node or "")}
    if kind == "file":
        return {"": Path(source).read_text(encoding="utf-8", errors="replace").strip()}
    if kind == "pem":
        lines = [ln.strip() for ln in Path(source).read_text(encoding="utf-8").splitlines()
                 if ln.strip() and not ln.startswith("-----")]
        return {"": max(lines, key=len) if lines else ""}
    if kind.startswith("regex:"):
        m = re.search(kind[6:], Path(source).read_text(encoding="utf-8", errors="replace"))
        return {"": m.group(1) if m else ""}
    if kind == "json-values":
        data = json.loads(Path(source).read_text(encoding="utf-8"))
        return {f".{k}": (v if isinstance(v, str) else (v or {}).get("key", "")) for k, v in data.items()}
    raise ValueError(f"unknown kind {kind!r}")


def scan(roots: list[str], prune: list[str], max_bytes: int, needles: dict[str, bytes]) -> dict[str, list[str]]:
    """{name: [paths]} of every regular file under roots containing each needle."""
    hits: dict[str, list[str]] = {n: [] for n in needles}
    pruned = {p.rstrip("/") for p in prune}
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root):
            # Prune by exact directory path, and skip dependency caches anywhere.
            dirnames[:] = [d for d in dirnames
                           if d not in ("node_modules", ".cache") and os.path.join(dirpath, d) not in pruned]
            for fn in filenames:
                path = os.path.join(dirpath, fn)
                try:
                    if os.path.islink(path) or not os.path.isfile(path) or os.path.getsize(path) > max_bytes:
                        continue
                    with open(path, "rb") as fh:
                        data = fh.read()
                except OSError:
                    continue
                for name, needle in needles.items():
                    if needle in data:
                        hits[name].append(path)
    return hits


def check(spec: dict) -> tuple[list[str], bool]:
    """(report lines, all ok)."""
    lines: list[str] = []
    needles: dict[str, bytes] = {}
    allowed: dict[str, list[str]] = {}
    for entry in spec["secrets"]:
        try:
            values = read_secret(entry["source"], entry["kind"])
        except Exception as exc:  # noqa: BLE001 - any failure to read is "blind"
            lines.append(f"BLIND {entry['name']}: cannot read {entry['source']} ({type(exc).__name__})")
            continue
        if not values:
            lines.append(f"BLIND {entry['name']}: {entry['source']} holds no secrets")
        for suffix, value in values.items():
            name = entry["name"] + suffix
            if not value or len(value) < MIN_LEN:
                lines.append(f"BLIND {name}: empty or shorter than {MIN_LEN} in {entry['source']}")
                continue
            needles[name] = value.encode()
            allowed[name] = list(entry["allowed"])
    hits = scan(spec["roots"], spec.get("prune", []), int(spec.get("max_bytes", 2_000_000)), needles)
    for name in sorted(hits):
        outside = sorted(p for p in hits[name] if not any(fnmatch.fnmatch(p, g) for g in allowed[name]))
        if outside:
            lines.append(f"OUTSIDE {name}: {', '.join(outside)}")
        elif not hits[name]:
            lines.append(f"BLIND {name}: not found even in its own source (search roots wrong?)")
        else:
            lines.append(f"OK {name}")
    return lines, not any(ln.startswith(("OUTSIDE", "BLIND")) for ln in lines)


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: lamware-secret-placement.py <spec.json>", file=sys.stderr)
        return 2
    lines, ok = check(json.loads(Path(argv[0]).read_text(encoding="utf-8")))
    print("\n".join(lines))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
