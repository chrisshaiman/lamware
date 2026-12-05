#!/usr/bin/python3 -I
# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""verify-debs: check fetched .deb files against the repository's SIGNED metadata, as root.

    verify-debs --sources FILE --debs DIR --keys JSON --manifest OUT

lamware-fetch resolves and downloads each Debian package set in a container of
its own, from an image in its own store, and apt checks the signatures in there.
Neither the files it leaves behind nor that check can be trusted by root: the
fetch user can swap a .deb afterwards, or alter the image whose apt "verified" it.
So root, on the host, before the build:

1. fetches each source line's InRelease and verifies it with gpgv against the
   HOST's copy of the key the line names in signed-by= (--keys maps each signed-by
   path to a host keyring). Accepted as apt accepts it: at least one good
   signature from that keyring, and no bad one. Debian's InRelease carries
   several signatures and the host may lack some of the keys, so gpgv's plain
   exit status (which fails on any unchecked signature) is not used;
2. fetches the Packages indexes the verified InRelease lists and checks each
   one's SHA-256 against it;
3. requires every .deb in --debs to match an index entry by apt's file name and
   by SHA-256. A file no index vouches for is a failure, not a skip.

On success writes "<sha256>  <file>" per .deb to --manifest (root keeps it, and
later deploys compare against it instead of refetching the indexes). Exit 0 when
every package verified, 1 when any did not, 2 on a usage or download error.
Standard library plus the gpg/gpgv binaries; https/http/file URLs.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import http.client
import json
import lzma
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ARCHES = ("amd64", "all")
SIGNED_BY = re.compile(r"signed-by=(\S+)")


class Failure(Exception):
    pass


def parse_source(line: str) -> dict:
    """`deb [opts] URI SUITE [COMPONENT...]` -> {uri, suite, components, signed_by}."""
    line = line.strip()
    if not line.startswith("deb "):
        raise Failure(f"not a deb line: {line!r}")
    rest = line[4:].strip()
    opts = ""
    if rest.startswith("["):
        opts, rest = rest[1:].split("]", 1)
    parts = rest.split()
    if len(parts) < 2:
        raise Failure(f"no suite in: {line!r}")
    m = SIGNED_BY.search(opts)
    if not m:
        raise Failure(f"no signed-by= (every set names its key): {line!r}")
    return {"uri": parts[0].rstrip("/") + "/", "suite": parts[1], "components": parts[2:],
            "signed_by": m.group(1)}


# http/https for the repositories; file for the tests' on-disk repository.
ALLOWED_SCHEMES = ("http", "https", "file")
# snapshot.ubuntu.com answered 503 to about a third of requests on 2026-12-04, and one
# index five times running; retries stop at ~6 minutes per file.
RETRY_WAITS = (5, 10, 20, 40, 60, 90, 120)


def fetch(url: str) -> bytes:
    """GET with retries on server errors and broken transfers, as apt retries.
    A 4xx, or the last failure, raises Failure: the caller exits 2, never 0."""
    scheme = urllib.parse.urlsplit(url).scheme
    if scheme not in ALLOWED_SCHEMES:
        raise Failure(f"{url}: scheme {scheme!r} not allowed ({', '.join(ALLOWED_SCHEMES)})")
    req = urllib.request.Request(url, headers={"User-Agent": "lamware-verify-debs"})
    last = ""
    for wait in (*RETRY_WAITS, None):
        try:
            # The scheme is checked above against ALLOWED_SCHEMES.
            with urllib.request.urlopen(req, timeout=300) as r:  # nosec B310  # noqa: S310
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code < 500:
                raise Failure(f"{url}: HTTP {e.code}") from e
            last = f"HTTP {e.code}"
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, ConnectionError) as e:
            if scheme == "file":   # a local file that is not there will not appear on retry
                raise Failure(f"{url}: {e}") from e
            last = f"{type(e).__name__}: {e}"
        if wait is None:
            break
        time.sleep(wait)
    raise Failure(f"{url}: {last} after {len(RETRY_WAITS) + 1} attempts")


def keyring_for(signed_by: str, keys: dict[str, str], work: Path) -> Path:
    host = keys.get(signed_by)
    if not host:
        raise Failure(f"no host keyring for signed-by={signed_by} (have: {sorted(keys)})")
    p = Path(host)
    data = p.read_bytes()
    if data.lstrip().startswith(b"-----BEGIN PGP"):          # armored: gpgv needs binary
        out = work / (p.name + ".gpg")
        subprocess.run(["gpg", "--batch", "--yes", "--dearmor", "-o", str(out), str(p)],
                       check=True, capture_output=True, env={"GNUPGHOME": str(work / "gnupg"), "PATH": "/usr/bin:/bin"})
        return out
    return p


def verify_inrelease(data: bytes, keyring: Path, work: Path) -> str:
    """The signed text of an InRelease, if apt would accept it. Raises otherwise."""
    src = work / "InRelease"
    src.write_bytes(data)
    out = work / "InRelease.txt"
    out.unlink(missing_ok=True)
    r = subprocess.run(["gpgv", "--status-fd", "1", "--keyring", str(keyring), "--output", str(out), str(src)],
                       capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"})
    status = [ln.split()[1:] for ln in r.stdout.splitlines() if ln.startswith("[GNUPG:] ")]
    kinds = {s[0] for s in status if s}
    # A bad signature always fails. Acceptance needs a GOODSIG: gpgv emits it only for
    # a key that is valid now. VALIDSIG alone also comes with an EXPIRED or REVOKED
    # key (EXPKEYSIG / REVKEYSIG), which apt refuses: the first draft of this check
    # accepted the Zeek repository's expired key (2026-12-04). An unchecked
    # co-signature (ERRSIG: a key the host lacks) is fine beside a good one.
    if "BADSIG" in kinds:
        raise Failure(f"InRelease signature rejected: {sorted(kinds)}")
    if "GOODSIG" not in kinds or not out.exists():
        raise Failure(f"InRelease has no good signature from a currently valid key ({sorted(kinds)})")
    return out.read_text(errors="replace")


def sha256_entries(release: str) -> dict[str, tuple[str, int]]:
    """path -> (sha256, size) from an InRelease's SHA256: section."""
    out, on = {}, False
    for ln in release.splitlines():
        if ln.startswith("SHA256:"):
            on = True
            continue
        if on and ln.startswith(" "):
            h, size, path = ln.split()
            out[path] = (h, int(size))
        elif on:
            on = False
    if not out:
        raise Failure("InRelease lists no SHA256 entries")
    return out


def packages_paths(src: dict, entries: dict) -> list[str]:
    """The Packages index for each component and arch, best compression present."""
    if src["suite"] == "/":
        prefixes = [""]
    else:
        prefixes = [f"{c}/binary-{a}/" for c in src["components"] for a in ARCHES]
    out = []
    for pre in prefixes:
        for name in ("Packages.xz", "Packages.gz", "Packages"):
            if pre + name in entries:
                out.append(pre + name)
                break
    if not out:
        raise Failure(f"no Packages index for {src['components'] or 'flat repo'} in {src['uri']}")
    return out


def parse_packages(text: str) -> dict[str, str]:
    """apt's .deb file name -> sha256, from a Packages index."""
    out = {}
    for stanza in text.split("\n\n"):
        f = {}
        for ln in stanza.splitlines():
            if ":" in ln and not ln.startswith(" "):
                k, v = ln.split(":", 1)
                f[k] = v.strip()
        if "SHA256" in f and "Package" in f:
            out[os.path.basename(f.get("Filename", ""))] = f["SHA256"]
            if "Version" in f and "Architecture" in f:   # apt-get's name: epoch ':' as %3a
                out[f"{f['Package']}_{f['Version'].replace(':', '%3a')}_{f['Architecture']}.deb"] = f["SHA256"]
    return out


def index_bytes(url: str, want: str, size: int, cache_dir: Path | None) -> bytes:
    """A Packages index whose SHA-256 is what the VERIFIED InRelease lists. Reused
    from cache_dir (named by that hash) only when its bytes still hash to it, so the
    cache saves downloads without being trusted: the hash is always re-checked."""
    cached = cache_dir / want if cache_dir else None
    if cached and cached.is_file() and not cached.is_symlink():
        raw = cached.read_bytes()
        if hashlib.sha256(raw).hexdigest() == want and len(raw) == size:
            return raw
    raw = fetch(url)
    got = hashlib.sha256(raw).hexdigest()
    if got != want or len(raw) != size:
        raise Failure(f"{url}: sha256 {got} != InRelease {want}")
    if cached:
        tmp = cached.with_suffix(".tmp")
        tmp.write_bytes(raw)
        tmp.replace(cached)
    return raw


def indexes(src: dict, keys: dict, work: Path, cache_dir: Path | None):
    """Yield the parsed Packages indexes of one source line, in its component order
    (main first), each checked against the line's verified InRelease. A generator,
    so the caller stops downloading once every package has matched."""
    base = src["uri"] if src["suite"] == "/" else f"{src['uri']}dists/{src['suite']}/"
    release = verify_inrelease(fetch(base + "InRelease"), keyring_for(src["signed_by"], keys, work), work)
    entries = sha256_entries(release)
    for path in packages_paths(src, entries):
        want, size = entries[path]
        raw = index_bytes(base + path, want, size, cache_dir)
        text = lzma.decompress(raw) if path.endswith(".xz") else gzip.decompress(raw) if path.endswith(".gz") else raw
        yield parse_packages(text.decode("utf-8", errors="replace"))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--sources", required=True, help="apt sources, one deb line each")
    ap.add_argument("--debs", required=True, help="directory of fetched .deb files")
    ap.add_argument("--keys", required=True, help='JSON {"<signed-by path>": "<host keyring>"}')
    ap.add_argument("--manifest", required=True, help="where to write the verified sha256s")
    ap.add_argument("--cache-dir", default=None,
                    help="root-owned dir of Packages indexes named by sha256 (re-checked on use)")
    a = ap.parse_args()
    try:
        keys = json.loads(a.keys)
        sources = [parse_source(ln) for ln in Path(a.sources).read_text().splitlines() if ln.strip()]
        debs = sorted(p for p in Path(a.debs).iterdir() if p.name.endswith(".deb"))
        if not debs:
            raise Failure(f"no .deb files in {a.debs}")
    except (Failure, OSError, ValueError) as e:
        print(f"verify-debs: {e}", file=sys.stderr)
        return 2
    bad, have = [], {}
    for p in debs:
        if p.is_symlink() or not p.is_file():
            bad.append(f"{p.name}: not a regular file")
        else:
            have[p.name] = hashlib.sha256(p.read_bytes()).hexdigest()
    # Walk the signed indexes only until every package has a verdict. A name an
    # index lists with ANOTHER hash is a mismatch now; one no index lists stays
    # pending until the indexes run out.
    pending, matched, wrong = dict(have), {}, {}
    try:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "gnupg").mkdir(mode=0o700)
            cache_dir = Path(a.cache_dir) if a.cache_dir else None
            for src in sources:
                if not pending:
                    break
                for names in indexes(src, keys, work, cache_dir):
                    for name in list(pending):
                        if name in names:
                            if names[name] == pending[name]:
                                matched[name] = pending.pop(name)
                            else:
                                wrong.setdefault(name, names[name])
                    if not pending:
                        break
    except (Failure, OSError, ValueError, subprocess.CalledProcessError) as e:
        print(f"verify-debs: {e} ({len(pending)} package(s) still unverified)", file=sys.stderr)
        return 2
    for name in sorted(pending):
        if name in wrong:
            bad.append(f"{name}: sha256 {have[name]} != index {wrong[name]}")
        else:
            bad.append(f"{name}: in no signed index")
    lines = [f"{matched[n]}  {n}" for n in sorted(matched)]
    if bad:
        print("verify-debs: REFUSED\n  " + "\n  ".join(bad), file=sys.stderr)
        return 1
    Path(a.manifest).write_text("\n".join(lines) + "\n")
    print(f"verify-debs: {len(lines)} package(s) match the signed indexes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
