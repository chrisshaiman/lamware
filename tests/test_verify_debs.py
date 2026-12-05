# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""verify-debs checks fetched .debs against SIGNED repository metadata, as root.

The REAL script runs against a repository built here on disk (file:// URLs): a
throwaway GPG key signs InRelease, InRelease carries the Packages index's SHA-256,
the index carries each .deb's. Each way a package or its metadata can be wrong
must refuse; a co-signature from a key the host lacks must not (Debian's InRelease
is signed by several keys and apt accepts one good one).
"""
import gzip
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "ansible/roles/build-fetch/files/verify_debs.py"
pytestmark = pytest.mark.skipif(not (shutil.which("gpg") and shutil.which("gpgv")), reason="needs gpg/gpgv")


def _gpg(home, *args, inp=None):
    return subprocess.run(["gpg", "--batch", "--homedir", str(home), *args], input=inp,
                          capture_output=True, check=True)


def _key(tmp, name):
    home = tmp / f"gnupg-{name}"
    home.mkdir(mode=0o700)
    _gpg(home, "--passphrase", "", "--quick-gen-key", f"{name} <{name}@example.invalid>", "ed25519", "sign", "never")
    pub = tmp / f"{name}.gpg"
    pub.write_bytes(_gpg(home, "--export", f"{name}@example.invalid").stdout)
    return home, pub


def _repo(tmp, debs, *, signers, tamper_index=False, flat=False, index_name="Packages.gz"):
    """A repo at tmp/repo serving debs {filename: bytes}; returns its deb line URI."""
    repo = tmp / "repo"
    base = repo if flat else repo / "dists/noble"
    idx_dir = base if flat else base / "main/binary-amd64"
    idx_dir.mkdir(parents=True)
    stanzas = []
    for fname, data in debs.items():
        pkg, ver, arch = fname[:-4].split("_")
        stanzas.append(f"Package: {pkg}\nVersion: {ver.replace('%3a', ':')}\nArchitecture: {arch}\n"
                       f"Filename: pool/{pkg}/{pkg}_{ver.split('%3a')[-1]}_{arch}.deb\n"
                       f"SHA256: {hashlib.sha256(data).hexdigest()}\n")
    raw = "\n".join(stanzas).encode()
    blob = gzip.compress(raw) if index_name.endswith(".gz") else raw
    (idx_dir / index_name).write_bytes(blob)
    listed = blob if not tamper_index else gzip.compress(raw + b"\nPackage: x\n")
    rel_path = index_name if flat else f"main/binary-amd64/{index_name}"
    release = (f"Suite: noble\nSHA256:\n {hashlib.sha256(listed).hexdigest()} {len(listed)} {rel_path}\n")
    (base / "InRelease").write_bytes(_gpg(signers[0], "--clearsign", inp=release.encode()).stdout)
    return f"file://{repo}/"


def _run(tmp, debs_on_disk, uri, keyring, *, flat=False):
    d = tmp / "debs"
    d.mkdir(exist_ok=True)
    for fname, data in debs_on_disk.items():
        (d / fname).write_bytes(data)
    src = tmp / "sources.list"
    suite = "/" if flat else "noble main"
    src.write_text(f"deb [signed-by=/usr/share/keyrings/test.gpg] {uri} {suite}\n")
    man = tmp / "manifest"
    keys = json.dumps({"/usr/share/keyrings/test.gpg": str(keyring)})
    p = subprocess.run([sys.executable, "-I", str(SCRIPT), "--sources", str(src), "--debs", str(d),
                        "--keys", keys, "--manifest", str(man)], capture_output=True, text=True, timeout=120,
                       env={**os.environ, "PATH": "/usr/bin:/bin"})
    return p, man


DEBS = {"curl_8.5.0-2_amd64.deb": b"real curl", "libfoo_1%3a2.0-1_amd64.deb": b"real libfoo"}


def test_packages_that_match_the_signed_index_pass(tmp_path):
    home, pub = _key(tmp_path, "archive")
    uri = _repo(tmp_path, DEBS, signers=[home])
    p, man = _run(tmp_path, DEBS, uri, pub)
    assert p.returncode == 0, p.stderr
    assert "2 package(s) match" in p.stdout
    assert sorted(ln.split()[1] for ln in man.read_text().split("\n") if ln) == sorted(DEBS)


def test_a_swapped_deb_is_refused(tmp_path):
    home, pub = _key(tmp_path, "archive")
    uri = _repo(tmp_path, DEBS, signers=[home])
    p, man = _run(tmp_path, {**DEBS, "curl_8.5.0-2_amd64.deb": b"evil curl"}, uri, pub)
    assert p.returncode == 1 and "curl_8.5.0-2_amd64.deb: sha256" in p.stderr
    assert not man.exists()


def test_a_deb_in_no_index_is_refused(tmp_path):
    home, pub = _key(tmp_path, "archive")
    uri = _repo(tmp_path, DEBS, signers=[home])
    p, _ = _run(tmp_path, {**DEBS, "extra_1.0_amd64.deb": b"x"}, uri, pub)
    assert p.returncode == 1 and "extra_1.0_amd64.deb: in no signed index" in p.stderr


def test_an_inrelease_signed_by_another_key_is_refused(tmp_path):
    home, _ = _key(tmp_path, "attacker")
    _, trusted = _key(tmp_path, "archive")
    uri = _repo(tmp_path, DEBS, signers=[home])
    p, _ = _run(tmp_path, DEBS, uri, trusted)
    assert p.returncode == 2 and "InRelease" in p.stderr and ("rejected" in p.stderr or "no good signature" in p.stderr)


def test_an_index_that_does_not_match_inrelease_is_refused(tmp_path):
    home, pub = _key(tmp_path, "archive")
    uri = _repo(tmp_path, DEBS, signers=[home], tamper_index=True)
    p, _ = _run(tmp_path, DEBS, uri, pub)
    assert p.returncode == 2 and "sha256" in p.stderr and "InRelease" in p.stderr


def test_a_flat_repository_is_verified(tmp_path):
    home, pub = _key(tmp_path, "zeek")
    uri = _repo(tmp_path, DEBS, signers=[home], flat=True, index_name="Packages")
    p, _ = _run(tmp_path, DEBS, uri, pub, flat=True)
    assert p.returncode == 0, p.stderr


def test_one_good_signature_is_enough_when_a_co_signer_is_unknown(tmp_path):
    """Debian's InRelease: signed by several keys; the host may hold only one."""
    good, pub = _key(tmp_path, "archive")
    other, _ = _key(tmp_path, "other")
    uri = _repo(tmp_path, DEBS, signers=[good])
    inrel = tmp_path / "repo/dists/noble/InRelease"
    # Add the second signature: re-sign the text with both keys in one clearsign.
    body = _gpg(good, "--decrypt", inp=inrel.read_bytes()).stdout
    both = tmp_path / "gnupg-both"
    both.mkdir(mode=0o700)
    for h, who in ((good, "archive"), (other, "other")):
        _gpg(both, "--import", inp=_gpg(h, "--export-secret-keys", f"{who}@example.invalid").stdout)
    inrel.write_bytes(_gpg(both, "--clearsign", "-u", "archive@example.invalid", "-u", "other@example.invalid",
                           inp=body).stdout)
    p, _ = _run(tmp_path, DEBS, uri, pub)
    assert p.returncode == 0, p.stderr


# --- the role wires it in --------------------------------------------------------------

def _yaml(p):
    import yaml
    return yaml.safe_load((Path(__file__).resolve().parents[1] / p).read_text())


def test_root_verifies_after_the_copy_and_before_the_build():
    tasks = _yaml("ansible/roles/build-fetch/tasks/image_build.yml")
    names = [t.get("name", "") for t in tasks]
    copy = next(i for i, n in enumerate(names) if "copy the fetched inputs into the build context" in n)
    verify = next(i for i, n in enumerate(names) if "verify each package set against its signed repository" in n)
    build = next(i for i, n in enumerate(names) if "hash the build context" in n)
    assert copy < verify < build
    assert tasks[verify]["ansible.builtin.include_tasks"] == "image_debs_verify.yml"


def test_the_keys_map_sends_in_keys_paths_to_the_host_files():
    import re as _re

    import jinja2
    task = next(t for t in _yaml("ansible/roles/build-fetch/tasks/image_debs_verify.yml")[2]["block"]
                if "argv" in t.get("ansible.builtin.command", {}))
    argv = task["ansible.builtin.command"]["argv"]
    expr = argv[argv.index("--keys") + 1]
    env = jinja2.Environment()  # noqa: S701 - not HTML
    env.filters.update(basename=os.path.basename, regex_replace=lambda v, a, b: _re.sub(a, b, v),
                       combine=lambda a, b: {**a, **b}, to_json=json.dumps, zip=lambda a, b: list(zip(a, b)))
    defaults = _yaml("ansible/roles/build-fetch/defaults/main.yml")
    out = json.loads(env.from_string(expr).render(
        build_fetch_verify_keyrings=defaults["build_fetch_verify_keyrings"],
        hb_set={"signing_keys": ["/opt/pcap-analysis/build/zeek-repo-key.asc"]}))
    assert out["/in/keys/zeek-repo-key.asc"] == "/opt/pcap-analysis/build/zeek-repo-key.asc"
    assert out["/usr/share/keyrings/debian-archive-keyring.pgp"] == "/usr/share/keyrings/debian-archive-keyring.gpg"
    assert all(not v.startswith("/var/lib/lamware-fetch") for v in out.values()), "a key the fetch user owns"


def test_a_source_with_another_url_scheme_is_refused(tmp_path):
    home, pub = _key(tmp_path, "archive")
    _repo(tmp_path, DEBS, signers=[home])
    p, _ = _run(tmp_path, DEBS, "ftp://example.invalid/repo/", pub)
    assert p.returncode == 2 and "scheme 'ftp' not allowed" in p.stderr


def test_a_cached_index_is_reused_only_while_it_still_matches(tmp_path):
    """The cache saves downloads but is never trusted: a tampered cached index is
    re-fetched, and the fresh, verified copy decides."""
    home, pub = _key(tmp_path, "archive")
    uri = _repo(tmp_path, DEBS, signers=[home])
    cache = tmp_path / "cache"
    cache.mkdir()
    d = tmp_path / "debs"
    d.mkdir()
    for f, b in DEBS.items():
        (d / f).write_bytes(b)
    src = tmp_path / "sources.list"
    src.write_text(f"deb [signed-by=/usr/share/keyrings/test.gpg] {uri} noble main\n")
    args = [sys.executable, "-I", str(SCRIPT), "--sources", str(src), "--debs", str(d),
            "--keys", json.dumps({"/usr/share/keyrings/test.gpg": str(pub)}),
            "--manifest", str(tmp_path / "m"), "--cache-dir", str(cache)]
    assert subprocess.run(args, capture_output=True, timeout=120).returncode == 0
    (entry,) = list(cache.iterdir())
    entry.write_bytes(b"tampered index")                      # poison the cache
    p = subprocess.run(args, capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr                         # re-fetched, still verified
    assert entry.read_bytes() != b"tampered index"


def test_an_index_that_is_not_needed_is_not_fetched(tmp_path):
    """Every package matches in main, so universe's index (listed in InRelease but
    missing on the server, as a 503 would leave it) is never downloaded."""
    home, pub = _key(tmp_path, "archive")
    uri = _repo(tmp_path, DEBS, signers=[home])
    inrel = tmp_path / "repo/dists/noble/InRelease"
    body = _gpg(home, "--decrypt", inp=inrel.read_bytes()).stdout.decode()
    body += " " + "0" * 64 + " 123 universe/binary-amd64/Packages.gz\n"
    inrel.write_bytes(_gpg(home, "--clearsign", inp=body.encode()).stdout)
    d = tmp_path / "debs"
    d.mkdir()
    for f, b in DEBS.items():
        (d / f).write_bytes(b)
    src = tmp_path / "sources.list"
    src.write_text(f"deb [signed-by=/usr/share/keyrings/test.gpg] {uri} noble main universe\n")
    args = [sys.executable, "-I", str(SCRIPT), "--sources", str(src), "--debs", str(d),
            "--keys", json.dumps({"/usr/share/keyrings/test.gpg": str(pub)}), "--manifest", str(tmp_path / "m")]
    p = subprocess.run(args, capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr
    # ...but a package only the unreachable index could vouch for fails the check.
    (d / "extra_1.0_amd64.deb").write_bytes(b"x")
    p = subprocess.run(args, capture_output=True, text=True, timeout=120)
    assert p.returncode == 2 and "still unverified" in p.stderr


def test_a_signature_from_an_expired_key_is_refused(tmp_path):
    """gpgv reports VALIDSIG for an expired key's signature too; apt refuses it
    (EXPKEYSIG), and so must this. The first draft accepted one: the Zeek
    repository's key had expired on 2026-12-02."""
    home = tmp_path / "gnupg-old"
    home.mkdir(mode=0o700)
    past = ["--faked-system-time", "20200101T000000"]
    _gpg(home, *past, "--passphrase", "", "--quick-gen-key", "old <old@example.invalid>", "ed25519", "sign", "1d")
    pub = tmp_path / "old.gpg"
    pub.write_bytes(_gpg(home, "--export", "old@example.invalid").stdout)
    builder, _ = _key(tmp_path, "builder")              # builds the repo files
    uri = _repo(tmp_path, DEBS, signers=[builder])
    inrel = tmp_path / "repo/dists/noble/InRelease"
    body = _gpg(builder, "--decrypt", inp=inrel.read_bytes()).stdout
    inrel.write_bytes(_gpg(home, *past, "--clearsign", inp=body).stdout)   # signed while it was valid
    p, _ = _run(tmp_path, DEBS, uri, pub)
    assert p.returncode == 2 and "currently valid key" in p.stderr, p.stderr
