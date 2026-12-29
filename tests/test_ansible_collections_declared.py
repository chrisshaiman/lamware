# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""A deploy died on a collection nobody had declared.

    [ERROR]: couldn't resolve module/action 'community.crypto.openssh_keypair'
    Origin: ~/.ansible/roles/konstruktoid.hardening/tasks/sshconfig.yml:143

`community.crypto` is a transitive dependency of the pinned hardening role. The
role does not declare its own collection requirements, and neither did we, so
nothing installed it. It went unnoticed because `ansible` (the bundle) ships that
collection while `ansible-core` does not — the original workstation satisfied it
by accident, and a second machine running core 2.21.2 did not.

The general test below parses every FQCN out of the ansible tree and requires its
collection to be declared, so a new module in our own code cannot reintroduce
this. The role's transitive dependency gets a named test, because that one is not
discoverable from our source at all.
"""
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
REQ = yaml.safe_load((ROOT / "ansible" / "requirements.yml").read_text(encoding="utf-8"))


def _fqcn(entry: dict) -> str:
    """`https://github.com/ansible-collections/community.general.git` -> community.general"""
    return entry["name"].rsplit("/", 1)[-1].removesuffix(".git")


DECLARED = {_fqcn(c) for c in REQ.get("collections", [])}
COMMIT = re.compile(r"[0-9a-f]{40}")

# Shipped inside ansible-core; never needs declaring.
BUILTIN = {"ansible.builtin", "ansible.legacy"}

# Not after "/" or ".": "/etc/containers/containers.conf.d" is a path, not the
# collection "containers.conf".
FQCN = re.compile(r"(?<![/.\w])((?:community|ansible|containers|kubernetes)\.[a-z_]+)\.[a-z_]+\b")


def _collections_used_in_repo() -> set[str]:
    used = set()
    for path in (ROOT / "ansible").rglob("*"):
        if path.suffix not in {".yml", ".yaml", ".j2"} or not path.is_file():
            continue
        # roles/ vendored under packer/ are a stale copy and not what deploys
        if "konstruktoid.hardening" in str(path):
            continue
        used |= set(FQCN.findall(path.read_text(encoding="utf-8", errors="ignore")))
    return used - BUILTIN


def test_every_collection_the_repo_uses_is_declared():
    missing = _collections_used_in_repo() - DECLARED
    assert not missing, f"used but not in ansible/requirements.yml: {sorted(missing)}"


def test_the_scan_actually_finds_collections():
    """A regex that matched nothing would make the test above pass forever."""
    used = _collections_used_in_repo()
    assert len(used) >= 4, f"only found {used} — the FQCN scan is not working"
    assert "community.general" in used


def test_the_hardening_roles_transitive_dependency_is_declared():
    """Not discoverable from our source: no file in this repo mentions
    community.crypto except requirements.yml itself. It is required by
    konstruktoid.hardening/tasks/sshconfig.yml, which we do not vendor."""
    assert "community.crypto" in DECLARED, (
        "konstruktoid.hardening calls community.crypto.openssh_keypair; "
        "ansible-core does not ship it and the role does not declare it")


@pytest.mark.parametrize("name", sorted(DECLARED))
def test_every_declared_collection_is_a_github_commit(name):
    """They run as root on the host. A version range took whatever was newest, a tag
    can be moved, and Galaxy itself was taken offline for a security incident on
    2026-12-26. A full commit id names the content."""
    entry = next(c for c in REQ["collections"] if _fqcn(c) == name)
    assert entry.get("type") == "git", f"{name} would come from galaxy.ansible.com"
    assert entry["name"].startswith("https://github.com/ansible-collections/"), entry["name"]
    assert COMMIT.fullmatch(str(entry.get("version"))), f"{name} is not pinned to a commit"


def test_nothing_installs_ansible_content_any_other_way():
    """Every install goes through requirements.yml, with the Galaxy server disabled."""
    text = "\n".join((ROOT / f).read_text() for f in ("Makefile", ".github/workflows/ci.yml"))
    joined = text.replace("\\\n", " ")
    runs = [ln.strip() for ln in joined.splitlines()
            if re.search(r"ansible-galaxy\s+(role |collection )?install", ln)
            and not ln.lstrip().startswith("#")]
    assert len(runs) >= 3, runs
    for ln in runs:
        assert "ANSIBLE_GALAXY_SERVER=https://galaxy.invalid" in ln and "requirements.yml" in ln, ln
        assert "collection install" not in ln or "--no-deps" in ln, ln
    lint = yaml.safe_load((ROOT / ".ansible-lint").read_text())
    assert lint["offline"] is True, "ansible-lint would install requirements from Galaxy itself"


def test_the_pinned_role_is_version_locked():
    """The transitive dependency set is a property of the role VERSION. If the
    role floats, requirements.yml can silently become incomplete again."""
    roles = REQ.get("roles", [])
    assert roles, "no roles declared"
    for r in roles:
        assert r["src"].startswith("https://github.com/"), r
        assert COMMIT.fullmatch(str(r.get("version"))), f"{r['name']} is not pinned to a commit"


@pytest.mark.parametrize("text, found", [
    ("  containers.podman.podman_container:\n", {"containers.podman"}),
    ("- community.general.ini_file:", {"community.general"}),
    ("    path: /etc/containers/containers.conf.d\n", set()),
    ("    dest: /etc/containers/containers.conf.d/10-x.conf\n", set()),
])
def test_the_fqcn_scan_reads_modules_not_paths(text, found):
    assert set(FQCN.findall(text)) == found
