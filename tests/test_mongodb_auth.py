# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""MongoDB requires a login, and the role can never lock CAPE out turning it on.

Structural, because CI has no mongod: the behaviour was exercised on the host
against a throwaway mongod (2026-12-27): first run creates both accounts, reruns
change nothing with or without --auth, a rotated password is updated, a wrong
administrator password is FATAL, an anonymous client is refused, and CAPE's
account reads its own database and nothing else. The role re-checks the last two
on every deploy against the real server. What these tests hold is the order and
the secrecy those results depend on: accounts before --auth, passwords never on
a command line, and CAPE given the login it needs.
"""
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
MONGO = ROOT / "ansible/roles/mongodb"
TASKS = yaml.safe_load((MONGO / "tasks/main.yml").read_text())
NAMES = [t.get("name", "") for t in TASKS]


def _task(name):
    return TASKS[NAMES.index(name)]


def test_accounts_exist_before_authentication_is_required_and_it_is_then_checked():
    accounts = NAMES.index("Make MongoDB's accounts match the vault")
    auth = NAMES.index("Require authentication (mongod --auth)")
    flush = NAMES.index("Flush handlers so authentication is on before it is checked")
    anon = NAMES.index("Fail if MongoDB answers without a login")
    cape = NAMES.index("CAPE's account logs in to its own database, and to nothing else")
    assert accounts < auth < flush < anon < cape
    unit = _task("Require authentication (mongod --auth)")["ansible.builtin.copy"]["content"]
    start = [ln for ln in unit.splitlines() if ln.startswith("ExecStart=/")]
    assert len(start) == 1 and " --auth" in start[0] and "--bind_ip 127.0.0.1" in start[0]
    assert "ExecStart=\n" in unit, "the drop-in must clear CAPE's ExecStart, or systemd refuses two"


def test_passwords_travel_in_the_environment_and_their_tasks_are_no_log():
    for name in ("Make MongoDB's accounts match the vault",
                 "CAPE's account logs in to its own database, and to nothing else",
                 "Write mongodump's login (root only, removed after)"):
        t = next(t for t in TASKS + [b for t in TASKS for b in t.get("block", [])] if t.get("name") == name)
        assert t.get("no_log") is True, name
        argv = " ".join(map(str, t.get("ansible.builtin.command", {}).get("argv", [])))
        assert "password" not in argv.replace("process.env", ""), name
    js = (MONGO / "files/lamware-mongodb-users.js").read_text()
    assert "process.env" in js and "MDB_ADMIN_PW" in js


def test_cape_is_given_the_login_and_its_account_only_its_own_database():
    cape = yaml.safe_load((ROOT / "ansible/roles/cape/tasks/main.yml").read_text())
    t = next(t for t in cape if t.get("name") == "Give CAPE its MongoDB login in reporting.conf")
    assert t["no_log"] is True and t["community.general.ini_file"]["mode"] == "0600"
    assert {i["option"] for i in t["loop"]} == {"username", "password", "authsource"}
    d = yaml.safe_load((MONGO / "defaults/main.yml").read_text())
    assert d["mongodb_cape_db"] == "cuckoo" and set(d["mongodb_cape_roles"]) == {"readWrite", "dbAdmin"}
    js = (MONGO / "files/lamware-mongodb-users.js").read_text()
    assert 'ensure(env.MDB_CAPE_DB, env.MDB_CAPE_USER' in js and "role: r, db: env.MDB_CAPE_DB" in js


def test_check43_holds_capes_mongodb_password_to_one_file():
    st = yaml.safe_load((ROOT / "ansible/roles/security-test/defaults/main.yml").read_text())
    sp = next(s for s in st["security_test_secret_placement"]["secrets"] if s["name"] == "cape.mongodb_password")
    assert sp["allowed"] == ["/opt/CAPEv2/conf/reporting.conf"]
