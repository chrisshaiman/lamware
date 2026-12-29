// Copyright 2026 Christopher Shaiman
// SPDX-License-Identifier: Apache-2.0
//
// Makes MongoDB's accounts match the vault, run by roles/mongodb with mongosh.
// Idempotent, and safe either side of turning authentication on:
//   - before: the server has no users and no auth, so anything may create them;
//   - after: it logs in as the administrator first.
// Passwords arrive in the environment, never on a command line (which /proc shows
// to every account). Prints one line per account: "created", "updated" or "ok",
// and "FATAL ..." (exit 1) when the administrator exists with another password and
// auth is on, which this script cannot repair without that password.
const env = process.env;
const admin = db.getSiblingDB("admin");

function canLogin(dbName, user, pwd) {
  try {
    const m = new Mongo(env.MDB_URI || "mongodb://127.0.0.1:27017/?directConnection=true");
    return m.getDB(dbName).auth(user, pwd).ok === 1;
  } catch (e) {
    return false;
  }
}

function authOn() {
  try {
    const r = db.getSiblingDB("admin").runCommand({ listDatabases: 1, nameOnly: true });
    return r.ok !== 1;
  } catch (e) {
    return true;
  }
}

const adminOk = canLogin("admin", env.MDB_ADMIN_USER, env.MDB_ADMIN_PW);
if (adminOk) {
  admin.auth(env.MDB_ADMIN_USER, env.MDB_ADMIN_PW);
} else if (authOn()) {
  print("FATAL admin: authentication is on and the vault password does not log in");
  quit(1);
}

function ensure(dbName, user, pwd, roles) {
  const d = db.getSiblingDB(dbName);
  const want = roles.map((r) => ({ role: r.role, db: r.db })).sort((a, b) => (a.role + a.db).localeCompare(b.role + b.db));
  const have = d.getUser(user);
  if (!have) {
    d.createUser({ user: user, pwd: pwd, roles: want, mechanisms: ["SCRAM-SHA-256"] });
    print("created " + dbName + "." + user);
    return;
  }
  const cur = have.roles.map((r) => ({ role: r.role, db: r.db })).sort((a, b) => (a.role + a.db).localeCompare(b.role + b.db));
  const changes = {};
  if (JSON.stringify(cur) !== JSON.stringify(want)) changes.roles = want;
  if (!canLogin(dbName, user, pwd)) changes.pwd = pwd;
  if (Object.keys(changes).length) {
    d.updateUser(user, changes);
    print("updated " + dbName + "." + user + " (" + Object.keys(changes).join(",") + ")");
  } else {
    print("ok " + dbName + "." + user);
  }
}

ensure("admin", env.MDB_ADMIN_USER, env.MDB_ADMIN_PW, [{ role: "root", db: "admin" }]);
if (!adminOk) admin.auth(env.MDB_ADMIN_USER, env.MDB_ADMIN_PW);
const capeRoles = env.MDB_CAPE_ROLES.split(",").map((r) => ({ role: r, db: env.MDB_CAPE_DB }));
ensure(env.MDB_CAPE_DB, env.MDB_CAPE_USER, env.MDB_CAPE_PW, capeRoles);
