#!/usr/bin/env bash
# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
#
# make preflight: the checks CI runs, run locally in parallel before a push.
#
#   scripts/preflight.sh [--base <ref>]
#
# ruff, the four pytest suites, and ansible-lint on a clean `git archive` of HEAD
# (what CI lints: an export, not the working tree), plus the frontend's lint and
# tests when frontend/ changed since <base> (default: origin/main). Each runs in
# the background with its own log; the slowest one sets the wall time (~2 min,
# against ~4-6 min run one after another). Exit 0 only when every check passed.
#
# Why it exists: the rules "run the whole suite before pushing" and "lint like CI"
# lived in memory, and on 2026-12-02 a commit was made with one failing guard
# test. A failure caught here costs one re-run; caught by CI it costs a fix, a
# redeploy and a merge-check.
set -uo pipefail

ROOT=$(git rev-parse --show-toplevel) || exit 2
cd "$ROOT" || exit 2
BASE=origin/main
while [ $# -gt 0 ]; do
    case "$1" in
        --base) BASE=$2; shift 2 ;;
        *) echo "usage: $0 [--base <ref>]" >&2; exit 2 ;;
    esac
done
PY=${PREFLIGHT_PYTHON:-$ROOT/.venv/bin/python}
RUFF=${PREFLIGHT_RUFF:-$ROOT/.venv/bin/ruff}
[ -x "$PY" ] || { echo "preflight: no python at $PY (set PREFLIGHT_PYTHON)" >&2; exit 2; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
declare -A PIDS=() STARTS=()

start() {   # start NAME COMMAND...
    local name=$1; shift
    STARTS[$name]=$(date +%s)
    # The job stamps its own end time: reaping order would otherwise make every
    # duration read like the slowest one.
    ( "$@"; rc=$?; date +%s > "$WORK/$name.end"; exit $rc ) > "$WORK/$name.log" 2>&1 &
    PIDS[$name]=$!
}

lint_export() {
    local tree="$WORK/export"
    mkdir -p "$tree" && git archive HEAD | tar -x -C "$tree" && cd "$tree" && ansible-lint ansible/site.yml
}

start ruff "$RUFF" check api/ shared/ pipeline/ ansible/
start tests "$PY" -m pytest -q -p no:cacheprovider tests --ignore=tests/smoke
start pipeline bash -c "cd pipeline && '$PY' -m pytest -q -p no:cacheprovider tests"
start api bash -c "cd api && '$PY' -m pytest -q -p no:cacheprovider tests"
start shared "$PY" -m pytest -q -p no:cacheprovider shared/tests
if command -v ansible-lint >/dev/null; then
    start ansible-lint lint_export
else
    echo "preflight: ansible-lint not installed; CI will still run it" >&2
fi
if git rev-parse -q --verify "$BASE" >/dev/null \
        && git diff --name-only "$BASE"...HEAD | grep -q '^frontend/'; then
    start frontend bash -c "cd frontend && npm run -s lint && npm test --silent"
fi

# In THIS shell, not a pipeline: a subshell cannot `wait` for these jobs, and its
# `failed` would never reach the exit below, so preflight would always pass.
failed=0
: > "$WORK/summary"
for name in "${!PIDS[@]}"; do
    if wait "${PIDS[$name]}"; then status=ok; else status=FAILED; failed=1; fi
    end=$(cat "$WORK/$name.end" 2>/dev/null || date +%s)
    printf '%-13s %-7s %4ss  %s\n' "$name" "$status" "$(( end - STARTS[$name] ))" \
        "$(grep -E 'passed|failed|error|Passed|Failed' "$WORK/$name.log" | tail -1 | cut -c1-80)" \
        >> "$WORK/summary"
done
sort "$WORK/summary"
for name in "${!PIDS[@]}"; do
    if grep -q "^$name *FAILED" "$WORK/summary"; then
        echo "--- $name (last 25 lines)"; tail -25 "$WORK/$name.log"; echo "---"
    fi
done
[ "$failed" = 0 ] && echo "preflight: all checks passed" || echo "preflight: FAILED" >&2
exit "$failed"
