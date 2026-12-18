#!/bin/bash
# Load lamware's own chains from a rendered rules file and put each one's jump at
# position 1 of its hook (ADR-039, built as ADR-020's guest-input chain is).
#
#   apply-chain-first.sh <iptables|ip6tables> <rules-file> <HOOK:CHAIN[:match ...]>...
#
#   e.g. apply-chain-first.sh iptables /etc/iptables/lamware-egress-forward.v4 \
#            "OUTPUT:LAMWARE-EGRESS:-o enp3s0f0" "FORWARD:LAMWARE-FORWARD"
#
# Prints "changed" when a hook or chain differs afterwards, "unchanged" otherwise.
# Insert at 1 first, then delete later copies, so there is never a moment with no
# jump; deleting by spec would take the first match, the new rule at position 1.
set -euo pipefail
cmd=${1:?family} rules=${2:?rules file}; shift 2
[ $# -ge 1 ] || { echo "no HOOK:CHAIN given" >&2; exit 2; }
case "$cmd" in
    iptables|ip6tables) ;;
    *) echo "unknown family: $cmd" >&2; exit 2 ;;
esac
snapshot() {
    local spec hook chain
    for spec in "$@"; do
        IFS=: read -r hook chain _ <<<"$spec"
        "$cmd" -w -S "$chain" 2>/dev/null || true
        "$cmd" -w -S "$hook"
    done
}
before=$(snapshot "$@")
# One transaction per family: with --noflush the `:chain` lines create or empty the
# chains and the -A lines refill them; never half-built, order as in the file.
"${cmd}-restore" -w --noflush "$rules"
for spec in "$@"; do
    IFS=: read -r hook chain match <<<"$spec"
    # shellcheck disable=SC2086  # match is a word list by design (e.g. "-o eth0")
    jump="-A $hook${match:+ $match} -j $chain"
    first=$("$cmd" -w -S "$hook" | awk -v h="-A $hook " 'index($0, h) == 1 {print; exit}')
    if [ "$first" != "$jump" ]; then
        # shellcheck disable=SC2086
        "$cmd" -w -I "$hook" 1 $match -j "$chain"
    fi
    "$cmd" -w -S "$hook" \
        | awk -v j="$jump" -v h="-A $hook " 'index($0, h) == 1 { n++; if (n > 1 && $0 == j) print n }' \
        | sort -rn \
        | while read -r n; do "$cmd" -w -D "$hook" "$n"; done
done
after=$(snapshot "$@")
if [ "$before" = "$after" ]; then echo unchanged; else echo changed; fi
