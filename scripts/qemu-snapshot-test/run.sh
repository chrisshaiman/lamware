#!/bin/bash
# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
#
# Try a new QEMU binary on copies of both saved guests, beside the installed one.
# Run as root on the host, with these three files in one directory. The guests, their
# disks and their snapshots are only read. Results stay in $WORK until you delete it.
#
# usage: run.sh /usr/local/bin/<new qemu binary>
# In that directory because QEMU finds its firmware relative to its own path.
set -euo pipefail
NEW=$(realpath "$1") HERE=$(dirname "$(realpath "$0")") OLD=/usr/local/bin/qemu-system-x86_64
[ "$(dirname "$NEW")" = "$(dirname "$OLD")" ] || { echo "put the new binary in $(dirname "$OLD")" >&2; exit 2; }
umask 077
cd /
[ -z "$(virsh list --name | tr -d '[:space:]')" ] || { echo "a guest is running" >&2; exit 1; }
WORK=$(mktemp -d /var/lib/lamware-qemu-test.XXXXXX)
# swtpm's AppArmor profile allows only libvirt's own paths; a copy is not confined by it.
install -m 0755 /usr/bin/swtpm "$WORK/swtpm"
install -m 0755 "$HERE/load-snapshot.py" "$WORK/"
for guest in $(virsh list --all --name); do
    saved=$(virsh snapshot-dumpxml "$guest" "$guest" | sed -n "s/.*<memory snapshot='external' file='\([^']*\)'.*/\1/p")
    [ -n "$saved" ] || { echo "$guest: no saved state, skipped"; continue; }
    disk=$(head -c 200000 "$saved" | tr -d '\0' | grep -aoE "<source file='[^']+'" | head -n 1 | cut -d"'" -f2)
    python3 -I "$HERE/prepare-args.py" "/var/log/libvirt/qemu/$guest.log" "$WORK/$guest.args.json"
    cp "$saved" "$WORK/$guest.memsnap"
    for which in old new; do
        qemu-img create -q -f qcow2 -b "$disk" -F qcow2 "$WORK/$guest-$which.qcow2"
        cp "/var/lib/libvirt/qemu/nvram/${guest}_VARS.fd" "$WORK/$guest-${which}_VARS.fd"
        cp -r "/var/lib/libvirt/swtpm/$(virsh domuuid "$guest" | head -n 1)/tpm2" "$WORK/$guest-$which-tpm"
    done
done
chown -R libvirt-qemu:kvm "$WORK"
chown root:root "$WORK/swtpm" "$WORK/load-snapshot.py"
for args in "$WORK"/*.args.json; do
    guest=$(basename "$args" .args.json)
    for which in old new; do
        binary=$OLD; [ "$which" = new ] && binary=$NEW
        systemd-run --quiet --wait --pipe --collect --unit=lamware-qemu-test --working-directory="$WORK" \
            -p User=libvirt-qemu -p Group=kvm -p PrivateNetwork=yes -p ProtectSystem=strict -p ReadWritePaths="$WORK" \
            -p NoNewPrivileges=yes -p MemoryMax=12G -p RuntimeMaxSec=400 \
            /usr/bin/python3 -I "$WORK/load-snapshot.py" "$binary" "$guest" "$guest-$which" || true
    done
    cmp -s "$WORK/$guest-old.pci" "$WORK/$guest-new.pci" && echo "$guest: same hardware on both" \
        || echo "$guest: HARDWARE DIFFERS, or a run failed: diff $WORK/$guest-{old,new}.pci"
done
echo "results: $WORK"
