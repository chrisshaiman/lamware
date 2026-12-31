#!/bin/bash
# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
#
# Build the guests' emulator. Run by the qemu-patched role as a throwaway account
# with no network (see tasks/build.yml); it installs nothing.
#
# usage: build-qemu.sh <input dir> <brand> <bios vendor>   (writes $STATE_DIRECTORY/out)
set -euo pipefail
IN=$1 BRAND=$2 BIOS=$3
cd "$STATE_DIRECTORY"
export HOME=$PWD TMPDIR=$PWD/tmp
mkdir -p tmp src build out
tar -xf "$IN/qemu.tar" -C src --strip-components=1
mkdir -p src/subprojects/keycodemapdb
tar -xf "$IN/keycodemapdb.tar" -C src/subprojects/keycodemapdb --strip-components=1
python3 -I "$IN/patch-qemu.py" src "$BRAND" "$BIOS"
cd build
# Only what the guests use. Each feature left out is code a guest cannot reach:
# no software CPU (tcg), vhost, virtfs, xen, spice, slirp or GTK.
# --prefix=/usr keeps the firmware files the snapshots were taken with.
../src/configure --target-list=x86_64-softmmu --prefix=/usr --libexecdir=/usr/lib/qemu --localstatedir=/var \
    --disable-download --without-default-features --disable-werror --disable-docs --disable-fdt --disable-tcg \
    --enable-kvm --enable-vnc --enable-vnc-sasl --enable-vnc-jpeg --enable-png --enable-pixman \
    --enable-linux-aio --enable-gnutls --enable-seccomp --enable-cap-ng --enable-attr --enable-tpm \
    --enable-numa --enable-malloc-trim --enable-coroutine-pool --enable-stack-protector \
    --extra-cflags="-O2 -D_FORTIFY_SOURCE=3" > ../configure.log 2>&1 || { tail -n 30 ../configure.log; exit 1; }
make -j"$(nproc)" qemu-system-x86_64 > ../make.log 2>&1 || { grep -nE "error:|FAILED" ../make.log | head -n 20; exit 1; }
cp qemu-system-x86_64 ../out/
../out/qemu-system-x86_64 --version | head -n 1
