<!-- Copyright 2026 Christopher Shaiman / SPDX-License-Identifier: Apache-2.0 -->
# The guests' emulator: update, test, go back

Why it is built this way: ADR-043.

## Move to a new version

1. Check the signed tag, and that GitLab's archive of the commit is the same source:

   ```bash
   git clone --filter=blob:none https://gitlab.com/qemu-project/qemu.git && cd qemu
   git verify-tag v10.0.17                       # maintainer key: see the role's defaults
   git rev-parse v10.0.17^{commit}
   curl -LO https://gitlab.com/qemu-project/qemu/-/archive/<commit>/qemu-<commit>.tar
   sha256sum qemu-<commit>.tar
   # unpack both and `diff -r`: no difference
   ```

2. Read what changed in the devices the guests have (`virsh dumpxml clean`).
3. Change `qemu_patched_version`, `qemu_patched_commit` and the checksum together. If
   `subprojects/keycodemapdb.wrap` names another revision, change that one too.
4. Build it without installing it, and test it on copies of both saved guests with
   `scripts/qemu-snapshot-test`. **Look at the screenshots.** On the first try both
   versions reported `running` while Windows had crashed into the firmware shell.
   This starts QEMU directly. libvirt adds a check of its own, of the processor, which
   only the deploy tests: it starts both saved guests and fails if one does not.
5. Deploy `TAGS=qemu-patched`, then detonate a known sample **on `clean`**
   (`make detonate SAMPLE=... RUNS=4 MACHINE=clean`) and compare the report. Check
   which guest it ran on: CAPE falls back to `office` when `clean` does not start.

## Go back

The role keeps every emulator it replaces, named by its checksum. With no guest
running:

```bash
ls -l /var/lib/lamware-qemu/previous-*                  # pick one
old=/var/lib/lamware-qemu/previous-<checksum>
sudo install -m 0755 $old /usr/local/bin/qemu-system-x86_64
sudo install -m 0755 $old /usr/bin/qemu-system-x86_64
sudo systemctl restart libvirtd cape
/usr/local/bin/qemu-system-x86_64 --version
```

Both paths matter: the `clean` snapshot names the first and `office` the second. The
next deploy of the role installs the pinned version again, so revert the change too.
The snapshots are not modified by either version, so nothing has to be restored.
