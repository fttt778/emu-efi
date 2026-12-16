# Running the suite on a real Linux, from Windows

One branch of `emuefi/cbuild.py` only exists on Linux: a compiler whose linker
has no PE emulation, so the program is linked as ELF and `objcopy` rewrites the
container. Windows cannot reach it -- its gcc links PE -- and the only way to
test it was to push and wait four minutes for CI.

Four minutes is a poor loop for a path that failed three times in a row, each
failure visible only after the wait. This runs the suite on a real Linux
locally, in about ninety seconds, with no administrator rights and no reboot.

## Why not WSL

WSL would be the obvious answer. Enabling it needs administrator rights and a
reboot, and this machine must not be rebooted. QEMU needs neither: it is a
userland program that reads a disk image, so its whole lifecycle is "unpack a
directory, run it, delete the directory".

## The three pieces

| Tool | What it does |
|---|---|
| `tools/fetch_qemu.py` | Fetches QEMU from the MSYS2 package mirror, resolving the dependency closure from each package's `.PKGINFO` |
| `tools/fetch_apk.py` | Resolves the Alpine package closure the guest needs (gcc, python3, pytest, cmake, g++) |
| `tools/run_linux_tests.py` | Boots Alpine under QEMU with a custom init, copies the project in, runs pytest |

None of them installs anything system-wide. Everything lives under
`tools/qemu/` and `../linux/`.

## The boot chain, and what each step had to solve

`run_linux_tests.py` appends a `/init` to Alpine's initramfs and boots it with
`rdinit=/init`. That init, in order:

1. installs busybox's applet symlinks (`busybox --install -s`) -- running as
   `rdinit` skips what the distribution's own init does first, and without
   them even `mkdir` is missing;
2. mounts `/proc` and `/sys`, then `modprobe virtio_blk` -- the driver is in
   the initramfs but nothing has loaded it, so the disk sits on the PCI bus
   and never becomes a block device;
3. mounts the FAT32 data disk, unpacks the minirootfs and the project;
4. unpacks the Alpine packages, then the wheels;
5. builds keystone from source with cmake and g++ (it has no musl wheel);
6. chroots and runs pytest.

The `/init` is appended as an uncompressed cpio archive after decompressing
the gzipped one. Appending to a gzipped initramfs does nothing: the
decompressor stops at the end of the gzip member.

## Two real bugs the real kernel found

The reason the image would not mount is worth recording, because neither was
visible to this project's own FAT reader.

**A directory without `.` and `..`.** Linux's `fat_validate_dir` refuses any
directory whose link count is below 2, and those two links are counted from
the `.` and `..` entries. `fat32.build` wrote neither, so a real kernel
reported every subdirectory as "corrupted directory (invalid entries)". The
project's own reader does not look, so the whole tree read as fine.

**A FAT table that did not grow with the volume.** When `total_sectors` is
given, the cluster count is larger than the file tree needs -- and the FAT
sectors were still sized for the old count, so the table was truncated and
every cluster past its reach had a zero entry. Linux's vfat driver reports
that as an I/O error on the first directory whose chain runs off the end.

Both are fixed, with regression tests in `tests/test_fat32.py` and a mutation
test each to show the test catches the defect.

## Cost

About 2.4 GB for QEMU under `tools/qemu/`, plus 185 MB for the Alpine
packages, wheels and boot files under `../linux/`. `tools/qemu/` is
gitignored; nothing here is committed.

## When the guest cannot reach the network

It cannot finish an `apk add`: the index downloads and every package fetch
reports "temporary error", which is what QEMU's user-mode networking behind a
TLS-intercepting proxy produces. So the host fetches the packages
(`tools/fetch_apk.py`), puts them on the disk, and the guest unpacks them
directly -- `.apk` files are plain gzipped tar.
