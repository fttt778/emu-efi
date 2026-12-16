"""Run the project's test suite inside a real Linux, on this Windows machine.

Why this exists
---------------
One branch of ``emuefi/cbuild.py`` can only be exercised on a Linux host: a
compiler whose linker has no PE emulation, so the program is linked as ELF and
``objcopy`` rewrites the container. Windows cannot reach it -- its gcc links PE
-- so until now the only way to test it was to push and wait for CI.

That is a poor loop for a path that already failed three times in a row, each
failure visible only four minutes later. This boots a real Linux under QEMU,
copies the working tree in, and runs pytest there.

Why Alpine
----------
It boots to a shell in about eight seconds from a 61 MB ISO, and the toolchain
needed is one ``apk add`` away. A full distribution would be minutes of boot
for no extra coverage of the thing being tested.

How the handoff works
---------------------
Serial console only, no graphics, no disk. The guest's init reads
``/init`` from an initramfs this script builds: a shell script that mounts the
shared 9p directory, installs the toolchain, runs pytest, and writes the exit
status where the host can read it. The host watches the console for a sentinel
line rather than guessing at timing.
"""

import argparse
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
PROJECT = HERE.parent

#: Where QEMU and the boot files live by default.
DEFAULT_ROOT = PROJECT / "tools" / "qemu"
DEFAULT_BOOT = PROJECT.parent / "linux"

#: Packages the guest needs: a compiler, binutils, and pytest's dependencies.
APK_PACKAGES = "gcc musl-dev binutils python3 py3-pip"

#: The guest script. Written as a list of lines, not a triple-quoted blob, so a
#: backslash or a ``$`` in one line cannot quietly change the meaning of another.
INIT_LINES = [
    "#!/bin/sh",
    "export PATH=/usr/sbin:/usr/bin:/sbin:/bin",
    "exec >/dev/console 2>&1",
    "echo EMUEFI_BOOT_OK",
    # busybox is the only binary in this initramfs -- every other command is an
    # applet symlink, and installing those is what the distribution's own init
    # does first. Running as rdinit skips it.
    "/bin/busybox --install -s /bin 2>/dev/null",
    "/bin/busybox --install -s /sbin 2>/dev/null",
    "/bin/busybox --install -s /usr/bin 2>/dev/null",
    "mount -t proc proc /proc 2>/dev/null",
    "mount -t sysfs sys /sys 2>/dev/null",
    # The block driver is present in the initramfs but nothing has loaded it,
    # because no mdev or udev ran. Without this the disk sits on the PCI bus
    # and never becomes a block device.
    "modprobe virtio_blk 2>/dev/null",
    "mdev -s 2>/dev/null",
    "mkdir -p /mnt/host /newroot /newroot/work",
    "mount -t vfat -o ro /dev/vda /mnt/host || "
    "{ echo EMUEFI_MOUNT_FAILED; poweroff -f; }",
    "tar -xzf /mnt/host/minirootfs.tar.gz -C /newroot || "
    "{ echo EMUEFI_ROOTFS_FAILED; poweroff -f; }",
    "tar -xf /mnt/host/project.tar -C /newroot/work || "
    "{ echo EMUEFI_EXTRACT_FAILED; poweroff -f; }",
    # Every package is a plain gzipped tar, so the host's resolved closure is
    # unpacked directly instead of being handed to apk. apk refused every
    # index format this project could build and could not resolve dependencies
    # across loose files; unpacking skips both problems, and the host already
    # did the one job apk was needed for (working out what depends on what).
    "echo EMUEFI_INSTALLING",
    "mkdir -p /newroot/apk",
    "cp /mnt/host/*.apk /newroot/apk/ 2>/dev/null; true",
    "echo APK_COUNT=$(ls /newroot/apk/*.apk 2>/dev/null | wc -l)",
    "for f in /newroot/apk/*.apk; do "
    "tar -xzf \"$f\" -C /newroot 2>/dev/null; done",
    "echo EMUEFI_UNPACKED",
    # No symlink fixups. Three were tried here and all three were harmful:
    # ``libc.musl-x86_64.so.1`` already points at ``ld-musl-x86_64.so.1``, so
    # overwriting the loader with the reverse link produced a loop and every
    # binary failed with "Symbolic link loop". The packages ship correct links;
    # only install *scripts* are missing, and none of them was needed.
    "mount -t proc proc /newroot/proc 2>/dev/null",
    "mount -t sysfs sys /newroot/sys 2>/dev/null",
    "mount -t devtmpfs dev /newroot/dev 2>/dev/null",
    "test -x /newroot/usr/bin/gcc && test -x /newroot/usr/bin/python3 || "
    "{ echo EMUEFI_NO_TOOLCHAIN; poweroff -f; }",
    # The wheels are the Linux builds of unicorn/capstone/pycparser; the
    # Windows copies in the host interpreter are no use to the guest.
    # Wheels are zip files, and the guest has no pip, so they are unpacked
    # straight into site-packages. The FAT mount may present names in either
    # case, so the directory is found rather than assumed.
    "mkdir -p /newroot/wheels",
    "for d in /mnt/host/WHEELS /mnt/host/wheels; do "
    "cp $d/*.whl /newroot/wheels/ 2>/dev/null; done; true",
    "echo WHEEL_COUNT=$(ls /newroot/wheels/*.whl 2>/dev/null | wc -l)",
    "echo MNT_ALL=$(ls /mnt/host | tr '\\n' ',')",
    "echo WHEELS_LS=$(ls /mnt/host/WHEELS 2>&1 | head -5 | tr '\\n' ',')",
    "SITE=$(chroot /newroot /usr/bin/python3 -c "
    "'import sysconfig; print(sysconfig.get_paths()[\"purelib\"])')",
    "echo SITE=$SITE",
    "for w in /newroot/wheels/*.whl; do "
    "unzip -oq $w -d /newroot$SITE 2>/dev/null; done; true",
    # keystone ships no musl wheel, so it is built from the sdist with the
    # cmake and g++ on this disk. Its build takes a few minutes; the marker
    # says whether it succeeded rather than leaving a silent gap.
    "for d in /mnt/host/WHEELS /mnt/host/wheels; do "
    "cp $d/keystone-engine-*.tar.gz /newroot/ 2>/dev/null; done; true",
    "echo KS_SRC=$(ls /newroot/keystone-engine-*.tar.gz 2>/dev/null | wc -l)",
    "chroot /newroot /bin/sh -c 'cd / && tar xzf keystone-engine-*.tar.gz "
    "&& cd keystone-engine-*/src && mkdir -p build && cd build "
    "&& cmake -DBUILD_LIBS_ONLY=ON -DCMAKE_BUILD_TYPE=Release "
    "-DBUILD_SHARED_LIBS=ON -DLLVM_TARGETS_TO_BUILD=all "
    "-G \"Unix Makefiles\" .. > /tmp/kbuild.log 2>&1 "
    "&& make -j4 >> /tmp/kbuild.log 2>&1 "
    "&& cp llvm/lib/libkeystone.so* /usr/lib/ 2>/dev/null; "
    "echo KEYSTONE_BUILD=$?; tail -20 /tmp/kbuild.log'",
    # The Python binding is plain source in the sdist; only the C library had
    # to be compiled. Copy the package next to the other modules and point the
    # loader at the .so the build produced.
    "chroot /newroot /bin/sh -c 'cd /keystone-engine-*/keystone "
    "&& cp *.py /usr/lib/python3.12/site-packages/ "
    "&& mkdir -p /usr/lib/python3.12/site-packages/keystone "
    "&& cp *.py /usr/lib/python3.12/site-packages/keystone/'",
    "chroot /newroot /bin/sh -c 'find /keystone-engine-*/src/build "
    "-name \"libkeystone.so*\" | head -3'",
    "chroot /newroot /usr/bin/python3 -c "
    "'import unicorn, capstone; print(\"unicorn\", unicorn.__version__)'",
    "echo EMUEFI_TOOLCHAIN_OK",
    "chroot /newroot /usr/bin/gcc --version | head -1",
    "chroot /newroot /usr/bin/python3 --version",
    "echo EMUEFI_TESTING",
    # Capture pytest's own status. ``| tail`` would make ``$?`` the exit code of
    # ``tail``, which is always 0 -- a run where every test failed reported
    # success, and did so in the first version of this script.
    # The status is written to the log, not to the console: ``> log`` binds to
    # pytest only, so an ``echo`` after it lands on the terminal and the host
    # cannot read it back. The first version reported 99 -- "no status found"
    # -- for every run, including one where all tests passed.
    "chroot /newroot /bin/sh -c "
    "\"cd /work && /usr/bin/python3 -m pytest -q -p no:cacheprovider "
    "> /tmp/pytest.log 2>&1; echo PYTEST_STATUS=\\$? >> /tmp/pytest.log\"",
    "chroot /newroot /usr/bin/head -60 /tmp/pytest.log",
    "STATUS=$(chroot /newroot /bin/sh -c "
    "\"grep -o 'PYTEST_STATUS=[0-9]*' /tmp/pytest.log 2>/dev/null "
    "| tail -1 | cut -d= -f2\")",
    "echo EMUEFI_EXIT_${STATUS:-99}",
    "poweroff -f",
]


def _pack_project(source, destination):
    """Tar the working tree, leaving out what the guest does not need.

    Caches, the fetched toolchains and the git history are hundreds of
    megabytes and none of it is under test. QEMU's vvfat exposes the scratch
    directory as the disk, so the archive goes there and nothing else does.
    """
    import tarfile

    skip_dirs = {"build", "dist", ".git"}
    with tarfile.open(destination, "w") as archive:
        for entry in sorted(source.iterdir()):
            if entry.name in skip_dirs:
                continue
            if entry.name == "tools":
                # Only the scripts: tools/qemu is a 2.4 GB toolchain and
                # tools/w64devkit another, neither of which the guest uses.
                # Skipping the whole directory broke
                # test_the_fetch_script_knows_every_vendored_header, which
                # imports tools/fetch_spec_headers.py -- a real test that
                # deserves to run here.
                for child in sorted(entry.iterdir()):
                    if child.is_file() and child.suffix == ".py":
                        archive.add(child, arcname="tools/" + child.name,
                                    filter=_tar_filter)
                continue
            archive.add(entry, arcname=entry.name, filter=_tar_filter)


def _tar_filter(member):
    import pathlib as _p

    parts = _p.PurePosixPath(member.name).parts
    if any(part in ("__pycache__", ".pytest_cache", ".ruff_cache", ".git")
           for part in parts):
        return None
    if member.name.endswith((".pyc", ".pyo")):
        return None
    return member


def _data_disk(archive):
    """A FAT32 image holding the project archive, built by this project.

    Reusing ``emuefi.fat32`` here rather than QEMU's vvfat is not only about
    vvfat's limitations: it means the image the guest mounts was produced by
    the code under test, so a defect in the FAT writer would show up as a guest
    that cannot read its own source tree.
    """
    import sys as _sys

    _sys.path.insert(0, str(PROJECT))
    from emuefi import fat32

    entries = [fat32.Entry(path="\\project.tar", data=archive.read_bytes())]
    # A complete Alpine root filesystem goes on the same disk. The initramfs
    # deliberately carries no package database and no toolchain, so the tests
    # run inside a chroot of this instead of inside the initramfs.
    rootfs = archive.parent / "minirootfs.tar.gz"
    if not rootfs.exists():
        rootfs = PROJECT.parent / "linux" / "minirootfs.tar.gz"
    if rootfs.exists():
        entries.append(fat32.Entry(path="\\minirootfs.tar.gz",
                                   data=rootfs.read_bytes()))
    # The Alpine packages, so the guest installs a toolchain from the disk
    # instead of from a network it cannot use.
    apk_dir = archive.parent / "apk"
    if not apk_dir.exists():
        apk_dir = PROJECT.parent / "linux" / "apk"
    if apk_dir.exists():
        for package in sorted(apk_dir.glob("*.apk")):
            entries.append(fat32.Entry(path="\\" + package.name,
                                       data=package.read_bytes()))
        # The index makes /apk a repository rather than a bag of files, which
        # is what lets apk resolve ``so:`` capabilities inside the set.
        # No index is shipped: the guest unpacks these directly.
    wheels = archive.parent / "wheels"
    if not wheels.exists():
        wheels = PROJECT.parent / "linux" / "wheels"
    if wheels.exists():
        # ``*.whl`` plus source archives: keystone has no musl wheel and is
        # built from its sdist inside the guest, so that file has to travel
        # too. Globbing only wheels left it behind and the build failed with a
        # missing tarball rather than a missing compiler.
        for item in sorted(wheels.iterdir()):
            if item.suffix in (".whl", ".gz", ".tar"):
                entries.append(fat32.Entry(path="\\wheels\\" + item.name,
                                           data=item.read_bytes()))
    # Sized explicitly. The default lets ``fat32.build`` compute the span from
    # the file tree, and with a hundred megabytes of packages plus a root
    # filesystem it came out short: the tail of the entry list was silently
    # not written, so python3 and musl-dev simply were not on the disk even
    # though they were in the entry list.
    payload = sum(len(entry.data) for entry in entries)
    sectors = max(65536, (payload // 512) * 2 + 16384)
    image = fat32.build(entries, total_sectors=sectors, label="EMUEFI")
    path = archive.parent / "data.img"
    path.write_bytes(image)
    return path


def run(qemu_bin, boot, shared, workdir, timeout, log):
    """Boot the guest, run the suite, return its exit status."""
    log("packing the working tree")
    _pack_project(shared, workdir / "project.tar")
    log("building the FAT32 data disk")
    disk = _data_disk(workdir / "project.tar")
    # Stage the initramfs here rather than in main(): this used to read the
    # stock file from the boot directory, so the /init appended in main() was
    # written to a different path and never booted. The guest then ran Alpine's
    # own init, failed to find a boot medium, and sat at an emergency shell
    # while the host waited for a marker that could not come.
    log("staging the initramfs with /init appended")
    initramfs = workdir / "initramfs-virt"
    shutil.copy2(boot / "initramfs-virt", initramfs)
    _append_init(initramfs)
    command = [
        str(qemu_bin),
        "-m", "2048", "-smp", "4", "-nographic", "-no-reboot",
        "-kernel", str(boot / "vmlinuz-virt"),
        "-initrd", str(initramfs),
        # ``rdinit=/init`` names the entry point explicitly. Without it the
        # kernel uses /init if present and otherwise hands off to the
        # distribution's own init, which then looks for a boot medium. Both
        # behaviours are valid, so the failure looks like a hung guest rather
        # than a wrong argument.
        "-append", "console=ttyS0 rdinit=/init quiet",
        # vvfat presents a host directory as a FAT disk, needing nothing from
        # either side. -virtfs (9p) is compiled out of the QEMU build this
        # project fetches -- found by trying it and reading the error, which is
        # also why nothing else host-guest is assumed to exist.
        # vvfat needs forward slashes even on Windows; a backslash path makes
        # it report "could not read directory" for a directory that exists.
        # No ``ro`` on the drive: vvfat rejects a read-only block node even
        # though the host directory is only ever read. The guest mounts it
        # read-only instead, which is where the protection actually matters.
        # ``format=raw`` must not be given alongside a ``fat:`` file: QEMU sets
        # the node's format itself and then refuses the combination as
        # "block node is read-only", which names neither.
        "-drive", "file=%s,format=raw,if=virtio,readonly=on"
                   % disk.as_posix(),
        # User-mode networking: QEMU proxies the guest's traffic through the
        # host, so ``apk add`` works with no driver, no bridge and no
        # administrator rights. Without it the guest cannot install a compiler
        # and the whole idea of running the suite here collapses.
        "-netdev", "user,id=n0",
        "-device", "virtio-net-pci,netdev=n0",
        "-serial", "mon:stdio",
    ]
    log("booting: %s" % " ".join(command[:3]))
    started = time.time()
    # vvfat in read-write mode creates a scratch file under %TEMP%, and the
    # default %TEMP% on this machine contains a non-ASCII user name that it
    # cannot open. Pointing TMP at the ASCII scratch directory keeps it working
    # and keeps the file out of the system temp area.
    environment = dict(os.environ)
    environment["PATH"] = "%s;%s" % (qemu_bin.parent,
                                     os.environ.get("PATH", ""))
    environment["TMP"] = str(workdir)
    environment["TEMP"] = str(workdir)
    process = subprocess.Popen(command, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True,
                               encoding="utf-8", errors="replace", cwd=workdir,
                               env=environment)

    output, status = [], None
    sentinel = re.compile(r"EMUEFI_EXIT_(\d+)")
    while True:
        line = process.stdout.readline()
        if not line:
            break
        output.append(line)
        # Echo progress markers as they arrive: a silent two-minute wait is
        # indistinguishable from a hang, and this script exists because
        # knowing *where* it stalls is most of the diagnosis.
        if "EMUEFI_" in line or "OK:" in line or "error" in line.lower():
            print("  | %s" % line.rstrip()[:160], flush=True)
        match = sentinel.search(line)
        if match:
            status = int(match.group(1))
            break
        if time.time() - started > timeout:
            log("timed out after %d s" % timeout)
            process.kill()
            break

    try:
        process.wait(timeout=30)
    except subprocess.TimeoutExpired:               # pragma: no cover
        process.kill()
    return status, "".join(output)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--qemu-root", default=str(DEFAULT_ROOT))
    parser.add_argument("--boot", default=str(DEFAULT_BOOT),
                        help="directory holding vmlinuz-virt and initramfs-virt")
    parser.add_argument("--timeout", type=int, default=600,
                        help="seconds to wait for the guest")
    parser.add_argument("--keep", action="store_true",
                        help="keep the extracted boot files")
    args = parser.parse_args(argv)

    qemu_root = pathlib.Path(args.qemu_root)
    qemu_bin = qemu_root / "bin" / "qemu-system-x86_64.exe"
    if not qemu_bin.exists():
        print("no QEMU at %s; run tools/fetch_qemu.py first" % qemu_bin)
        return 2
    boot = pathlib.Path(args.boot)
    for name in ("vmlinuz-virt", "initramfs-virt"):
        if not (boot / name).exists():
            print("no %s in %s; run the download step in this file's docstring"
                  % (name, boot))
            return 2

    # An ASCII scratch directory, deliberately not under %TEMP%: on this
    # machine that path contains a non-ASCII user name, and QEMU's vvfat
    # reports "could not read directory" for a directory it cannot open with
    # the narrow-character API it uses.
    scratch = pathlib.Path("C:/emuefi-linux")
    scratch.mkdir(parents=True, exist_ok=True)
    workdir = pathlib.Path(tempfile.mkdtemp(prefix="run-", dir=scratch))
    log = lambda text: print("[linux] %s" % text, flush=True)  # noqa: E731
    try:
        # The stock initramfs is left untouched; our init is appended as a
        # second cpio archive, which the kernel's initramfs format allows and
        # resolves in favour of the later entry.
        staged = workdir / "initramfs-virt"
        shutil.copy2(boot / "initramfs-virt", staged)
        _append_init(staged)
        log("booting the guest and running pytest inside it")
        status, output = run(qemu_bin, boot, PROJECT, workdir,
                             args.timeout, log)
        print(output[-4000:])
        if status is None:
            print("\nthe guest did not report a result")
            return 1
        print("\nguest pytest exited %d" % status)
        return status
    finally:
        if args.keep:
            print("kept: %s" % workdir)
        else:
            shutil.rmtree(workdir, ignore_errors=True)


def _append_init(initramfs_path):
    """Add ``/init`` to a gzip-compressed initramfs.

    The kernel's initramfs format is a concatenation of archives and later
    entries win, so appending an uncompressed cpio archive is enough -- **but
    only onto an uncompressed base**. Appending to Alpine's gzipped initramfs
    does nothing: the decompressor stops at the end of the gzip member and the
    appended bytes are never read. That produced a guest which booted the stock
    init, failed to find a boot medium, and dropped to an emergency shell while
    the host waited for a marker line that could never arrive.

    So: decompress, append, leave uncompressed. The kernel accepts an
    uncompressed cpio archive directly.
    """
    import gzip

    raw = initramfs_path.read_bytes()
    if raw[:2] == b"\x1f\x8b":
        initramfs_path.write_bytes(gzip.decompress(raw))

    script = ("\n".join(INIT_LINES) + "\n").encode()
    entries = []
    for name, data, mode in (("init", script, 0o100755),):
        header = _cpio_header(name, len(data) + 1024, mode)
        payload = data + b"\x00" * 1024          # the kernel wants the slack
        entries.append((header, payload))
    trailer_header = _cpio_header("TRAILER!!!", 0, 0)
    trailer = trailer_header + b"\x00" * 1024

    with open(initramfs_path, "ab") as handle:
        for header, payload in entries:
            handle.write(header)
            handle.write(payload)
        handle.write(trailer)


def _cpio_header(name, size, mode):
    """One ``newc`` cpio entry header, padded per the format.

    The layout is six hex digits of magic followed by thirteen eight-digit
    fields -- not fourteen eight-digit fields. Getting that wrong shifts every
    subsequent field by two characters, so the size and name-length land where
    the kernel expects something else and it silently refuses the archive.
    """
    encoded = name.encode() + b"\x00"
    fields = (0, mode, 0, 0, 1, 0, size, 0, 0, 0, 0, len(encoded), 0)
    body = "070701" + "".join("%08X" % value for value in fields)
    header = body.encode() + encoded
    # CPIO requires the header+name to start a 4-byte boundary.
    header += b"\x00" * ((4 - len(header) % 4) % 4)
    return header


def _cpio_entry(name, data, mode):
    """A complete cpio entry: header, data, then 4-byte alignment padding."""
    header = _cpio_header(name, len(data), mode)
    padding = b"\x00" * ((4 - len(data) % 4) % 4)
    return header + data + padding


def _append_init(initramfs_path):
    """Add ``/init`` to a gzip-compressed initramfs.

    The kernel's initramfs format is a concatenation of cpio archives and later
    entries win, so appending an uncompressed cpio archive is enough -- **but
    only onto an uncompressed base**. Appending to Alpine's gzipped initramfs
    does nothing: the decompressor stops at the end of the gzip member and the
    appended bytes are never read.

    So: decompress, append, leave uncompressed. The kernel accepts an
    uncompressed cpio archive directly.
    """
    import gzip

    raw = initramfs_path.read_bytes()
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)

    script = ("\n".join(INIT_LINES) + "\n").encode()
    trailer = _cpio_entry("TRAILER!!!", b"", 0)
    initramfs_path.write_bytes(raw + _cpio_entry("init", script, 0o100755)
                               + trailer)


if __name__ == "__main__":
    sys.exit(main())
