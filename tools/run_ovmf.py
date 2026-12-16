"""Boot a FAT32 image under QEMU + OVMF and report what the firmware printed.

Why this exists
---------------
``emuefi image`` produces a bootable FAT32 disk image in pure Python, and
``tests/test_fat32.py`` checks it with an independent reader. Neither of those
runs the image on a real UEFI firmware. This does: it boots the image under
QEMU with the EDK2 (OVMF) firmware that ships inside the portable QEMU kit,
reads the serial console, and hands the text back.

What that proves that a reader cannot: that the firmware finds the FAT32
filesystem, follows ``\\EFI\\BOOT\\BOOTX64.EFI`` through its cluster chain,
loads the PE image, calls its entry point, and the application's
``ConOut->OutputString`` reaches a console. A layout bug that a synthetic
reader tolerates -- a BPB field the firmware insists on, an LFN entry it
ignores -- stops the boot instead.

What it does not prove: that the application is correct. It asserts only that
the firmware started it and its output appeared.

Usage::

    python tools/run_ovmf.py --check                 # is QEMU + OVMF available?
    python tools/run_ovmf.py app.efi                 # wrap and boot
    python tools/run_ovmf.py disk.img --marker hello
    python tools/run_ovmf.py app.efi --json

Requirements
------------
QEMU with its EDK2 firmware files, from ``tools/fetch_qemu.py``. On a machine
without them this script says so and exits 2; the test that uses it skips.
"""

import argparse
import contextlib
import json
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
DEFAULT_QEMU_ROOT = PROJECT / "tools" / "qemu"

#: Files the OVMF boot needs, relative to the QEMU share directory.
CODE_NAME = "edk2-x86_64-code.fd"
VARS_TEMPLATE = "edk2-i386-vars.fd"

#: QEMU's own output is noisy; this is how long to wait for the marker.
DEFAULT_TIMEOUT = 30

#: ANSI control sequences OVMF's console emits. Stripped from the report so a
#: marker search does not depend on how the firmware formatted the screen.
_ANSI = re.compile(r"\x1b\[[0-9;?=]*[A-Za-z]|\x1b[()][A-Za-z0-9]")


def find_qemu(root=None):
    """Path to ``qemu-system-x86_64``, or ``None``."""
    root = pathlib.Path(root or DEFAULT_QEMU_ROOT)
    for name in ("qemu-system-x86_64.exe", "qemu-system-x86_64"):
        candidate = root / "bin" / name
        if candidate.exists():
            return candidate
    return None


def firmware_files(root=None):
    """``(code, vars_template)`` paths, or ``(None, None)`` when absent."""
    root = pathlib.Path(root or DEFAULT_QEMU_ROOT)
    share = root / "share" / "qemu"
    code = share / CODE_NAME
    vars_template = share / VARS_TEMPLATE
    if code.exists() and vars_template.exists():
        return code, vars_template
    return None, None


def available(root=None):
    """True when both QEMU and the OVMF firmware files are present."""
    return find_qemu(root) is not None and firmware_files(root)[0] is not None


def _scratch_root(scratch=None):
    """An ASCII-only directory for QEMU's writable files.

    QEMU on Windows opens its ``-drive`` paths through the narrow-character
    API, so a directory under a user name with non-ASCII characters fails with
    "could not open". The same reason ``run_linux_tests.py`` keeps its scratch
    outside ``%TEMP%``.
    """
    if scratch:
        path = pathlib.Path(scratch)
    elif os.name == "nt":
        path = pathlib.Path("C:/emuefi-ovmf")
    else:
        path = pathlib.Path(tempfile.gettempdir()) / "emuefi-ovmf"
    path.mkdir(parents=True, exist_ok=True)
    return path


def strip_ansi(text):
    """Remove terminal escape sequences so the text is searchable."""
    return _ANSI.sub("", text).replace("\r", "")


def boot(image, marker=None, timeout=DEFAULT_TIMEOUT, root=None, scratch=None,
         memory=256):
    """Boot ``image`` under QEMU + OVMF and return the serial console text.

    ``image`` is a FAT32 image path. Returns ``(text, elapsed_seconds)``.
    Stops as soon as ``marker`` appears on the serial console, or at
    ``timeout``. Raises ``RuntimeError`` when QEMU or OVMF is missing.
    """
    qemu = find_qemu(root)
    code, vars_template = firmware_files(root)
    if qemu is None or code is None:
        raise RuntimeError(
            "QEMU with OVMF firmware not found; run tools/fetch_qemu.py first")

    image = pathlib.Path(image).resolve()
    workdir = pathlib.Path(tempfile.mkdtemp(prefix="boot-",
                                             dir=_scratch_root(scratch)))
    vars_file = workdir / "vars.fd"
    serial = workdir / "serial.log"
    shutil.copy2(vars_template, vars_file)

    def qemu_path(path):
        return str(path).replace("\\", "/")

    command = [
        str(qemu),
        "-machine", "q35",
        "-m", str(memory),
        "-display", "none",
        "-serial", "file:" + qemu_path(serial),
        "-monitor", "none",
        "-drive", "if=pflash,format=raw,readonly=on,file=" + qemu_path(code),
        "-drive", "if=pflash,format=raw,file=" + qemu_path(vars_file),
        "-drive", "file=%s,format=raw,if=virtio,readonly=on" % qemu_path(image),
        "-net", "none",
        "-no-reboot",
    ]

    started = time.time()
    process = subprocess.Popen(command, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT)
    text = ""
    try:
        while time.time() - started < timeout:
            time.sleep(0.15)
            if serial.exists():
                text = serial.read_bytes().decode("utf-8", "replace")
                if marker and marker in strip_ansi(text):
                    break
            if process.poll() is not None:
                break
        elapsed = time.time() - started
    finally:
        if process.poll() is None:
            process.kill()
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(timeout=10)
        if serial.exists():
            text = serial.read_bytes().decode("utf-8", "replace")
        shutil.rmtree(workdir, ignore_errors=True)
    return text, elapsed


def boot_efi_bytes(payload, marker=None, timeout=DEFAULT_TIMEOUT, root=None,
                   scratch=None, label="EMUEFI"):
    """Wrap EFI image bytes in a FAT32 image with ``emuefi.fat32``, then boot."""
    sys.path.insert(0, str(PROJECT))
    from emuefi import fat32

    image = fat32.build(fat32.bootx64(payload), label=label)
    workdir = pathlib.Path(tempfile.mkdtemp(prefix="img-",
                                             dir=_scratch_root(scratch)))
    image_path = workdir / "boot.img"
    image_path.write_bytes(image)
    try:
        return boot(image_path, marker=marker, timeout=timeout, root=root,
                    scratch=scratch)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def boot_efi(efi_path, marker=None, timeout=DEFAULT_TIMEOUT, root=None,
             scratch=None, label="EMUEFI"):
    """Wrap an ``.efi`` file in a FAT32 image with ``emuefi.fat32``, then boot."""
    return boot_efi_bytes(pathlib.Path(efi_path).read_bytes(), marker=marker,
                          timeout=timeout, root=root, scratch=scratch,
                          label=label)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("image", nargs="?",
                        help="a .img to boot, or a .efi to wrap first")
    parser.add_argument("--marker", default=None,
                        help="stop as soon as this text appears on the serial console")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    parser.add_argument("--root", default=None,
                        help="QEMU root (default: tools/qemu)")
    parser.add_argument("--scratch", default=None,
                        help="ASCII-only scratch directory for QEMU files")
    parser.add_argument("--check", action="store_true",
                        help="report whether QEMU and OVMF are available")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.check:
        qemu = find_qemu(args.root)
        code, vars_template = firmware_files(args.root)
        ready = qemu is not None and code is not None
        info = {
            "qemu": str(qemu) if qemu else None,
            "ovmf_code": str(code) if code else None,
            "ovmf_vars": str(vars_template) if vars_template else None,
            "available": ready,
        }
        if args.json:
            print(json.dumps(info, indent=2))
        else:
            print("qemu       : %s" % (info["qemu"] or "none"))
            print("ovmf code  : %s" % (info["ovmf_code"] or "none"))
            print("ovmf vars  : %s" % (info["ovmf_vars"] or "none"))
            print("available  : %s" % ("yes" if ready else "no"))
        return 0 if ready else 1

    if not args.image:
        parser.print_usage()
        return 2
    if not available(args.root):
        print("QEMU with OVMF firmware not found; run tools/fetch_qemu.py first",
              file=sys.stderr)
        return 2

    path = pathlib.Path(args.image)
    if not path.exists():
        print("no such file: %s" % path, file=sys.stderr)
        return 1
    if path.suffix.lower() == ".efi":
        text, elapsed = boot_efi(path, marker=args.marker, timeout=args.timeout,
                                 root=args.root, scratch=args.scratch)
    else:
        text, elapsed = boot(path, marker=args.marker, timeout=args.timeout,
                             root=args.root, scratch=args.scratch)

    clean = strip_ansi(text)
    found = (args.marker in clean) if args.marker else bool(clean.strip())
    if args.json:
        print(json.dumps({
            "marker": args.marker,
            "found": found,
            "seconds": round(elapsed, 2),
            "serial": clean,
        }, indent=2, ensure_ascii=False))
    else:
        print(clean)
        print()
        print("marker %r: %s (%.1fs)"
              % (args.marker, "found" if found else "NOT FOUND", elapsed))
    return 0 if found else 1


if __name__ == "__main__":
    sys.exit(main())
