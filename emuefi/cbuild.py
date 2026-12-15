"""Compile a C source file into a UEFI application with a real compiler.

The generated header describes the firmware surface this package models, and
until now nothing consumed it: every example here is assembly, assembled by
keystone. A header nothing reads is a header whose mistakes are free, and this
project paid for that -- a member declared against a tag nobody defined, which
any C compiler rejects and a parser does not notice.

So this module exists to close that loop, in the toolkit rather than only in the
tests: ``uefi header > uefi.h``, write C against it, ``uefi build app.c
app.efi --cc``, ``uefi run app.efi``.

Why the flags look like that
----------------------------
``-mno-red-zone``
    Firmware does not switch stacks on interrupt, so a 128-byte red zone below
    ``rsp`` would be silently overwritten. This is the single most common way a
    freestanding x86-64 image corrupts itself.
``-fshort-wchar``
    ``CHAR16`` is UTF-16. Without this, ``L"text"`` is UTF-32 and the firmware
    prints the first half of each character followed by a NUL.
``-ffreestanding -nostdlib``
    There is no libc behind this. A program that calls ``printf`` gets a link
    error rather than a call into nothing.
``-Wl,--subsystem,10``
    ``IMAGE_SUBSYSTEM_EFI_APPLICATION``. Without it the image is a console
    program and firmware will not load it.

The image base and entry name match :mod:`emuefi.pebuild`, so
:class:`emuefi.Emulator`'s default layout applies and an image built here runs
there without extra configuration.
"""

import os
import pathlib
import shutil
import subprocess

#: Flags that must not be dropped; see the module docstring.
COMPILE_FLAGS = (
    "-std=c11",
    "-mno-red-zone",
    "-ffreestanding",
    "-fshort-wchar",
    "-nostdlib",
    "-Wall",
    "-Wextra",
)

LINK_FLAGS = (
    "-Wl,--subsystem,10",
    "-Wl,-e,efi_main",
    "-Wl,--image-base,0x100000",
    "-Wl,--section-alignment,0x1000",
    "-Wl,--file-alignment,0x200",
)

#: Names a compiler is normally found under.
NAMES = ("gcc", "clang", "cc")


class BuildError(Exception):
    """The compiler was missing, rejected the source, or wrote nothing."""


def find_compiler(explicit=None):
    """Locate a C compiler, or return ``None``.

    Checked in order: the name the caller asked for, ``EMUEFI_CC``, the usual
    names on ``PATH``, then the portable kit ``tools/fetch_cc.py`` installs.
    The kit is last because a system compiler is normally the better one.
    """
    if explicit:
        found = shutil.which(explicit)
        if found:
            return found
        if pathlib.Path(explicit).exists():
            return explicit
        return None

    override = os.environ.get("EMUEFI_CC")
    if override:
        found = shutil.which(override)
        if found:
            return found
        if pathlib.Path(override).exists():
            return override

    for name in NAMES:
        found = shutil.which(name)
        if found:
            return found

    return _from_fetch_script()


def _from_fetch_script():
    """Ask ``tools/fetch_cc.py`` where it installed its kit, if it did."""
    import sys

    tools = pathlib.Path(__file__).resolve().parent.parent / "tools"
    if not (tools / "fetch_cc.py").exists():
        return None
    sys.path.insert(0, str(tools))
    try:
        import fetch_cc
    except ImportError:                              # pragma: no cover
        return None
    finally:
        sys.path.pop(0)
    found = fetch_cc.candidates(fetch_cc.INSTALL_ROOT)
    return str(found) if found else None


def build(source_path, output_path, compiler=None, extra_flags=()):
    """Compile ``source_path`` to a UEFI application at ``output_path``.

    Returns the output path. Raises :class:`BuildError` with the compiler's own
    diagnostics, because a link error about an undefined ``printf`` is a much
    better message than "build failed".
    """
    source_path = pathlib.Path(source_path)
    output_path = pathlib.Path(output_path)
    if not source_path.exists():
        raise BuildError("no such source: %s" % source_path)

    compiler = find_compiler(compiler)
    if compiler is None:
        raise BuildError(
            "no C compiler found. Install gcc or clang, set EMUEFI_CC, or run "
            "`python tools/fetch_cc.py` to fetch a portable one.")

    # The header has to be next to the source for ``#include "uefi.h"``. Write
    # it there rather than require the user to have run `uefi header`.
    workdir = source_path.parent
    header = workdir / "uefi.h"
    if not header.exists():
        from . import cheader
        header.write_text(cheader.generate(), encoding="utf-8")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    command = [compiler, *COMPILE_FLAGS, *LINK_FLAGS, *extra_flags,
               "-o", str(output_path), str(source_path)]
    built = subprocess.run(command, cwd=workdir, capture_output=True,
                           text=True, timeout=300)
    if built.returncode != 0:
        detail = (built.stderr or built.stdout or "").strip()
        raise BuildError("%s failed (%d):\n%s"
                         % (os.path.basename(compiler), built.returncode,
                            detail))
    if not output_path.exists():
        raise BuildError("the compiler reported success but wrote nothing")
    return output_path
