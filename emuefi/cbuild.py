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

import contextlib
import os
import pathlib
import shutil
import subprocess
import tempfile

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

#: Link flags for a mingw or Windows-hosted linker, which speaks PE.
LINK_FLAGS_MINGW = (
    "-Wl,--subsystem,10",
    "-Wl,-e,efi_main",
    "-Wl,--image-base,0x100000",
    "-Wl,--section-alignment,0x1000",
    "-Wl,--file-alignment,0x200",
    # A PE header carries a build timestamp. ld writes the current time into
    # TimeDateStamp, so two builds of the same source a second apart differ at
    # offset 0x88 and the output is not reproducible. Zero is a legal value --
    # it means "no timestamp" -- and makes the same input produce the same
    # bytes.
    "-Wl,--no-insert-timestamp",
)

#: ``IMAGE_BASE`` the PE header states, and the base the emulator's default
#: layout maps the image at.
IMAGE_BASE = 0x100000


def linker_script(base, output_format="elf64-x86-64"):
    """A link script that places the image the way a PE header expects.

    The first section goes at ``base + 0x1000`` -- an RVA of 0x1000, which is
    what ``SizeOfHeaders`` rounded to section alignment gives -- and each
    subsequent section starts on a page so the resulting PE has clean,
    page-aligned sections.

    Two details cost real time to find:

    * The addresses are **absolute**, not offsets from the base. A
      ``pei-x86-64`` script runs with the base already in force, so ``. =
      0x1000`` asks for a section *below* a 0x100000 base: ld prints "section
      below image base" for every section and the image's declared size becomes
      the whole address space.
    * ``OUTPUT_FORMAT`` has to be stated when the script is given with ``-T``,
      otherwise the default format and the default layout are both kept and the
      ``. =`` assignment is quietly overridden.
    """
    return """\
OUTPUT_FORMAT(%(fmt)s)
OUTPUT_ARCH(i386:x86-64)
ENTRY(efi_main)
SECTIONS
{
  . = %(start)#x;
  .text : { *(.text) *(.text.*) }
  . = ALIGN(0x1000);
  .rdata : { *(.rdata) *(.rdata.*) *(.rodata) *(.rodata.*) }
  . = ALIGN(0x1000);
  .data : { *(.data) *(.data.*) }
  . = ALIGN(0x1000);
  .pdata : { *(.pdata) *(.pdata.*) }
  . = ALIGN(0x1000);
  .xdata : { *(.xdata) *(.xdata.*) }
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
""" % {"fmt": output_format, "start": base + 0x1000}

#: Link flags for the ELF route. Only flags every ``ld`` understands.
LINK_FLAGS_ELF = (
    "-nostdlib",
    "-Wl,--build-id=none",
)

#: Names a compiler is normally found under.
NAMES = ("gcc", "clang", "cc")

#: Ceiling on a built image's declared size, in bytes. A UEFI application is
#: tens of kilobytes; the largest firmware binaries on a normal machine are a
#: couple of megabytes. Anything past this means the link placed sections at
#: addresses the image base does not cover -- which objcopy turns into a huge
#: declared size rather than an error.
MAX_IMAGE_SIZE = 64 * 1024 * 1024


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


def linker_can_emit_pe(compiler):
    """True when this compiler's linker accepts ``--subsystem``.

    Not a guess from ``os.name`` and not a guess from the target triple: a
    Linux gcc driving the host's ``ld.bfd`` has no PE emulation and rejects
    ``--subsystem`` as an unknown option, while a mingw gcc links PE in one
    step. Both are "gcc on the machine", and a CI container can hold either.

    The way to tell is to ask, with the smallest possible link. String
    matching on ``ld --version`` was tried and is worse: it reports the
    emulation only in some builds, and the failure it predicts is one the link
    itself would report anyway. A probe link costs a few milliseconds and
    cannot be wrong about the thing it is actually testing.
    """
    with tempfile.TemporaryDirectory(prefix="emuefi-probe-") as directory:
        workdir = pathlib.Path(directory)
        source = workdir / "probe.c"
        source.write_text("int f(void) { return 0; }\n", encoding="utf-8")
        target = workdir / "probe.efi"
        command = [compiler, "-nostdlib", "-Wl,--subsystem,10",
                   "-Wl,-e,f", "-o", str(target), str(source)]
        try:
            probe = _run(command, workdir, timeout=120)
        except (OSError, subprocess.SubprocessError):    # pragma: no cover
            return False
        return probe.returncode == 0


def objcopy_for(compiler):
    """The ``objcopy`` that goes with ``compiler``, or ``None``.

    Looks beside the compiler first: a mingw toolchain keeps its binutils
    together, and the copy on ``PATH`` may belong to a different target.
    """
    directory = pathlib.Path(compiler).resolve().parent
    for name in ("objcopy", "objcopy.exe"):
        candidate = directory / name
        if candidate.exists():
            return str(candidate)
    for name in ("objcopy", "llvm-objcopy"):
        found = shutil.which(name)
        if found:
            return found
    return None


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

    Two routes, chosen by what the linker can do:

    * a PE-capable linker (mingw, which is what a Windows host has) links the
      EFI image in one step;
    * everything else compiles to ELF and ``objcopy`` rewrites it to
      ``pei-x86-64``, which is how EDK2's own GCC toolchain does it.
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
    if linker_can_emit_pe(compiler):
        return _link_directly(compiler, source_path, output_path, workdir,
                              extra_flags)
    return _link_then_convert(compiler, source_path, output_path, workdir,
                              extra_flags)


def _link_directly(compiler, source_path, output_path, workdir, extra_flags):
    """One step: gcc compiles and links a PE image with subsystem 10."""
    command = [compiler, *COMPILE_FLAGS, *LINK_FLAGS_MINGW, *extra_flags,
               "-o", str(output_path), str(source_path)]
    _run_or_raise(command, workdir, output_path)
    _check_image(output_path)
    return output_path


def _link_then_convert(compiler, source_path, output_path, workdir,
                       extra_flags):
    """Two steps: ELF via gcc, then objcopy to ``pei-x86-64``.

    ``ld.bfd`` on a Linux host has no PE emulation, so the image is linked as
    ELF at the same virtual addresses and the container is rewritten. The
    ``--subsystem`` that mingw's ld takes as a link option is an objcopy option
    here.

    This only works when the *compiler* also targets ELF. A mingw gcc compiles
    ``.pdata`` with ``IMAGE_REL_AMD64_ADDR32NB`` relocations -- PE's 32-bit
    image-relative form -- and an ELF linker has no way to satisfy them, so the
    link fails with ``relocation truncated to fit``. That is not a fallback to
    paper over: it means the correct route for this toolchain is the other one,
    and ``linker_can_emit_pe`` should have said so.
    """
    target = _target_triple(compiler)
    if "mingw" in target or "windows" in target or "msvc" in target:
        raise BuildError(
            "this compiler (%s) targets %s but its linker does not accept "
            "--subsystem, so neither route can build an image. Use a mingw "
            "toolchain with PE linking, or a native Linux gcc."
            % (os.path.basename(compiler), target or "an unknown target"))

    objcopy = objcopy_for(compiler)
    if objcopy is None:
        raise BuildError(
            "this compiler's linker cannot emit PE directly (%s), and no "
            "objcopy was found to convert the ELF it produces. Install "
            "binutils, or use a mingw toolchain."
            % os.path.basename(compiler))

    # The ELF's sections must already sit at ``IMAGE_BASE + 0x1000``, not at
    # 0x1000. ``objcopy -O pei-x86-64 --image-base X`` computes each section's
    # RVA as ``p_vaddr - X``; linking at 0x1000 with a base of 0x100000
    # therefore produces an RVA of ``0x1000 - 0x100000``, which wraps to
    # 0xfff01000 -- an image that declares 4095 MiB and whose entry point is
    # nowhere near its own code. The image still *builds*, and every test of
    # its contents passes; only the declared size gives it away.
    elf = output_path.with_suffix(".elf")
    script = (workdir / "uefi.ld").resolve()
    script.write_text(linker_script(IMAGE_BASE), encoding="utf-8")
    command = [compiler, *COMPILE_FLAGS, *LINK_FLAGS_ELF,
               "-T", str(script), *extra_flags,
               "-o", str(elf), str(source_path)]
    _run_or_raise(command, workdir, elf)

    convert = [objcopy, "-O", "pei-x86-64", "--subsystem", "10",
               "--image-base", "%#x" % IMAGE_BASE, str(elf), str(output_path)]
    converted = _run(convert, workdir)
    with contextlib.suppress(OSError):
        elf.unlink()
    with contextlib.suppress(OSError):
        script.unlink()
    if converted.returncode != 0:
        raise BuildError("objcopy failed (%d):\n%s"
                         % (converted.returncode,
                            (converted.stderr or converted.stdout).strip()))
    if not output_path.exists():
        raise BuildError("objcopy reported success but wrote nothing")

    # The conversion is the step most likely to produce something that looks
    # like an image and is not one: objcopy rewrites the container but cannot
    # change whether the ELF's addresses made sense. Checking the result here
    # turns "it built, and then the emulator faulted on address 0x3ff00000"
    # into a message about the build.
    _check_image(output_path)
    return output_path


def _run_or_raise(command, workdir, expected):
    """Run a build command; turn any failure into a ``BuildError``."""
    built = _run(command, workdir)
    if built.returncode != 0:
        raise BuildError("%s failed (%d):\n%s"
                         % (os.path.basename(command[0]), built.returncode,
                            (built.stderr or built.stdout).strip()))
    if not expected.exists():
        raise BuildError("%s reported success but wrote nothing"
                         % os.path.basename(command[0]))


def _target_triple(compiler):
    """What ``compiler -dumpmachine`` says, lowercased. Empty when it fails."""
    try:
        probe = _run([compiler, "-dumpmachine"], pathlib.Path.cwd(),
                     timeout=60)
    except (OSError, subprocess.SubprocessError):    # pragma: no cover
        return ""
    return (probe.stdout or "").strip().lower()


def _run(command, workdir, timeout=300):
    """Run a build command and capture its output as text, safely.

    ``text=True`` alone decodes with the locale encoding, which on a
    Chinese-locale Windows is GBK -- so a compiler whose diagnostics contain a
    non-UTF-8 byte makes the *decoder* raise inside a reader thread, and the
    traceback replaces the compiler's message. The error being reported is
    usually the interesting one, so it is decoded as UTF-8 with replacement:
    a mojibake build error is recoverable, a lost one is not.
    """
    return subprocess.run(command, cwd=workdir, capture_output=True,
                          timeout=timeout, text=True,
                          encoding="utf-8", errors="replace")


def _check_image(path):
    """Reject an image whose header says it is not loadable.

    A build tool that reports success and writes something unusable is worse
    than one that fails, because the failure moves to whoever runs it next. The
    three properties checked are the ones firmware needs and that a wrong link
    gets wrong: the machine, the subsystem, and an entry point that lands
    inside the image.
    """
    from .pe import PEImage

    try:
        pe = PEImage(path.read_bytes(), source=str(path))
    except (OSError, ValueError) as exc:
        raise BuildError("the linker produced something that is not a PE "
                         "image: %s" % exc) from exc

    if pe.machine != 0x8664:
        raise BuildError("built a machine=0x%04x image, not x86-64"
                         % pe.machine)
    if pe.subsystem != 10:
        raise BuildError(
            "built a subsystem=%d image; firmware only loads 10 "
            "(EFI application)" % pe.subsystem)
    if not (0 < pe.entry < pe.size_of_image):
        raise BuildError(
            "the entry point RVA (0x%x) is outside the image (0x%x bytes); "
            "the link put the sections somewhere the image base does not "
            "cover" % (pe.entry, pe.size_of_image))

    # The size, not just the entry, is what a wrong link gets wrong -- and it
    # gets it wrong in a way the entry check cannot see, because both numbers
    # inflate together. ``objcopy`` on an ELF whose sections start at a
    # negative RVA produces an image claiming to be a gigabyte; the entry
    # "is inside it", so a positional test says fine. A real UEFI application
    # is small, and an image that reports more than 64 MiB is a broken link
    # rather than a large program.
    if pe.size_of_image > MAX_IMAGE_SIZE:
        low = min((s.vaddr for s in pe.sections), default=0)
        raise BuildError(
            "the linked image claims to be %.1f MiB (first section at RVA "
            "0x%x); a UEFI application that size is a broken link. objcopy "
            "takes SizeOfImage from the span of the sections it is given, so "
            "the link script did not pin the first section near 0x1000."
            % (pe.size_of_image / (1024 * 1024), low))
