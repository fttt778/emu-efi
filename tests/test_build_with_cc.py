"""Build a real UEFI application with a C compiler, and run it here.

The loop this closes
--------------------
Every example in this repository is written in x86-64 assembly assembled by
keystone. That was a deliberate choice -- it keeps the project self-contained
and reviewable -- but it meant the generated C header was never *used* by
anything. It was checked by pycparser and shipped, and it turned out to contain
a member declaration referring to a tag nobody defined. Nothing consumed the
header, so nothing noticed.

This module consumes it. It writes a small C program, compiles it against
``uefi header`` output with a real compiler, links a PE32+ EFI image, and hands
that image to the emulator. If the header's layouts are wrong, the program
either will not compile or will call a method at the wrong offset and the trace
shows it.

That makes three things true at once, each proved by the same run:

* the generated header compiles as C11 with warnings treated as errors;
* the compiler's layout of it matches the catalogue (``sizeof``/``offsetof``);
* a program built from it drives the fake firmware correctly.

None of these can be checked by reading the code, which is the point.
"""

import os
import pathlib
import tempfile

import pytest

from emuefi import Emulator, cbuild, cheader
from tests import ccprobe

#: A program that exercises the parts of the header whose layout is easiest to
#: get wrong: the system table's fixed offsets, ConOut reached through it, a
#: struct passed by pointer (EFI_INPUT_KEY), and a method table entry past the
#: fourth slot (SetCursorPosition at 0x28), which is only addressable if the
#: table layout is right.
SOURCE = r"""
#include <stdint.h>
#include "uefi.h"

/* A predictable sequence: two output calls with a cursor move between them.
 * If ConOut->SetCursorPosition is at the wrong offset the second string lands
 * somewhere else, and the rendered screen shows it. */
EFI_STATUS EFIAPI efi_main(EFI_HANDLE image, EFI_SYSTEM_TABLE *st)
{
    static CHAR16 first[]  = L"header ok\r\n";
    static CHAR16 second[] = L"second line\r\n";
    EFI_INPUT_KEY key;
    (void)image;

    st->ConOut->OutputString(st->ConOut, first);
    st->ConOut->SetCursorPosition(st->ConOut, 0, 3);
    st->ConOut->OutputString(st->ConOut, second);

    /* Touch a struct whose size and member offsets the catalogue states. */
    key.ScanCode = 0;
    key.UnicodeChar = L'A';
    if (key.UnicodeChar != L'A' || sizeof(EFI_INPUT_KEY) != 4) {
        return 1;
    }
    return 0;
}
"""

def compiler():
    """The C compiler to use, or ``None``. Same discovery as ``ccprobe``."""
    return ccprobe.CC


requires_cc = pytest.mark.skipif(
    compiler() is None,
    reason="no C compiler found; set EMUEFI_CC or run tools/fetch_cc.py")


def build(workdir, compiler_path=None):
    """Compile SOURCE with the shipped build path. Returns the image path.

    Deliberately calls :func:`emuefi.cbuild.build` rather than repeating its
    command line: this test is about the header *and* the builder the CLI
    exposes, and a local copy of the flags would keep passing after the shipped
    ones broke.

    ``-Werror`` is added here and not in ``cbuild``: a warning is a defect in a
    generated header, so the test is strict about it, while a user building
    their own program keeps the freedom to have warnings in their own code.
    """
    workdir = pathlib.Path(workdir)
    (workdir / "uefi.h").write_text(cheader.generate(), encoding="utf-8")
    source = workdir / "main.c"
    source.write_text(SOURCE, encoding="utf-8")
    image = workdir / "main.efi"
    try:
        return cbuild.build(source, image,
                            compiler=compiler_path or compiler(),
                            extra_flags=("-Werror",))
    except cbuild.BuildError as exc:
        raise AssertionError(
            "the compiler could not build a program against the generated "
            "header:\n%s" % exc) from exc


@requires_cc
def test_a_c_program_built_from_the_header_compiles():
    """-Wall -Wextra -Werror. A generated header must not need warnings muted."""
    with tempfile.TemporaryDirectory(prefix="emuefi-c-") as directory:
        image = build(directory)
        assert image.stat().st_size > 0


@requires_cc
def test_the_built_program_is_a_loadable_efi_application():
    from emuefi.pe import PEImage

    with tempfile.TemporaryDirectory(prefix="emuefi-c-") as directory:
        pe = PEImage(build(directory).read_bytes(), source="<gcc>")
    assert pe.machine == 0x8664
    assert pe.subsystem == 10
    assert pe.image_base == 0x100000
    assert pe.entry == 0x1000


@requires_cc
def test_the_built_program_runs_on_the_fake_firmware():
    """The end-to-end claim: C in, firmware calls out, correct screen."""
    with tempfile.TemporaryDirectory(prefix="emuefi-c-") as directory:
        image = build(directory).read_bytes()

    emu = Emulator(image, max_instructions=2_000_000).run()

    assert emu.fault is None, emu.fault
    assert emu.statuses_of("ConOut.OutputString"), "nothing was printed"
    assert all(status == 0 for status in emu.statuses_of("ConOut.OutputString"))

    # The program returns 0 only if its own checks passed.
    assert "header ok" in emu.screen, emu.screen
    assert "second line" in emu.screen, emu.screen
    # A plain `ret` from efi_main leaves the EFI_STATUS in RAX; it is reported
    # separately from BS.Exit's status, which this program never calls.
    assert emu.return_value == 0, emu.return_value
    assert emu.exit_code is None


@requires_cc
def test_the_program_drew_at_the_cursor_position_it_asked_for():
    """SetCursorPosition is slot 5 of ConOut, at 0x28.

    Reaching it correctly proves the catalogue's method offsets survived the
    trip into C, which is the part the earlier header checks could not cover:
    they measured structs, and this measures a method table in use.
    """
    with tempfile.TemporaryDirectory(prefix="emuefi-c-") as directory:
        image = build(directory).read_bytes()

    emu = Emulator(image, max_instructions=2_000_000).run()
    assert emu.fault is None, emu.fault

    rows = [line.rstrip() for line in emu.screen_lines]
    assert rows[0].strip() == "header ok", rows[:5]
    # The program asked for row 3, and the emulator's console is 25 rows.
    assert rows[3].strip() == "second line", rows[:6]


@requires_cc
def test_the_build_is_reproducible():
    """Two builds of the same source must produce identical images.

    Not a property of the header as such, but of the whole path: a build that
    varies would mean something time- or path-dependent leaked into the output,
    and then a failing test could not be reproduced from its inputs.

    The sleep is the point. A PE header carries TimeDateStamp and ld fills it
    with the current time, so a plain back-to-back pair of builds *usually*
    lands in the same second and agrees -- which is how this test passed for
    months while the output was not reproducible at all. Crossing a second
    boundary makes the defect visible every time instead of one run in a few
    hundred. It was CI's Windows 3.9 job that happened to cross one.
    """
    import time

    with tempfile.TemporaryDirectory(prefix="emuefi-c1-") as first, \
            tempfile.TemporaryDirectory(prefix="emuefi-c2-") as second:
        one = build(first).read_bytes()
        time.sleep(1.1)
        two = build(second).read_bytes()
    assert one == two


@requires_cc
def test_the_image_carries_no_build_timestamp():
    """TimeDateStamp must be zero: it is the one field that cannot be
    reproducible by construction.

    Checked directly as well as through the byte comparison, because the byte
    comparison needs a second boundary to be crossed to fail.
    """
    import struct

    with tempfile.TemporaryDirectory(prefix="emuefi-c-ts-") as directory:
        image = build(directory).read_bytes()
    e_lfanew = struct.unpack_from("<I", image, 0x3C)[0]
    coff = e_lfanew + 4
    timestamp = struct.unpack_from("<I", image, coff + 4)[0]
    assert timestamp == 0, (
        "PE TimeDateStamp is 0x%08x, not zero; two builds a second apart will "
        "differ" % timestamp)


def test_a_broken_header_would_stop_the_build():
    """Prove the guard has teeth: a header with a wrong field must fail.

    Without this, a change that silently made the build lenient would leave the
    tests above passing while checking less. The mutation is the same class of
    error the generator once shipped: an off-by-four in a struct the program
    reads.
    """
    if compiler() is None:
        pytest.skip("no C compiler")
    broken = SOURCE.replace("sizeof(EFI_INPUT_KEY) != 4",
                            "sizeof(EFI_INPUT_KEY) != 8")
    with tempfile.TemporaryDirectory(prefix="emuefi-c-neg-") as directory:
        workdir = pathlib.Path(directory)
        (workdir / "uefi.h").write_text(cheader.generate(), encoding="utf-8")
        source = workdir / "main.c"
        source.write_text(broken, encoding="utf-8")
        image = workdir / "main.efi"
        cbuild.build(source, image, compiler=compiler())
        contents = image.read_bytes()

    # It compiles, but it must report the mismatch at run time -- which is what
    # makes the assertion in the real test meaningful. The C program returns
    # from efi_main (a `ret`), so its result is in RAX at the halt address:
    # emu.return_value, not emu.exit_code, which is only set by BS.Exit.
    emu = Emulator(contents, max_instructions=2_000_000).run()
    assert emu.return_value is not None
    assert emu.return_value != 0, (
        "the mutated program returned success, so its self-check is not "
        "actually checking anything")


def test_the_compiler_search_is_reported():
    """Make it visible in the test output whether a compiler took part."""
    if compiler() is None:
        pytest.skip("no C compiler: the C build path was not exercised")
    assert os.path.basename(compiler()).lower().startswith(("gcc", "clang", "cc"))
