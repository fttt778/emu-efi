"""The C build path on its own, without the header questions around it.

``tests/test_build_with_cc.py`` is about whether the generated header is
correct; it builds a program to find out. This file is about the builder: does
it find a compiler, does it report a failure usefully, does it refuse to claim
success when it produced nothing.

The distinction matters because the builder is what ``uefi build --cc``
exposes. A builder that swallowed a compiler error and left an old image in
place would make the CLI lie while every header test still passed.
"""

import pathlib
import tempfile

import pytest

from emuefi import cbuild

CC = cbuild.find_compiler()
requires_cc = pytest.mark.skipif(
    CC is None,
    reason="no C compiler found; set EMUEFI_CC or run tools/fetch_cc.py")

MINIMAL = r"""
#include <stdint.h>
#include "uefi.h"
EFI_STATUS EFIAPI efi_main(EFI_HANDLE image, EFI_SYSTEM_TABLE *st)
{
    (void)image;
    (void)st;
    return 0;
}
"""

BROKEN = "this is not C at all\n"


def test_the_compiler_search_returns_a_path_or_nothing():
    """Never a wrong path, never an exception: ``None`` means "try elsewhere"."""
    assert CC is None or pathlib.Path(CC).exists()
    assert cbuild.find_compiler("definitely-not-a-compiler") is None


def test_an_explicit_compiler_that_does_not_exist_is_reported():
    with pytest.raises(cbuild.BuildError):
        cbuild.build("nope.c", "nope.efi", compiler="definitely-not-a-compiler")


def test_a_missing_source_is_reported_by_name():
    with pytest.raises(cbuild.BuildError) as caught:
        cbuild.build("no-such-file.c", "out.efi", compiler=CC or "gcc")
    assert "no-such-file.c" in str(caught.value)


@requires_cc
def test_a_minimal_program_builds():
    with tempfile.TemporaryDirectory(prefix="emuefi-cb-") as directory:
        workdir = pathlib.Path(directory)
        source = workdir / "main.c"
        source.write_text(MINIMAL, encoding="utf-8")
        image = cbuild.build(source, workdir / "main.efi", compiler=CC)
        assert image.exists()
        assert image.stat().st_size > 512


@requires_cc
def test_the_header_is_written_next_to_the_source_when_absent():
    """``uefi build --cc`` must work from a bare directory.

    Requiring the user to run ``uefi header > uefi.h`` first would be a papercut
    that looks like a bug the first time it happens.
    """
    with tempfile.TemporaryDirectory(prefix="emuefi-cb-") as directory:
        workdir = pathlib.Path(directory)
        source = workdir / "main.c"
        source.write_text(MINIMAL, encoding="utf-8")
        assert not (workdir / "uefi.h").exists()
        cbuild.build(source, workdir / "main.efi", compiler=CC)
        assert (workdir / "uefi.h").exists()
        assert "EFI_SYSTEM_TABLE" in (workdir / "uefi.h").read_text(
            encoding="utf-8")


@requires_cc
def test_an_existing_header_is_not_overwritten():
    """A user who wrote their own uefi.h keeps it."""
    with tempfile.TemporaryDirectory(prefix="emuefi-cb-") as directory:
        workdir = pathlib.Path(directory)
        marker = "/* the user's own header */\n"
        (workdir / "uefi.h").write_text(marker, encoding="utf-8")
        source = workdir / "main.c"
        source.write_text(MINIMAL, encoding="utf-8")
        # It will not compile against that, which is the point: the builder
        # must not silently replace the file to make it work.
        with pytest.raises(cbuild.BuildError):
            cbuild.build(source, workdir / "main.efi", compiler=CC)
        assert (workdir / "uefi.h").read_text(encoding="utf-8") == marker


@requires_cc
def test_a_compile_error_surfaces_the_compiler_message():
    """The message is the evidence; "build failed" is not."""
    with tempfile.TemporaryDirectory(prefix="emuefi-cb-") as directory:
        workdir = pathlib.Path(directory)
        source = workdir / "main.c"
        source.write_text(BROKEN, encoding="utf-8")
        with pytest.raises(cbuild.BuildError) as caught:
            cbuild.build(source, workdir / "main.efi", compiler=CC)
    message = str(caught.value)
    assert "error" in message.lower(), message


@requires_cc
def test_an_undefined_symbol_fails_the_link():
    """There is no libc behind this, so a call to printf must not link.

    Silent success here would ship an image that crashes on its first line of
    output, which is worse than a build error.
    """
    with tempfile.TemporaryDirectory(prefix="emuefi-cb-") as directory:
        workdir = pathlib.Path(directory)
        source = workdir / "main.c"
        source.write_text(
            '#include <stdint.h>\n#include "uefi.h"\n'
            "EFI_STATUS EFIAPI efi_main(EFI_HANDLE i, EFI_SYSTEM_TABLE *s)\n"
            "{ (void)i; (void)s; return printf(\"hi\"); }\n",
            encoding="utf-8")
        with pytest.raises(cbuild.BuildError):
            cbuild.build(source, workdir / "main.efi", compiler=CC)


@requires_cc
def test_the_produced_image_has_the_subsystem_firmware_needs():
    """10 is IMAGE_SUBSYSTEM_EFI_APPLICATION. Anything else is not loadable."""
    from emuefi.pe import PEImage

    with tempfile.TemporaryDirectory(prefix="emuefi-cb-") as directory:
        workdir = pathlib.Path(directory)
        source = workdir / "main.c"
        source.write_text(MINIMAL, encoding="utf-8")
        image = cbuild.build(source, workdir / "main.efi", compiler=CC)
        pe = PEImage(image.read_bytes(), source=str(image))
    assert pe.machine == 0x8664
    assert pe.subsystem == 10


# ------------------------------------------------------- rejecting the output
@requires_cc
def test_a_bloated_image_is_rejected():
    """A build that reports success and writes an unusable image is worse than
    one that fails: the failure moves to whoever runs it next.

    The case that produced this check: converting an ELF whose sections sit at
    addresses the image base cannot cover yields a PE claiming to be a gigabyte.
    The entry point *is* inside that claimed size, so a positional test passes
    and the emulator then faults a gigabyte away from anything.
    """
    import struct

    with tempfile.TemporaryDirectory(prefix="emuefi-cb-") as directory:
        workdir = pathlib.Path(directory)
        source = workdir / "main.c"
        source.write_text(MINIMAL, encoding="utf-8")
        image = cbuild.build(source, workdir / "main.efi", compiler=CC)
        data = bytearray(image.read_bytes())

    # Inflate SizeOfImage, exactly as a bad link does.
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    opt = e_lfanew + 24
    struct.pack_into("<I", data, opt + 56, 0x3FF00000)
    inflated = pathlib.Path(tempfile.mkdtemp(prefix="emuefi-cb-bad-"))
    target = inflated / "bad.efi"
    target.write_bytes(bytes(data))
    try:
        with pytest.raises(cbuild.BuildError) as caught:
            cbuild._check_image(target)
        assert "broken link" in str(caught.value).lower()
    finally:
        import shutil
        shutil.rmtree(inflated, ignore_errors=True)


@requires_cc
def test_a_non_pe_file_is_rejected():
    with tempfile.TemporaryDirectory(prefix="emuefi-cb-") as directory:
        target = pathlib.Path(directory) / "not.efi"
        target.write_bytes(b"this is not an image at all")
        with pytest.raises(cbuild.BuildError):
            cbuild._check_image(target)


@requires_cc
def test_the_pe_probe_agrees_with_what_the_build_does():
    """If the probe says direct linking works, a direct build must work.

    The probe and the build used to be independent guesses about the linker.
    This ties them together: whichever route the probe selects is the route the
    build takes, and it must produce an image.
    """
    with tempfile.TemporaryDirectory(prefix="emuefi-cb-") as directory:
        workdir = pathlib.Path(directory)
        source = workdir / "main.c"
        source.write_text(MINIMAL, encoding="utf-8")
        image = cbuild.build(source, workdir / "main.efi", compiler=CC)
        assert image.exists() and image.stat().st_size > 512
