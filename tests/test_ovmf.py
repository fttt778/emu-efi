"""Boot a FAT32 image built by ``emuefi.fat32`` on a real UEFI firmware.

Why this exists
---------------
``tests/test_fat32.py`` checks the image with an independent reader written
from the FAT specification. That is a strong check of the *format*, and it is
still not the thing a machine does: a real firmware also has to accept the
BPB fields it cares about, follow the cluster chain of ``\\EFI\\BOOT\\BOOTX64.EFI``,
load the PE image, and run its entry point.

So this test boots the image under QEMU with the EDK2 (OVMF) firmware that
comes with the portable QEMU kit, and asserts that the application's own
``ConOut->OutputString`` reached the serial console. It is the FAT32 writer's
counterpart to ``tests/test_real_images.py``: instead of an image this project
built being judged by somebody else's firmware, the image is judged by a real
firmware's loader.

The QEMU and OVMF files are large downloads (``tools/fetch_qemu.py``) and are
not committed. On a host without them the test skips and says why; CI skips it
too, since the runner does not fetch QEMU. Run it locally with::

    python tools/fetch_qemu.py
    pytest tests/test_ovmf.py
"""

import pathlib
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))

import run_ovmf  # noqa: E402

from emuefi import pebuild  # noqa: E402

requires_ovmf = pytest.mark.skipif(
    not run_ovmf.available(),
    reason="QEMU with OVMF firmware not found; run tools/fetch_qemu.py to "
           "enable this test")

#: A guest that prints one line and returns. The marker is ASCII so the serial
#: console (which is not UTF-16) shows it verbatim.
MARKER = "EMUEFI-OVMF-OK"
GUEST = """
    sub rsp, 0x28
    mov rax, [rdx+0x40]
    lea rdx, [__DATA__]
    mov rcx, rax
    call qword ptr [rax+0x08]
    add rsp, 0x28
    xor rcx, rcx
    ret
"""


def _hello_image():
    return pebuild.build(GUEST, data=pebuild.utf16z(MARKER + "\r\n"))


# ------------------------------------------------------------------ helpers
def test_strip_ansi_removes_ovmf_control_sequences():
    raw = "\x1b[2J\x1b[01;01H\x1b[=3hBdsDxe: starting\x1b[0m\r\n\x1b[?25lOK"
    assert run_ovmf.strip_ansi(raw) == "BdsDxe: starting\nOK"


def test_the_check_reports_both_halves():
    """--check must say whether QEMU and the firmware are both present.

    A check that only looked for QEMU would call the kit available on a host
    whose firmware files were removed, and the failure would then be a boot
    that never starts rather than a clear "not available".
    """
    proc = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "run_ovmf.py"), "--check", "--json"],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=30)
    import json
    info = json.loads(proc.stdout)
    assert set(info) >= {"qemu", "ovmf_code", "ovmf_vars", "available"}
    assert info["available"] is run_ovmf.available()
    if not run_ovmf.available():
        assert proc.returncode == 1


def test_a_missing_image_is_an_error_not_a_traceback(tmp_path):
    proc = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "run_ovmf.py"),
         str(tmp_path / "nope.img")],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=30)
    assert proc.returncode in (1, 2)
    assert "no such file" in proc.stderr or "not found" in proc.stderr


# ------------------------------------------------------------------- the boot
@requires_ovmf
def test_the_fat32_image_boots_on_a_real_firmware():
    """The end-to-end claim: an image from ``emuefi.fat32`` starts on OVMF.

    Nothing about the image is special-cased for QEMU: it is the same
    ``fat32.build(fat32.bootx64(...))`` that ``uefi image`` writes.
    """
    image = _hello_image()
    text, elapsed = run_ovmf.boot_efi_bytes(image, marker=MARKER, timeout=20)
    clean = run_ovmf.strip_ansi(text)
    assert MARKER in clean, (
        "the firmware did not print the guest's marker within %.1fs:\n%s"
        % (elapsed, clean[-2000:]))
    assert "BdsDxe" in clean, "no firmware boot log in the serial output"


@requires_ovmf
def test_the_firmware_log_names_the_boot_entry():
    """The serial log should show OVMF's BDS choosing the disk's BOOTX64.

    This is what tells a real boot apart from a stale serial file: the
    firmware's own boot manager reports the device it started from.
    """
    image = _hello_image()
    text, _elapsed = run_ovmf.boot_efi_bytes(image, marker=MARKER, timeout=20)
    clean = run_ovmf.strip_ansi(text)
    assert "BdsDxe" in clean
    assert "Boot0001" in clean or "UEFI Non-Block Boot Device" in clean


def test_available_is_false_for_a_root_without_qemu(tmp_path):
    """The check must not report a missing kit as present."""
    assert run_ovmf.available(str(tmp_path)) is False
    assert run_ovmf.find_qemu(str(tmp_path)) is None
    assert run_ovmf.firmware_files(str(tmp_path)) == (None, None)


@requires_ovmf
def test_the_tool_boots_an_efi_file_and_finds_its_marker(tmp_path):
    """The CLI path: an .efi is wrapped by emuefi.fat32, booted, and the
    marker reported. This is the command a person would run by hand."""
    efi = tmp_path / "hello.efi"
    efi.write_bytes(_hello_image())
    proc = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "run_ovmf.py"),
         "--marker", MARKER, "--timeout", "20", str(efi)],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=60)
    assert proc.returncode == 0, proc.stdout[-1000:] + proc.stderr[-500:]
    assert "found" in proc.stdout
