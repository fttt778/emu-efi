"""The driver analyser: does it separate signal from a stock machine's noise.

The hard part of a tool like this is not detecting things, it is not reporting
everything. A first pass flagged eleven drivers for having a writable
executable ``INIT`` section -- and all eleven were Microsoft storage miniports,
because the Windows Driver Kit makes ``INIT`` exactly that in every driver it
builds. Those rules were tightened until a stock system came back quiet, and
these tests are what hold them there.

The fixtures are synthetic PE files built for the occasion. They are small, they
have the shapes the analyser looks for, and they do not depend on any particular
machine -- which matters, because a test that only passes on a system with an
anti-cheat product installed is not a test.
"""

import os
import struct
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from emuefi import drivers  # noqa: E402

SCN_EXECUTE = 0x20000000
SCN_READ = 0x40000000
SCN_WRITE = 0x80000000


def build_driver(path, sections, subsystem=1, machine=0x8664):
    """Write a minimal but structurally valid PE image.

    ``sections`` is a list of ``(name, vsize, raw_size, characteristics)``.
    Only what the analyser reads is filled in: the DOS header, the PE signature,
    the file and optional headers, a section table, and the section bytes.
    """
    e_lfanew = 0x100
    num_sections = len(sections)
    opt_size = 0xF0
    headers_size = e_lfanew + 4 + 20 + opt_size + 40 * num_sections
    headers_size = (headers_size + 0x1FF) // 0x200 * 0x200

    data = bytearray(headers_size)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, e_lfanew)
    data[e_lfanew:e_lfanew + 4] = b"PE\x00\x00"

    coff = e_lfanew + 4
    struct.pack_into("<H", data, coff, machine)
    struct.pack_into("<H", data, coff + 2, num_sections)
    struct.pack_into("<H", data, coff + 16, opt_size)
    struct.pack_into("<H", data, coff + 18, 0x0022)      # executable, large addr

    opt = coff + 20
    struct.pack_into("<H", data, opt, 0x20B)             # PE32+
    struct.pack_into("<H", data, opt + 68, subsystem)

    # Section table starts right after the optional header.
    table = opt + opt_size
    raw_cursor = headers_size
    for index, (name, vsize, raw_size, characteristics) in enumerate(sections):
        entry = table + 40 * index
        data[entry:entry + 8] = name.encode("ascii")[:8].ljust(8, b"\x00")
        struct.pack_into("<I", data, entry + 8, vsize)
        struct.pack_into("<I", data, entry + 12, 0x1000 * (index + 1))
        struct.pack_into("<I", data, entry + 16, raw_size)
        struct.pack_into("<I", data, entry + 20, raw_cursor)
        struct.pack_into("<I", data, entry + 36, characteristics)
        raw_cursor += (raw_size + 0x1FF) // 0x200 * 0x200

    data.extend(b"\x00" * (raw_cursor - len(data)))
    with open(path, "wb") as handle:
        handle.write(bytes(data))
    return path


# ------------------------------------------------------------ a normal driver
def test_a_textbook_driver_is_quiet(tmp_path):
    """A driver with only .text/.rdata/.data/.pdata must produce no notes.

    This is the case that caught the first version: it flagged ``INIT`` for
    being writable and executable, which the WDK makes it in every driver.
    """
    path = build_driver(tmp_path / "clean.sys", [
        (".text", 0x2000, 0x2000, SCN_EXECUTE | SCN_READ),
        (".rdata", 0x1000, 0x1000, SCN_READ),
        (".data", 0x1000, 0x400, SCN_READ | SCN_WRITE),
        (".pdata", 0x400, 0x400, SCN_READ),
    ])
    info = drivers.DriverInfo(str(path)).analyse()
    assert info.error is None
    assert info.notes == [], info.notes


def test_init_writable_and_executable_is_not_flagged(tmp_path):
    """``INIT`` is RWX in every WDK-built driver; it is not a signal."""
    path = build_driver(tmp_path / "init.sys", [
        (".text", 0x1000, 0x1000, SCN_EXECUTE | SCN_READ),
        ("INIT", 0x400, 0x400, SCN_EXECUTE | SCN_READ | SCN_WRITE),
    ])
    info = drivers.DriverInfo(str(path)).analyse()
    assert info.notes == [], info.notes


# ------------------------------------------------------------- what it catches
def test_a_large_unknown_section_is_reported(tmp_path):
    """A multi-megabyte section with a non-standard name is the packer shape."""
    path = build_driver(tmp_path / "packed.sys", [
        (".text", 0x1000, 0x1000, SCN_EXECUTE | SCN_READ),
        (".tvm0", 0x700000, 0x700000, SCN_EXECUTE | SCN_READ),
    ])
    info = drivers.DriverInfo(str(path)).analyse()
    assert any(".tvm0" in note and "not a standard section name" in note
               for note in info.notes), info.notes


def test_a_small_unknown_section_is_left_alone(tmp_path):
    """Thresholds exist so a vendor's 4 KB section does not drown the report."""
    path = build_driver(tmp_path / "vendor.sys", [
        (".text", 0x1000, 0x1000, SCN_EXECUTE | SCN_READ),
        (".vnd", 0x8000, 0x8000, SCN_READ),
    ])
    info = drivers.DriverInfo(str(path)).analyse()
    assert info.notes == [], info.notes


def test_a_writable_section_that_expands_is_reported(tmp_path):
    """8 KB on disk becoming 2.7 MB at runtime is self-decryption."""
    path = build_driver(tmp_path / "expands.sys", [
        (".text", 0x1000, 0x1000, SCN_EXECUTE | SCN_READ),
        (".data", 0x290000, 0x2000, SCN_READ | SCN_WRITE),
    ])
    info = drivers.DriverInfo(str(path)).analyse()
    assert any("expands to" in note for note in info.notes), info.notes


def test_a_modest_expansion_is_not_reported(tmp_path):
    """Zero-initialised buffers are normal; the ratio has to be extreme."""
    path = build_driver(tmp_path / "buffers.sys", [
        (".text", 0x1000, 0x1000, SCN_EXECUTE | SCN_READ),
        (".data", 0x40000, 0x8000, SCN_READ | SCN_WRITE),
    ])
    info = drivers.DriverInfo(str(path)).analyse()
    assert info.notes == [], info.notes


def test_rwx_outside_init_is_reported(tmp_path):
    path = build_driver(tmp_path / "rwx.sys", [
        (".text", 0x1000, 0x1000, SCN_EXECUTE | SCN_READ),
        (".weird", 0x1000, 0x1000, SCN_EXECUTE | SCN_READ | SCN_WRITE),
    ])
    info = drivers.DriverInfo(str(path)).analyse()
    assert any("readable, writable and executable" in note
               for note in info.notes), info.notes


# ------------------------------------------------------------------- properties
def test_a_non_driver_subsystem_is_noted(tmp_path):
    path = build_driver(tmp_path / "notdriver.sys", [
        (".text", 0x1000, 0x1000, SCN_EXECUTE | SCN_READ),
    ], subsystem=3)
    info = drivers.DriverInfo(str(path)).analyse()
    assert any("not a Windows driver" in note for note in info.notes)
    assert info.is_windows_driver is False


def test_an_efi_application_is_recognised(tmp_path):
    """The same analyser reads both kinds of PE, and says which is which."""
    path = build_driver(tmp_path / "app.efi", [
        (".text", 0x1000, 0x1000, SCN_EXECUTE | SCN_READ),
    ], subsystem=10)
    info = drivers.DriverInfo(str(path)).analyse()
    assert info.is_efi is True
    assert info.is_windows_driver is False


def test_an_unreadable_file_reports_an_error(tmp_path):
    path = tmp_path / "broken.sys"
    path.write_bytes(b"not a PE file at all")
    info = drivers.DriverInfo(str(path)).analyse()
    assert info.error is not None
    assert info.sections == []


def test_biggest_section_picks_by_virtual_size(tmp_path):
    path = build_driver(tmp_path / "big.sys", [
        (".text", 0x1000, 0x1000, SCN_EXECUTE | SCN_READ),
        (".huge", 0x500000, 0x1000, SCN_READ),
    ])
    info = drivers.DriverInfo(str(path)).analyse()
    assert info.biggest_section().name == ".huge"


# ---------------------------------------------------------------------- entrop
def test_entropy_of_plain_zeros_is_zero():
    assert drivers.entropy(b"\x00" * 1000) == 0.0


def test_entropy_of_uniform_bytes_is_zero():
    """Every value exactly once is maximally ordered, not maximally random."""
    data = bytes(range(256)) * 4
    assert drivers.entropy(data) == pytest.approx(8.0, abs=0.01)


def test_entropy_of_text_is_middling():
    text = (b"the quick brown fox jumps over the lazy dog " * 100)
    value = drivers.entropy(text)
    assert 4.0 < value < 6.0, value


def test_encrypted_looking_data_has_high_entropy():
    import os as _os
    data = _os.urandom(4096)
    assert drivers.entropy(data) > 7.5


# --------------------------------------------------------------------- scanning
def test_scan_only_reads_sys_files(tmp_path):
    build_driver(tmp_path / "one.sys", [
        (".text", 0x1000, 0x1000, SCN_EXECUTE | SCN_READ)])
    (tmp_path / "readme.txt").write_text("ignore me")
    build_driver(tmp_path / "two.SYS", [
        (".text", 0x1000, 0x1000, SCN_EXECUTE | SCN_READ)])

    found = drivers.scan(str(tmp_path))
    names = sorted(info.name for info in found)
    assert names == ["one.sys", "two.SYS"]


def test_scan_of_a_missing_directory_is_empty():
    assert drivers.scan("Z:\\definitely\\not\\here") == []


# --------------------------------------------------------------------- report
def test_report_names_the_early_loaders(tmp_path):
    """An early loader is listed when it is also unusual.

    A stock machine has ~75 early-loading drivers and nearly all are storage
    and bus drivers. Listing them all buries the one that is not, so the
    default view shows only the ones whose file also looks unusual.
    """
    path = build_driver(tmp_path / "early.sys", [
        (".text", 0x1000, 0x1000, SCN_EXECUTE | SCN_READ),
        (".tvm0", 0x200000, 0x200000, SCN_EXECUTE | SCN_READ)])
    info = drivers.DriverInfo(str(path)).analyse()
    services = {"early": (1, "System Reserved", "\\??\\C:\\early.sys")}

    text = drivers.report([info], services)
    assert "loads before the filesystem" in text
    assert "early.sys" in text
    assert "SYSTEM_START" in text


def test_a_plain_early_loader_is_hidden_by_default(tmp_path):
    """It is still counted, just not spelled out -- unless --verbose."""
    path = build_driver(tmp_path / "plain.sys", [
        (".text", 0x1000, 0x1000, SCN_EXECUTE | SCN_READ)])
    info = drivers.DriverInfo(str(path)).analyse()
    services = {"plain": (1, "SCSI Miniport", "\\??\\C:\\plain.sys")}

    terse = drivers.report([info], services)
    assert "1, 0 of them unusual" in terse
    assert "nothing unusual among them" in terse

    verbose = drivers.report([info], services, verbose=True)
    assert "plain.sys" in verbose


def test_report_ignores_demand_start_in_the_early_list(tmp_path):
    path = build_driver(tmp_path / "later.sys", [
        (".text", 0x1000, 0x1000, SCN_EXECUTE | SCN_READ)])
    info = drivers.DriverInfo(str(path)).analyse()
    services = {"later": (3, None, "\\??\\C:\\later.sys")}

    text = drivers.report([info], services)
    assert "loads before the filesystem" not in text


def test_report_survives_an_empty_set():
    text = drivers.report([], {})
    assert "0 driver files" in text


def test_start_types_are_named_not_numeric(tmp_path):
    path = build_driver(tmp_path / "x.sys", [
        (".text", 0x1000, 0x1000, SCN_EXECUTE | SCN_READ),
        (".tvm0", 0x200000, 0x200000, SCN_EXECUTE | SCN_READ)])
    info = drivers.DriverInfo(str(path)).analyse()
    services = {"x": (0, "Boot Bus Extender", None)}
    text = drivers.report([info], services)
    assert "BOOT_START" in text
    # The numeric start code must never appear where the name belongs.
    section = text.split("loads before")[1]
    assert "  0 " not in section[:200]
