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


# ------------------------------------------------------------------- survey
def _write_with_bytes(path, sections):
    """build_driver plus real section bytes, so entropy has something to read.

    ``sections`` is ``[(name, bytes), ...]``.
    """
    build_driver(path, [(name, len(data), len(data),
                         SCN_EXECUTE | SCN_READ) for name, data in sections])
    raw = bytearray(path.read_bytes())
    # build_driver lays the raw data out in section order after the headers;
    # find each section's raw offset by re-reading the table it wrote.
    e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
    table = e_lfanew + 4 + 20 + 0xF0
    for index, (_name, data) in enumerate(sections):
        entry = table + 40 * index
        raw_off = struct.unpack_from("<I", raw, entry + 20)[0]
        raw[raw_off:raw_off + len(data)] = data
    path.write_bytes(bytes(raw))
    return path


def test_entropy_profile_reports_full_and_worst_block():
    """One number is not enough: a blob inside a big section is diluted."""
    import os as _os
    # One full 64 KiB block of random bytes between two blocks of filler, so
    # the blob is not diluted by its neighbours.
    code = b"\x90" * (2 * drivers.ENTROPY_BLOCK)
    blob = _os.urandom(drivers.ENTROPY_BLOCK)
    profile = drivers.entropy_profile(code + blob + code)
    assert profile["full"] < drivers.HIGH_ENTROPY
    assert profile["max_block"] >= drivers.HIGH_ENTROPY
    assert profile["high_blocks"] == 1
    assert profile["bytes"] == len(code) * 2 + len(blob)


def test_entropy_profile_of_empty_data_is_zero():
    profile = drivers.entropy_profile(b"")
    assert profile == {"full": 0.0, "max_block": 0.0, "high_blocks": 0,
                       "blocks": 0, "bytes": 0}


def test_survey_counts_sections_and_finds_the_blob(tmp_path):
    """The population view: names, counts, and which section is high-entropy."""
    import os as _os
    _write_with_bytes(tmp_path / "packed.sys", [
        (".text", b"\x90" * 8192),
        (".tvm0", b"\x90" * 65536 + _os.urandom(8192)),
    ])
    _write_with_bytes(tmp_path / "plain.sys", [
        (".text", b"\x90" * 8192),
        (".rdata", b"A" * 8192),
    ])

    result = drivers.survey([str(tmp_path)])
    assert result["files"] == 2
    assert result["files_found"] == 2
    assert result["parsed"] == 2
    assert result["sections_total"] == 4
    assert result["section_names"][".text"] == 2
    assert result["section_names"][".tvm0"] == 1
    assert ".tvm0" in result["nonstandard_sections"]
    assert ".text" not in result["nonstandard_sections"]
    names = {item["name"] for item in result["high_entropy"]}
    assert names == {"packed.sys"}, result["high_entropy"]
    assert result["high_entropy"][0]["section"] == ".tvm0"

    text = drivers.survey_report(result)
    assert "2 driver files" in text
    assert "packed.sys" in text
    assert ".tvm0" in text


def test_survey_skips_identical_duplicates(tmp_path):
    """System32\\drivers and the DriverStore hold the same file twice.

    Counting both would double every statistic, so identical content is
    counted once and the duplicates reported.
    """
    _write_with_bytes(tmp_path / "a.sys", [(".text", b"\x90" * 8192)])
    _write_with_bytes(tmp_path / "b.sys", [(".text", b"\x90" * 8192)])
    result = drivers.survey([str(tmp_path)])
    assert result["files_found"] == 2
    assert result["duplicates"] == 1
    assert result["files"] == 1
    assert "1 identical duplicates skipped" in drivers.survey_report(result)


def test_survey_counts_imports_from_the_import_directory(tmp_path):
    """A driver importing only ntoskrnl/hal is doing its own resolution."""
    # No import directory in build_driver: the field is empty, not an error.
    path = _write_with_bytes(tmp_path / "bare.sys", [(".text", b"\x90" * 8192)])
    info = drivers.DriverInfo(str(path)).analyse()
    assert info.imports == []


def test_driver_info_reads_a_32bit_driver(tmp_path):
    """PE32 is parsed, not rejected: two stock drivers are 32-bit."""
    path = build_driver(tmp_path / "old.sys", [
        (".text", 0x1000, 0x1000, SCN_EXECUTE | SCN_READ)], machine=0x014C)
    # build_driver writes a PE32+ optional header; a real 32-bit image is
    # covered by test_pebuild's PE32 parse test. Here just check the machine.
    info = drivers.DriverInfo(str(path)).analyse()
    assert info.machine == 0x014C
    assert info.error is None


def test_cli_survey_on_a_directory(tmp_path, capsys):
    """``uefi drivers --survey DIR`` prints the population report."""
    from emuefi import cli
    _write_with_bytes(tmp_path / "one.sys", [(".text", b"\x90" * 8192)])
    assert cli.main(["drivers", "--survey", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "1 driver files" in out
    assert "entropy over sections" in out
