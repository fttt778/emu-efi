"""Disassembly annotation and header generation.

The disassembler's whole value is naming the firmware call behind an indirect
``call qword ptr [reg+0xNN]``. So the tests here are mostly "did it name the
call, and did it name the *right* one": an annotation that confidently points
at the wrong function is worse than none, because the reader has no reason to
doubt it.

The header tests assert offsets by re-deriving them from the declared field
sizes, which is the check a C compiler would make if one were available here.
"""

import re

import pytest

from emuefi import cheader, disasm, pebuild


def _text_of(source, data=b"\x00" * 64):
    """Assemble and pull the text section back out, as the loader would."""
    layout = pebuild.build_ex(source, data=data)
    return layout.image[0x200:0x200 + layout.text_size]


def _calls(source, data=b"\x00" * 64):
    return [i.call for i in disasm.annotate(_text_of(source, data)) if i.call]


# ------------------------------------------------------------- parse_bytes
def test_parse_bytes_accepts_spaced_and_dense_hex():
    assert disasm.parse_bytes("4889d0") == b"\x48\x89\xd0"
    assert disasm.parse_bytes("48 89 d0") == b"\x48\x89\xd0"
    assert disasm.parse_bytes("0x48,0x89,0xd0") == b"\x48\x89\xd0"


def test_parse_bytes_reads_a_file(tmp_path):
    path = tmp_path / "dump.hex"
    path.write_text("4889d0\n", encoding="utf-8")
    assert disasm.parse_bytes("@" + str(path)) == b"\x48\x89\xd0"


def test_parse_bytes_rejects_garbage():
    with pytest.raises(ValueError):
        disasm.parse_bytes("not hex at all")
    with pytest.raises(ValueError):
        disasm.parse_bytes("")


def test_parse_bytes_rejects_odd_length():
    with pytest.raises(ValueError):
        disasm.parse_bytes("488")


# ------------------------------------------------------------- annotation
def test_resolves_conout_outputstring():
    """The canonical first program: SystemTable -> ConOut -> OutputString."""
    source = """
        sub rsp, 0x28
        mov rax, rdx
        mov rax, [rax+0x40]
        lea rdx, [__DATA__]
        mov rcx, rax
        call qword ptr [rax+0x08]
        add rsp, 0x28
        ret
    """
    assert _calls(source) == ["ConOut.OutputString"]


def test_resolves_runtime_getvariable():
    """Runtime Services, reached through SystemTable+0x58 then +0x48."""
    source = """
        sub rsp, 0x48
        mov r12, rdx
        mov rax, [r12+0x58]
        call qword ptr [rax+0x48]
        add rsp, 0x48
        ret
    """
    assert _calls(source) == ["RT.GetVariable"]


def test_resolves_boot_services_locateprotocol():
    source = """
        sub rsp, 0x38
        mov r12, rdx
        mov rax, [r12+0x60]
        call qword ptr [rax+0x140]
        add rsp, 0x38
        ret
    """
    assert _calls(source) == ["BS.LocateProtocol"]


def test_follows_the_table_across_a_callee_saved_register():
    """``mov r12, rdx`` then reuse r12 after a clobbering call."""
    source = """
        sub rsp, 0x48
        mov r12, rdx
        mov rax, [r12+0x60]
        call qword ptr [rax+0x40]
        mov rax, [r12+0x60]
        call qword ptr [rax+0x168]
        add rsp, 0x48
        ret
    """
    assert _calls(source) == ["BS.AllocatePool", "BS.SetMem"]


def test_unknown_offset_is_left_blank_not_guessed():
    """An offset with no method must not produce a name.

    Boot Services ends at 0x178: CreateEventEx sits at 0x170, so 0x178 is one
    past the last slot. Guessing here would send the reader to a real method
    that the code does not call.
    """
    source = """
        sub rsp, 0x38
        mov rax, rdx
        mov rax, [rax+0x60]
        call qword ptr [rax+0x178]
        add rsp, 0x38
        ret
    """
    assert _calls(source) == []


def test_direct_call_is_not_annotated():
    """A call to a relative address is not a firmware call."""
    assert _calls("    call 0x1000\n    ret\n") == []


def test_writing_a_register_voids_it():
    """After ``mov rax, 0`` the model must forget rax held ConOut.

    This is the failure mode that makes a naive model dangerous: carrying a
    stale pointer forward and confidently naming whatever the next ``[rax+8]``
    happens to hit.
    """
    source = """
        sub rsp, 0x38
        mov rax, rdx
        mov rax, [rax+0x40]
        mov rax, 0
        call qword ptr [rax+0x08]
        add rsp, 0x38
        ret
    """
    assert _calls(source) == []


def test_low_half_write_voids_the_pointer():
    """``mov eax, 0`` zeroes the upper bits, so rax no longer holds the table.

    Missing this is subtle: the register is "the same register" but its value
    is not the pointer any more.
    """
    source = """
        sub rsp, 0x38
        mov rax, rdx
        mov rax, [rax+0x60]
        mov eax, 0
        call qword ptr [rax+0x140]
        add rsp, 0x38
        ret
    """
    assert _calls(source) == []


def test_loaded_image_to_system_table_chain():
    """ImageHandle -> LoadedImage+0x10 -> SystemTable -> ConOut.

    Compiled code does this rather than trusting the entry ABI, so the model
    has to survive it.
    """
    source = """
        sub rsp, 0x38
        mov rax, rcx
        mov rax, [rax+0x10]
        mov rax, [rax+0x40]
        call qword ptr [rax+0x08]
        add rsp, 0x38
        ret
    """
    assert _calls(source) == ["ConOut.OutputString"]


def test_annotate_records_addresses_and_bytes():
    result = disasm.annotate(bytes.fromhex("4889d0c3"), base=0x1000)
    assert result[0].address == 0x1000
    assert result[0].hex == "4889d0"
    assert result[0].text == "mov rax, rdx"
    assert result[-1].text == "ret"


def test_describe_returns_a_string():
    text = disasm.describe(bytes.fromhex("4889d0c3"))
    assert "mov rax, rdx" in text


# ------------------------------------------------------------------ header
@pytest.fixture(scope="module")
def header():
    return cheader.generate()


def test_header_has_include_guard(header):
    assert header.count("#ifndef EMUEFI_UEFI_H") == 1
    assert header.count("#endif") >= 1
    assert header.rstrip().endswith("#endif /* EMUEFI_UEFI_H */")


def test_header_declares_the_core_types(header):
    for name in ("UINT64", "UINT32", "UINT16", "UINT8", "CHAR16", "BOOLEAN",
                 "EFI_STATUS", "EFI_HANDLE", "EFI_GUID"):
        assert re.search(r"\b%s\b" % name, header), "%s missing" % name


def test_header_has_no_duplicate_typedefs(header):
    """A repeated typedef is a compile error; this is the check without a compiler."""
    names = re.findall(r"^\} (\w+);", header, re.M)
    duplicates = {n for n in names if names.count(n) > 1}
    assert not duplicates, "duplicate typedefs: %r" % duplicates


def test_header_brace_balance(header):
    """Unbalanced braces mean the generator lost track of a struct."""
    stripped = re.sub(r"/\*.*?\*/", "", header, flags=re.S)
    assert stripped.count("{") == stripped.count("}"), (
        "%d open vs %d close" % (stripped.count("{"), stripped.count("}")))


def test_header_declares_every_boot_service_method(header):
    from emuefi import api
    for method in api.BOOT_SERVICES:
        if method.name == "Reserved":
            continue
        assert method.name in header, "BootServices.%s missing" % method.name


def test_header_declares_every_runtime_service_method(header):
    from emuefi import api
    for method in api.RUNTIME_SERVICES:
        assert method.name in header, "RuntimeServices.%s missing" % method.name


def test_header_declares_every_protocol_guid(header):
    from emuefi import api
    for protocol in api.PROTOCOLS.values():
        if protocol.struct is None:
            continue
        assert protocol.name in header, "%s missing" % protocol.name


def test_header_status_macros_are_negative_for_errors(header):
    """EFI_ERROR is `status < 0`, so error codes must have bit 63 set."""
    for name in ("EFI_NOT_FOUND", "EFI_INVALID_PARAMETER", "EFI_BUFFER_TOO_SMALL"):
        # Either the literal form or the shifted form is acceptable, but the
        # value must have the high bit.
        match = re.search(r"#define\s+%s\s+(.+)$" % name, header, re.M)
        assert match, "%s not defined" % name
        expression = match.group(1).strip()
        if expression.startswith("(") and "1ULL << 63" in expression:
            continue
        if "0ULL" in expression and name != "EFI_SUCCESS":
            raise AssertionError("%s is not negative: %s" % (name, expression))
        value = int(expression.replace("ULL", "").replace("(", "")
                    .replace(")", ""), 0)
        assert value >> 63 == 1, "%s does not set bit 63: 0x%x" % (name, value)


def test_guid_initializer_roundtrips():
    """The C initializer must reproduce the catalogue's GUID text."""
    from emuefi import api
    for protocol in api.PROTOCOLS.values():
        init = cheader.guid_initializer(protocol.guid)
        numbers = [int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]+)", init)]
        assert numbers[0] == int(protocol.guid[0:8], 16)
        assert numbers[1] == int(protocol.guid[9:13], 16)
        assert numbers[2] == int(protocol.guid[14:18], 16)
        tail = protocol.guid[19:].replace("-", "")
        assert [("%02x" % n) for n in numbers[3:]] == [
            tail[i:i + 2] for i in range(0, 16, 2)]


def test_guid_initializer_known_value():
    assert cheader.guid_initializer(
        "8be4df61-93ca-11d2-aa0d-00e098032b8c"
    ) == "{ 0x8be4df61, 0x93ca, 0x11d2, { 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c } }"


# The layout check that used to live here summed member widths from this
# file's own table of C type sizes and silently skipped any struct its regex
# failed to find -- which was all of them once the generator started emitting
# ``struct _Tag`` instead of a bare typedef. tests/test_cheader.py replaces it
# with a check that walks the catalogue's declared offsets, and separately
# parses the whole header as C99.
# --------------------------------------------------------------------- CLI
def test_cli_api_tables_runs(capsys):
    from emuefi import cli
    assert cli.main(["api", "tables"]) == 0
    out = capsys.readouterr().out
    assert "boot" in out and "runtime" in out
    assert "0x178" in out


def test_cli_api_tables_json(capsys):
    import json

    from emuefi import cli
    assert cli.main(["api", "tables", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert {row["table"] for row in data} == {"boot", "runtime"}
    boot = [row for row in data if row["table"] == "boot"][0]
    # 0x18 header plus 44 method slots: CreateEventEx is the last one.
    assert boot["header_size"] == "0x178"


def test_cli_api_struct_json(capsys):
    import json

    from emuefi import cli
    assert cli.main(["api", "struct", "EFI_TIME", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["name"] == "EFI_TIME"
    nanosecond = [f for f in data["fields"] if f["name"] == "Nanosecond"][0]
    assert nanosecond["offset"] == "0x08"


def test_cli_api_unknown_struct_is_an_error(capsys):
    from emuefi import cli
    assert cli.main(["api", "struct", "NOPE"]) == 2
    assert "no such struct" in capsys.readouterr().err


def test_cli_unknown_command_is_an_error(capsys):
    from emuefi import cli
    assert cli.main(["frobnicate"]) == 2
    assert "unknown command" in capsys.readouterr().err


def test_cli_build_and_inspect_roundtrip(tmp_path, capsys):
    from emuefi import cli
    source = tmp_path / "hello.asm"
    source.write_text(
        "    sub rsp, 0x28\n"
        "    add rsp, 0x28\n"
        "    xor rcx, rcx\n"
        "    ret\n", encoding="utf-8")
    output = tmp_path / "hello.efi"
    assert cli.main(["build", str(source), str(output)]) == 0
    assert output.is_file()

    capsys.readouterr()
    assert cli.main(["inspect", str(output)]) == 0
    text = capsys.readouterr().out
    assert "EFI application" in text
    assert ".text" in text


def test_cli_disasm_names_the_call(capsys):
    from emuefi import cli
    # mov rax,rdx; mov rax,[rax+0x40]; call [rax+8]; ret
    assert cli.main(["disasm", "4889d0488b4040ff5008c3"]) == 0
    out = capsys.readouterr().out
    assert "ConOut.OutputString" in out


def test_cli_missing_input_reports_instead_of_raising(capsys):
    """A bad path must produce a sentence on stderr, not a traceback.

    The CLI is meant to be called by scripts and agents; an unhandled
    FileNotFoundError is unparseable and says nothing about what to fix.
    """
    from emuefi import cli
    assert cli.main(["build", "does-not-exist.asm", "out.efi"]) == 1
    assert "cannot read" in capsys.readouterr().err


def test_cli_inspect_missing_file(capsys):
    from emuefi import cli
    assert cli.main(["inspect", "does-not-exist.efi"]) == 1
    assert "cannot read" in capsys.readouterr().err


def test_cli_disasm_rejects_bad_hex(capsys):
    from emuefi import cli
    assert cli.main(["disasm", "zzzz"]) == 2
    assert "not valid hex" in capsys.readouterr().err


def test_cli_build_rejects_bad_assembly(tmp_path, capsys):
    from emuefi import cli
    source = tmp_path / "bad.asm"
    source.write_text("    this is not an instruction\n", encoding="utf-8")
    assert cli.main(["build", str(source), str(tmp_path / "out.efi")]) == 1
    assert capsys.readouterr().err.strip(), "a failure must say something"
