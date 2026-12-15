"""Runtime Services: the variable store and the table shape.

The guest programs here go through the real protocol path -- read the
SystemTable, dereference ``RuntimeServices``, call the function pointer at the
documented offset -- because a test that calls ``h_rt_get_variable`` directly
would pass even if the table pointed somewhere else. Two of the bugs this file
locks down were exactly that kind: the table was built with a wrong signature
and wrong GUIDs, and nothing noticed because no test read the tables the way a
firmware consumer does.

GUIDs are asserted against their canonical text form, hard-coded here from the
UEFI specification / edk2 headers, never against ``emuefi.constants``. Asserting
a constant against itself is how the wrong GUIDs survived in the first place.
"""

import pytest

from emuefi import Emulator, FakeVolume, pebuild
from emuefi import constants as C

RT_GET_VARIABLE = 0x48
RT_SET_VARIABLE = 0x58
RT_GET_NEXT_VARIABLE_NAME = 0x50
RT_QUERY_VARIABLE_INFO = 0x80

NV = C.EFI_VARIABLE_NON_VOLATILE
BS = C.EFI_VARIABLE_BOOTSERVICE_ACCESS
RT = C.EFI_VARIABLE_RUNTIME_ACCESS
APPEND = C.EFI_VARIABLE_APPEND_WRITE


@pytest.fixture
def emu():
    return Emulator(pebuild.build("    ret\n"), volumes=[FakeVolume("FS0")])


def rt_ptr(emu, offset):
    """The function pointer a guest would load from RuntimeServices+offset."""
    return emu.read_u64(emu.runtime_services + offset)


# ------------------------------------------------------------------ table shape
def test_runtime_services_signature_is_runtserv(emu):
    """'RUNTSERV' little-endian. Was 'INREVERT', which is not any real signature."""
    assert emu.read_u64(emu.runtime_services + 0x00) == 0x56524553544E5552


def test_runtime_services_header_fields(emu):
    assert emu.read_u32(emu.runtime_services + 0x08) == 0x00010000  # Revision
    # QueryVariableInfo is the last method, at 0x80, so the table is 0x88.
    assert emu.read_u32(emu.runtime_services + 0x0C) == 0x88
    assert emu.read_u32(emu.runtime_services + 0x10) == 0        # CRC32
    assert emu.read_u32(emu.runtime_services + 0x14) == 0        # Reserved


def test_runtime_services_methods_start_after_the_header(emu):
    """GetTime is at 0x18: a 24-byte header, not the 32-bit-style 8-byte one.

    Getting this wrong shifts every method by one slot, so a guest calling
    GetVariable would land in ConvertPointer and return success without ever
    reading a variable.
    """
    assert rt_ptr(emu, 0x18) != 0, "GetTime must be populated"
    assert emu.read_u32(emu.runtime_services + 0x10) == 0, "0x10 is CRC32"
    # 0x0C is HeaderSize, not a pointer. Read it as u32; reading eight bytes
    # there would span HeaderSize and CRC32 and prove nothing.
    assert emu.read_u32(emu.runtime_services + 0x0C) == 0x88


def test_runtime_services_unsupported_methods_are_stubs_but_present(emu):
    """Hardware-dependent services return EFI_UNSUPPORTED, not a null pointer.

    A null slot makes a guest dereference 0 and die; an explicit stub lets it
    take the error path it already has.
    """
    for offset in (0x20, 0x28, 0x30, 0x60, 0x70, 0x78):
        assert rt_ptr(emu, offset) != 0, "slot 0x%x must not be null" % offset


def test_system_table_points_at_the_runtime_table(emu):
    """SystemTable->RuntimeServices is at 0x58."""
    assert emu.read_u64(0x0 + emu.system_table + 0x58) == emu.runtime_services


# ------------------------------------------------------------------------ GUIDs
CANONICAL_GUIDS = {
    "GUID_LOADED_IMAGE": "5b1b31a1-9562-11d2-8e3f-00a0c969723b",
    "GUID_SIMPLE_FILE_SYSTEM": "964e5b22-6459-11d2-8e39-00a0c969723b",
    "GUID_DEVICE_PATH": "09576e91-6d3f-11d2-8e39-00a0c969723b",
    "GUID_FILE_INFO": "09576e92-6d3f-11d2-8e39-00a0c969723b",
    "GUID_GRAPHICS_OUTPUT": "9042a9de-23dc-4a38-96fb-7aded080516a",
    "GUID_SIMPLE_NETWORK": "a19832b9-ac25-11d3-9a2d-0090273fc14d",
    "GUID_SIMPLE_TEXT_OUTPUT": "387477c2-69c7-11d2-8e39-00a0c969723b",
    "GUID_GLOBAL_VARIABLE": "8be4df61-93ca-11d2-aa0d-00e098032b8c",
}


@pytest.mark.parametrize("name,expected", sorted(CANONICAL_GUIDS.items()))
def test_guid_matches_the_specification(name, expected):
    assert C.guid_str(getattr(C, name)) == expected


def test_guid_str_rejects_wrong_length():
    assert "invalid-guid" in C.guid_str(b"\x00" * 15)


def test_guid_bytes_roundtrips_through_guid_str():
    """The two representations must agree, or a test builds an unreachable GUID."""
    for text in CANONICAL_GUIDS.values():
        assert C.guid_str(C.guid_bytes(text)) == text


def test_handle_protocol_finds_gop_by_its_real_guid(emu):
    """The consequence of a wrong GUID, expressed as a behaviour.

    ``_interface_for`` compares the guest's GUID against the emulator's
    constants. While ``GUID_GRAPHICS_OUTPUT`` was wrong, this call returned
    EFI_NOT_FOUND for a protocol the emulator otherwise models fully.
    """
    real_gop = C.guid_bytes("9042a9de-23dc-4a38-96fb-7aded080516a")
    guid_p = emu.alloc(16)
    emu.write(guid_p, real_gop)
    out_p = emu.alloc(8)
    emu.write_u64(out_p, 0)

    iface = emu._interface_for(emu.app_handle, real_gop)
    assert iface == emu.gop_protocol, "real GOP GUID must resolve"
    assert emu._interface_for(emu.app_handle, emu.read(guid_p, 16)) == iface


def test_handle_protocol_finds_snp_by_its_real_guid(emu):
    real_snp = C.guid_bytes("a19832b9-ac25-11d3-9a2d-0090273fc14d")
    assert emu._interface_for(emu.app_handle, real_snp) == emu.snp_protocol


# ------------------------------------------------------------ variable services
SET_VAR_ASM = """
    sub rsp, 0x48
    mov r12, rdx                     # SystemTable
    mov rax, [r12+0x58]              # RuntimeServices
    # SetVariable(name, &guid, attrs, size, data)
    lea rcx, [__DATA__+0]            # name
    lea rdx, [__DATA__+64]           # vendor guid
    mov r8,  [__DATA__+80]           # attributes
    mov r9,  [__DATA__+88]           # size
    lea r10, [__DATA__+96]           # data
    mov [rsp+0x20], r10
    call qword ptr [rax+0x58]
    add rsp, 0x48
    ret
"""

GET_VAR_ASM = """
    sub rsp, 0x48
    mov r12, rdx
    mov rax, [r12+0x58]
    # GetVariable(name, &guid, &attrs, &size, data)
    lea rcx, [__DATA__+0]
    lea rdx, [__DATA__+64]
    lea r8,  [__DATA__+80]           # attrs out
    lea r9,  [__DATA__+88]           # size in/out
    lea r10, [__DATA__+192]          # data out
    mov [rsp+0x20], r10
    call qword ptr [rax+0x48]
    add rsp, 0x48
    ret
"""

NAME = pebuild.utf16z("TestVar")
VENDOR = C.GUID_GLOBAL_VARIABLE


def _set_var_data(attrs, payload):
    """Lay the arguments out where SET_VAR_ASM expects them."""
    return (NAME.ljust(64, b"\x00")
            + VENDOR
            + pebuild.qword(attrs)
            + pebuild.qword(len(payload))
            + payload)


def _get_var_data(size, attrs_slot=0):
    return (NAME.ljust(64, b"\x00")
            + VENDOR
            + pebuild.qword(attrs_slot)
            + pebuild.qword(size)
            + b"\x00" * 96)


def test_set_then_get_roundtrips_through_the_protocol():
    """A guest program writes a variable through RuntimeServices+0x58.

    Driving the real function pointer is the point: a table with the wrong
    offset would call some other service and this would fail, while a test
    calling ``h_rt_set_variable`` directly would still pass.
    """
    payload = b"\xde\xad\xbe\xef"
    emu = Emulator(
        pebuild.build(SET_VAR_ASM,
                      data=_set_var_data(NV | BS | RT, payload))).run()
    assert emu.fault is None, emu.fault
    assert ("RT.SetVariable", C.EFI_SUCCESS) in emu.trace
    assert emu.variable_writes == 1
    assert list(emu.variables.values())[0][1] == payload


def test_guest_reads_a_preloaded_variable_through_the_protocol():
    """The mirror of the write path: a guest loads GetVariable from the table.

    Without this, a wrong RT_GET_VARIABLE offset would leave the write test
    passing and only the read path broken -- which is the failure a bootloader
    hits first, since it reads BootOrder before it ever writes anything.
    """
    payload = b"Boot0000"
    emu = Emulator(pebuild.build(GET_VAR_ASM, data=_get_var_data(64)))
    emu.variables[(VENDOR, "TestVar")] = (NV | BS | RT, payload)
    emu.run()

    assert emu.fault is None, emu.fault
    assert ("RT.GetVariable", C.EFI_SUCCESS) in emu.trace
    assert emu.variable_reads == 1

    # The guest left the result at __DATA__+192; read the size slot it also
    # updated at __DATA__+88.
    data_addr = pebuild.build_ex(GET_VAR_ASM, data=_get_var_data(64)).data_address
    assert emu.read_u64(data_addr + 88) == len(payload)
    assert emu.read(data_addr + 192, len(payload)) == payload
    # Attributes come back through __DATA__+80.
    assert emu.read_u32(data_addr + 80) == NV | BS | RT


def test_get_variable_reads_back_the_bytes(emu):
    emu.variables[(VENDOR, "TestVar")] = (NV | BS | RT, b"hello")

    name_p = emu.put_utf16("TestVar")
    guid_p = emu.alloc(16)
    emu.write(guid_p, VENDOR)
    attrs_p = emu.alloc(4)
    size_p = emu.alloc(8)
    emu.write_u64(size_p, 64)
    data_p = emu.alloc(64)

    status = emu._call_rt(emu.h_rt_get_variable,
                          name_p, guid_p, attrs_p, size_p, data_p)
    assert status == C.EFI_SUCCESS
    assert emu.read(data_p, 5) == b"hello"
    assert emu.read_u64(size_p) == 5
    assert emu.read_u32(attrs_p) == NV | BS | RT


def test_get_variable_missing_returns_not_found(emu):
    name_p = emu.put_utf16("Nope")
    guid_p = emu.alloc(16)
    emu.write(guid_p, VENDOR)
    size_p = emu.alloc(8)
    emu.write_u64(size_p, 64)
    status = emu._call_rt(emu.h_rt_get_variable,
                          name_p, guid_p, 0, size_p, emu.alloc(64))
    assert status == C.EFI_NOT_FOUND


def test_get_variable_size_only_query(emu):
    """Data == NULL with a too-small size is the size probe: TOO_SMALL + size.

    Spec 8.2.1 is specific here: Data == NULL is only legal while DataSize is
    too small. Firmware that returns EFI_SUCCESS makes callers skip the second
    call and read an empty buffer.
    """
    emu.variables[(VENDOR, "TestVar")] = (NV | BS | RT, b"12345678")
    name_p = emu.put_utf16("TestVar")
    guid_p = emu.alloc(16)
    emu.write(guid_p, VENDOR)
    size_p = emu.alloc(8)
    emu.write_u64(size_p, 0)

    status = emu._call_rt(emu.h_rt_get_variable,
                          name_p, guid_p, 0, size_p, 0)
    assert status == C.EFI_BUFFER_TOO_SMALL
    assert emu.read_u64(size_p) == 8


def test_get_variable_null_data_with_large_size_is_invalid(emu):
    """Data == NULL but DataSize big enough: nothing to complain about the size,
    so the complaint is about Data."""
    emu.variables[(VENDOR, "TestVar")] = (NV | BS | RT, b"12")
    name_p = emu.put_utf16("TestVar")
    guid_p = emu.alloc(16)
    emu.write(guid_p, VENDOR)
    size_p = emu.alloc(8)
    emu.write_u64(size_p, 64)

    status = emu._call_rt(emu.h_rt_get_variable,
                          name_p, guid_p, 0, size_p, 0)
    assert status == C.EFI_INVALID_PARAMETER


def test_get_variable_small_buffer_reports_size_and_writes_nothing(emu):
    """The classic two-call pattern: too small, then retry with the real size."""
    emu.variables[(VENDOR, "TestVar")] = (NV | BS | RT, b"0123456789")
    name_p = emu.put_utf16("TestVar")
    guid_p = emu.alloc(16)
    emu.write(guid_p, VENDOR)
    size_p = emu.alloc(8)
    emu.write_u64(size_p, 4)
    data_p = emu.alloc(16)
    emu.write(data_p, b"\xAA" * 16)

    status = emu._call_rt(emu.h_rt_get_variable,
                          name_p, guid_p, 0, size_p, data_p)
    assert status == C.EFI_BUFFER_TOO_SMALL
    assert emu.read_u64(size_p) == 10
    assert emu.read(data_p, 16) == b"\xAA" * 16, "must not write a partial value"


def test_set_variable_zero_size_deletes(emu):
    emu.variables[(VENDOR, "TestVar")] = (NV | BS | RT, b"x")
    name_p = emu.put_utf16("TestVar")
    guid_p = emu.alloc(16)
    emu.write(guid_p, VENDOR)

    status = emu._call_rt(emu.h_rt_set_variable,
                          name_p, guid_p, NV | BS | RT, 0, 0)
    assert status == C.EFI_SUCCESS
    assert (VENDOR, "TestVar") not in emu.variables


def test_set_variable_append_concatenates(emu):
    emu.variables[(VENDOR, "TestVar")] = (NV | BS | RT, b"abc")
    name_p = emu.put_utf16("TestVar")
    guid_p = emu.alloc(16)
    emu.write(guid_p, VENDOR)
    data_p = emu.alloc(8)
    emu.write(data_p, b"def")

    status = emu._call_rt(emu.h_rt_set_variable,
                          name_p, guid_p, NV | BS | RT | APPEND, 3, data_p)
    assert status == C.EFI_SUCCESS
    assert emu.variables[(VENDOR, "TestVar")][1] == b"abcdef"


def test_set_variable_runtime_without_bootservice_is_rejected(emu):
    """Spec 8.2.3: RUNTIME_ACCESS requires BOOTSERVICE_ACCESS."""
    name_p = emu.put_utf16("TestVar")
    guid_p = emu.alloc(16)
    emu.write(guid_p, VENDOR)
    data_p = emu.alloc(4)
    status = emu._call_rt(emu.h_rt_set_variable,
                          name_p, guid_p, NV | RT, 4, data_p)
    assert status == C.EFI_INVALID_PARAMETER


def test_get_variable_hides_bootservice_only_after_exit_boot_services(emu):
    """A boot-services-only variable disappears once runtime begins.

    This is the difference between "the variable is gone" and "you may no longer
    read it", and code that ignores it reads a stale boot config.
    """
    key = (VENDOR, "BootOnly")
    emu.variables[key] = (NV | BS, b"secret")
    name_p = emu.put_utf16("BootOnly")
    guid_p = emu.alloc(16)
    emu.write(guid_p, VENDOR)
    size_p = emu.alloc(8)

    emu.write_u64(size_p, 32)
    assert emu._call_rt(emu.h_rt_get_variable, name_p, guid_p, 0, size_p,
                        emu.alloc(32)) == C.EFI_SUCCESS

    emu.exited = True                       # ExitBootServices has happened
    emu.write_u64(size_p, 32)
    assert emu._call_rt(emu.h_rt_get_variable, name_p, guid_p, 0, size_p,
                        emu.alloc(32)) == C.EFI_NOT_FOUND


# ------------------------------------------------------------------ enumeration
def test_get_next_variable_name_walks_the_store(emu):
    emu.variables[(VENDOR, "Alpha")] = (NV | BS | RT, b"1")
    emu.variables[(VENDOR, "Beta")] = (NV | BS | RT, b"2")

    name_p = emu.alloc(128)
    guid_p = emu.alloc(16)
    size_p = emu.alloc(8)
    emu.write(name_p, b"\x00\x00")
    emu.write_u64(size_p, 128)

    seen = []
    while True:
        status = emu._call_rt(emu.h_rt_get_next_variable_name,
                              size_p, name_p, guid_p)
        if status == C.EFI_NOT_FOUND:
            break
        assert status == C.EFI_SUCCESS
        seen.append(emu.get_utf16(name_p))
        emu.write_u64(size_p, 128)
    assert seen == ["Alpha", "Beta"]


def test_get_next_variable_name_small_buffer_returns_too_small(emu):
    emu.variables[(VENDOR, "ARealisticName")] = (NV | BS | RT, b"x")
    name_p = emu.alloc(64)
    guid_p = emu.alloc(16)
    size_p = emu.alloc(8)
    emu.write(name_p, b"\x00\x00")
    emu.write_u64(size_p, 4)

    status = emu._call_rt(emu.h_rt_get_next_variable_name,
                          size_p, name_p, guid_p)
    assert status == C.EFI_BUFFER_TOO_SMALL
    assert emu.read_u64(size_p) == len("ARealisticName") * 2 + 2


# --------------------------------------------------------------- misc services
def test_query_variable_info_reports_storage(emu):
    emu.variables[(VENDOR, "X")] = (NV | BS | RT, b"1234")
    storage_p = emu.alloc(8)
    remaining_p = emu.alloc(8)
    max_p = emu.alloc(8)

    status = emu._call_rt(emu.h_rt_query_variable_info,
                          NV | BS | RT, storage_p, remaining_p, max_p)
    assert status == C.EFI_SUCCESS
    assert emu.read_u64(storage_p) == 64 * 1024
    assert emu.read_u64(remaining_p) < 64 * 1024
    assert emu.read_u64(max_p) == 4


def test_query_variable_info_rejects_missing_access_bits(emu):
    status = emu._call_rt(emu.h_rt_query_variable_info,
                          NV, emu.alloc(8), emu.alloc(8), emu.alloc(8))
    assert status == C.EFI_INVALID_PARAMETER


def test_get_time_is_fixed_not_wall_clock(emu):
    time_p = emu.alloc(0x20)
    status = emu._call_rt(emu.h_rt_get_time, time_p, 0)
    assert status == C.EFI_SUCCESS
    assert emu.read_u16(time_p) == 2026
    assert emu.read(time_p + 2, 3) == bytes([1, 1, 0])   # month, day, hour


def test_reset_system_stops_the_guest(emu):
    emu.variables = {}
    status = emu._call_rt(emu.h_rt_reset_system, 0)
    assert status == C.EFI_SUCCESS
    assert emu.exited is True
    assert emu.exit_code == 0


def test_convert_pointer_leaves_the_address_alone(emu):
    """Identity mapping: the physical address is already the virtual one."""
    slot = emu.alloc(8)
    emu.write_u64(slot, 0x12345000)
    status = emu._call_rt(emu.h_rt_convert_pointer, 0, slot)
    assert status == C.EFI_SUCCESS
    assert emu.read_u64(slot) == 0x12345000
