"""The catalogue against the firmware the emulator actually builds.

``emuefi.api`` claims to describe the UEFI surface. ``emuefi.emulator`` builds
tables. If those two ever disagree the emulator is wrong in a way its own
behavioural tests cannot see, because they are written against the same
constants.

Every assertion here compares the catalogue to something external:

* the table-building constants in ``emulator.py``, which were themselves
  verified against the specification;
* hard-coded offsets written out in this file from the spec text;
* the firmware object after construction.

None of these is "the catalogue checked against the catalogue".
"""

import pytest

from emuefi import Emulator, api, pebuild
from emuefi import constants as C
from emuefi import emulator as E

TABLES = ("boot", "runtime")


@pytest.fixture
def emu():
    return Emulator(pebuild.build("    ret\n"))


# --------------------------------------------------- offsets vs. constants
def test_boot_services_methods_match_the_emulator_constants():
    """Every BS_* constant in emulator.py must appear in the catalogue.

    The constants are what the table builder writes. A method missing here is a
    method the catalogue will tell a user does not exist.
    """
    in_catalog = {m.offset: m.name for m in api.BOOT_SERVICES}
    from_constants = {}
    for name in dir(E):
        if name.startswith("BS_"):
            from_constants[getattr(E, name)] = name[3:].title().replace("_", "")

    missing = sorted(set(from_constants) - set(in_catalog))
    assert not missing, "constants with no catalogue entry: %r" % [
        "0x%03x %s" % (o, from_constants[o]) for o in missing]

    extra = sorted(set(in_catalog) - set(from_constants))
    assert not extra, "catalogue offsets with no constant: %r" % [
        "0x%03x %s" % (o, in_catalog[o]) for o in extra]


def test_runtime_services_methods_match_the_emulator_constants():
    in_catalog = {m.offset: m.name for m in api.RUNTIME_SERVICES}
    from_constants = {}
    for name in dir(E):
        if name.startswith("RT_"):
            from_constants[getattr(E, name)] = name[3:].title().replace("_", "")

    missing = sorted(set(from_constants) - set(in_catalog))
    assert not missing, "constants with no catalogue entry: %r" % [
        "0x%03x %s" % (o, from_constants[o]) for o in missing]

    extra = sorted(set(in_catalog) - set(from_constants))
    assert not extra, "catalogue offsets with no constant: %r" % [
        "0x%03x %s" % (o, in_catalog[o]) for o in extra]


# ------------------------------------------------- hard-coded spec values
SPEC_OFFSETS = {
    "boot": {
        0x18: "RaiseTPL", 0x28: "AllocatePages", 0x38: "GetMemoryMap",
        0x40: "AllocatePool", 0x50: "CreateEvent", 0x80: "InstallProtocolInterface",
        0x98: "HandleProtocol", 0xB0: "LocateHandle", 0xC8: "LoadImage",
        0xD0: "StartImage", 0xD8: "Exit", 0xE8: "ExitBootServices",
        0x100: "SetWatchdogTimer", 0x118: "OpenProtocol",
        0x138: "LocateHandleBuffer", 0x140: "LocateProtocol",
        0x158: "CalculateCrc32", 0x160: "CopyMem", 0x168: "SetMem",
    },
    "runtime": {
        0x18: "GetTime", 0x38: "SetVirtualAddressMap", 0x40: "ConvertPointer",
        0x48: "GetVariable", 0x50: "GetNextVariableName", 0x58: "SetVariable",
        0x68: "ResetSystem", 0x80: "QueryVariableInfo",
    },
}


@pytest.mark.parametrize("table", TABLES)
def test_offsets_match_hard_coded_spec_values(table):
    """Values typed out here from UEFI 2.10, not read from the catalogue."""
    for offset, name in SPEC_OFFSETS[table].items():
        method = api.method_at(table, offset)
        assert method is not None, "%s+0x%03x has no method" % (table, offset)
        assert method.name == name, (
            "%s+0x%03x is %s in the catalogue, but the spec says %s"
            % (table, offset, method.name, name))


@pytest.mark.parametrize("table", TABLES)
def test_table_size_matches_the_emulator(emu, table):
    """HeaderSize is last-method plus 8, and the firmware must report the same."""
    base = emu.boot_services if table == "boot" else emu.runtime_services
    assert emu.read_u32(base + 0x0C) == api.table_size(table)


@pytest.mark.parametrize("table", TABLES)
def test_signature_matches_the_emulator(emu, table):
    base = emu.boot_services if table == "boot" else emu.runtime_services
    raw = emu.read_u64(base)
    text = raw.to_bytes(8, "little").decode("ascii")
    assert text == api.signature_for(table)


# ----------------------------------------------- populated vs. catalogued
def test_every_boot_service_slot_has_a_pointer(emu):
    """Reserved (0xA0) is the only legal null: it is a retired method."""
    for method in api.BOOT_SERVICES:
        ptr = emu.read_u64(emu.boot_services + method.offset)
        if method.name == "Reserved":
            assert ptr == 0, "Reserved must stay null"
        else:
            assert ptr != 0, "0x%03x %s has no handler" % (
                method.offset, method.name)


def test_every_runtime_service_slot_has_a_pointer(emu):
    for method in api.RUNTIME_SERVICES:
        ptr = emu.read_u64(emu.runtime_services + method.offset)
        assert ptr != 0, "0x%03x %s has no handler" % (
            method.offset, method.name)


def test_offsets_are_unique_and_ordered(emu):
    for table in TABLES:
        offsets = [m.offset for m in api.methods(table)]
        assert offsets == sorted(offsets), "%s is not ordered" % table
        assert len(offsets) == len(set(offsets)), "%s has duplicate offsets" % table


def test_no_method_overlaps_the_header(emu):
    """The first method sits after the 24-byte header, not on top of it."""
    for table in TABLES:
        first = api.methods(table)[0]
        assert first.offset >= C_TABLE_HEADER_SIZE, (
            "%s first method at 0x%03x overlaps the header"
            % (table, first.offset))


C_TABLE_HEADER_SIZE = 0x18


@pytest.mark.parametrize("table", TABLES)
def test_table_builder_checks_itself_against_the_catalogue(emu, table):
    """The emulator refuses to build a table that disagrees with the catalogue.

    The handlers are a dict keyed by the BS_*/RT_* constants, which is how a
    slot can silently end up empty: edit one file, forget the other, and the
    guest calls a null pointer. The check runs in the constructor, so the
    failure lands in whichever test builds an Emulator first rather than in a
    guest three layers down.
    """
    genuine = api.methods(table)
    assert genuine, "the catalogue must not be empty for %s" % table

    # Everything the catalogue declares, then drop the last one: that is the
    # shape of a handler someone forgot to write.
    implemented = {m.offset: m.name for m in genuine if m.name != "Reserved"}
    dropped = genuine[-1]
    implemented.pop(dropped.offset)
    with pytest.raises(RuntimeError, match="no handler"):
        emu._check_table_against_catalogue(table, implemented)


@pytest.mark.parametrize("table", TABLES)
def test_table_builder_rejects_an_unknown_offset(emu, table):
    """A handler at an offset the catalogue does not declare is also a bug:
    the trace would name something the catalogue says is not there."""
    layout = {m.offset: m.name for m in api.methods(table) if m.name != "Reserved"}
    layout[0x7F8] = "Bogus"
    with pytest.raises(RuntimeError, match="does not declare"):
        emu._check_table_against_catalogue(table, layout)


# --------------------------------------------------------- struct layouts
def test_system_table_offsets_match_the_firmware(emu):
    """The catalogue's SYSTEM_TABLE against where the emulator put things."""
    st = emu.system_table
    expect = {
        "ConIn": emu.conin,
        "ConOut": emu.conout,
        "StdErr": emu.conout,
        "RuntimeServices": emu.runtime_services,
        "BootServices": emu.boot_services,
    }
    offsets = {f.name: f.offset for f in api.SYSTEM_TABLE.fields}
    for name, value in expect.items():
        assert emu.read_u64(st + offsets[name]) == value, (
            "SystemTable->%s at 0x%02x does not hold what was built"
            % (name, offsets[name]))


def test_struct_fields_are_ordered_and_inside_the_size():
    for struct in api.STRUCTS.values():
        offsets = [f.offset for f in struct.fields]
        assert offsets == sorted(offsets), "%s fields are not ordered" % struct.name
        assert len(offsets) == len(set(offsets)), "%s has duplicate offsets" % struct.name
        if struct.size is not None:
            for field in struct.fields:
                assert field.offset < struct.size, (
                    "%s.%s at 0x%02x is outside the struct"
                    % (struct.name, field.name, field.offset))


def test_loaded_image_revision_is_where_the_catalogue_says(emu):
    """A concrete cross-check: LOADED_IMAGE is a struct the emulator fills in."""
    entry = api.struct_for("EFI_LOADED_IMAGE_PROTOCOL")
    revision = {f.name: f.offset for f in entry.fields}["Revision"]
    assert emu.read_u32(emu.loaded_image + revision) == C.EFI_LOADED_IMAGE_PROTOCOL_REVISION


def test_loaded_image_full_layout_matches_the_firmware(emu):
    """Every field the emulator populates must land where the catalogue says.

    Revision alone is not enough. This struct was wrong from 0x30 onward --
    LoadOptionsSize and LoadOptions were displaced by ImageCodeType,
    ImageDataType, ImageBase and ImageSize -- and a test that only checked
    Revision passed. LoadOptions is how a bootloader receives the argument it
    was started with, so reading the wrong offset there means reading a
    pointer into the image as if it were a UTF-16 string.
    """
    offsets = {f.name: f.offset
               for f in api.struct_for("EFI_LOADED_IMAGE_PROTOCOL").fields}
    li = emu.loaded_image

    # Fields with known values.
    assert emu.read_u32(li + offsets["Revision"]) == \
        C.EFI_LOADED_IMAGE_PROTOCOL_REVISION
    assert emu.read_u64(li + offsets["SystemTable"]) == emu.system_table
    assert emu.read_u64(li + offsets["ImageBase"]) == emu.load_base
    assert emu.read_u64(li + offsets["ImageSize"]) == emu.pe.size_of_image
    assert emu.read_u32(li + offsets["ImageCodeType"]) == C.EfiLoaderCode
    assert emu.read_u32(li + offsets["ImageDataType"]) == C.EfiLoaderData

    # The two that were in the wrong place. With no load options the size is 0
    # and the pointer is null, so any other value means they moved.
    assert emu.read_u32(li + offsets["LoadOptionsSize"]) == 0, (
        "LoadOptionsSize at 0x%02x is not zero; the struct is misaligned"
        % offsets["LoadOptionsSize"])
    assert emu.read_u64(li + offsets["LoadOptions"]) == 0, (
        "LoadOptions at 0x%02x is not null; the struct is misaligned"
        % offsets["LoadOptions"])


def test_loaded_image_size_covers_the_last_field(emu):
    """The allocation must be big enough for Unload at the end."""
    entry = api.struct_for("EFI_LOADED_IMAGE_PROTOCOL")
    last = max(f.offset for f in entry.fields)
    assert last < entry.size, "Unload at 0x%02x does not fit in 0x%02x" % (
        last, entry.size)
    # Writing the last field must not step outside the allocation, which it
    # would if the emulator sized the struct from the catalogue and the
    # catalogue were one field short.
    assert emu.read_u64(emu.loaded_image + last) == 0


def test_efi_time_matches_what_gettime_writes(emu):
    """Struct layout versus the bytes the emulator actually writes."""
    time_p = emu.alloc(0x20)
    emu._call_rt(emu.h_rt_get_time, time_p, 0)
    offsets = {f.name: f.offset for f in api.struct_for("EFI_TIME").fields}
    assert emu.read_u16(time_p + offsets["Year"]) == 2026
    assert emu.read_u8(time_p + offsets["Month"]) == 1
    assert emu.read_u8(time_p + offsets["Day"]) == 1


def test_gop_mode_info_matches_the_catalogue(emu):
    """Every field of the GOP mode info at the offset the catalogue gives.

    This used to be wrong: PixelFormat was left 0 while the BGR constant was
    written at 0x18 (BlueMask), and PixelsPerScanLine went to 0x14
    (GreenMask). A guest reading PixelFormat got "RGB" when the emulator meant
    "BGR", so every pixel it wrote had red and blue swapped.
    """
    offsets = {f.name: f.offset for f in
               api.struct_for("EFI_GRAPHICS_OUTPUT_MODE_INFORMATION").fields}
    info = emu.gop_info

    assert emu.read_u32(info + offsets["Version"]) == 0
    assert emu.read_u32(info + offsets["HorizontalResolution"]) == emu.gop.width
    assert emu.read_u32(info + offsets["VerticalResolution"]) == emu.gop.height
    assert emu.read_u32(info + offsets["PixelFormat"]) == \
        C.PixelBlueGreenRedReserved8BitPerColor, (
            "PixelFormat must say BGR, because that is the byte order the "
            "emulator's Blt writes")
    assert emu.read_u32(info + offsets["PixelsPerScanLine"]) == emu.gop.width
    for mask in ("RedMask", "GreenMask", "BlueMask", "ReservedMask"):
        assert emu.read_u32(info + offsets[mask]) == 0, "%s must be 0" % mask


# ------------------------------------------------------------ protocols
def test_protocol_guids_match_the_constants():
    """The catalogue's text GUIDs against the byte constants."""
    pairs = {
        "EFI_LOADED_IMAGE_PROTOCOL": C.GUID_LOADED_IMAGE,
        "EFI_DEVICE_PATH_PROTOCOL": C.GUID_DEVICE_PATH,
        "EFI_SIMPLE_FILE_SYSTEM_PROTOCOL": C.GUID_SIMPLE_FILE_SYSTEM,
        "EFI_FILE_INFO": C.GUID_FILE_INFO,
        "EFI_GRAPHICS_OUTPUT_PROTOCOL": C.GUID_GRAPHICS_OUTPUT,
        "EFI_SIMPLE_NETWORK_PROTOCOL": C.GUID_SIMPLE_NETWORK,
        "EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL": C.GUID_SIMPLE_TEXT_OUTPUT,
        "EFI_GLOBAL_VARIABLE": C.GUID_GLOBAL_VARIABLE,
    }
    for name, raw in pairs.items():
        protocol = api.protocol_by_name(name)
        assert protocol is not None, "%s is not in the catalogue" % name
        assert C.guid_bytes(protocol.guid) == raw, (
            "%s: catalogue says %s, constants say %s"
            % (name, protocol.guid, C.guid_str(raw)))


def test_protocol_lookup_accepts_short_names():
    assert api.protocol_by_name("graphics_output") is not None
    assert api.protocol_by_name("GRAPHICS_OUTPUT").name == \
        "EFI_GRAPHICS_OUTPUT_PROTOCOL"
    assert api.protocol_by_name("nonsense") is None


def test_text_output_interface_matches_the_firmware(emu):
    """ConOut slots, per the catalogue, must be distinct and non-null."""
    pointers = {}
    for method in api.interface_of("EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL"):
        if not isinstance(method, api.Method):
            continue
        ptr = emu.read_u64(emu.conout + method.offset)
        assert ptr != 0, "%s has no handler" % method.name
        pointers[method.offset] = ptr
    assert len(set(pointers.values())) == len(pointers), "shared shim slot"


def test_text_output_mode_pointer_is_present_and_sane(emu):
    """ConOut->Mode at 0x48, past the nine methods.

    This was missing entirely, with two consequences: a guest reading
    ConOut->Mode->Mode dereferenced null, and QueryMode only accepted mode 0
    while Mode reported 1 -- so asking about the current mode failed.
    """
    offset = {f.name: f.offset for f in
              api.interface_of("EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL")
              if isinstance(f, api.Field)}["Mode"]
    assert offset == 0x48

    mode_p = emu.read_u64(emu.conout + offset)
    assert mode_p != 0, "ConOut->Mode must point at a mode struct"

    fields = {f.name: f.offset
              for f in api.struct_for("EFI_SIMPLE_TEXT_OUTPUT_MODE").fields}
    current = emu.read_u32(mode_p + fields["Mode"])
    assert current in (0, 1)
    assert emu.read_u32(mode_p + fields["MaxMode"]) >= current
    assert emu.read_u32(mode_p + fields["CursorVisible"]) == 1


def test_query_mode_accepts_every_mode_it_advertises(emu):
    """QueryMode must answer for any mode MaxMode says exists.

    Otherwise the firmware advertises a mode it then refuses to describe, and
    a guest that asks about the mode it is currently in gets EFI_UNSUPPORTED.
    """
    mode_p = emu.read_u64(emu.conout + 0x48)
    max_mode = emu.read_u32(mode_p)
    for number in range(max_mode + 1):
        cols = emu.alloc(8)
        rows = emu.alloc(8)
        status = emu._call_rt(emu.h_conout_query_mode, emu.conout, number,
                              cols, rows)
        assert status == C.EFI_SUCCESS, "QueryMode(%d) refused" % number
        assert emu.read_u64(cols) > 0
        assert emu.read_u64(rows) > 0


def test_simple_network_interface_matches_the_firmware(emu):
    for entry in api.interface_of("EFI_SIMPLE_NETWORK_PROTOCOL"):
        if not isinstance(entry, api.Method):
            continue
        if entry.name == "WaitForPacket":
            continue
        ptr = emu.read_u64(emu.snp_protocol + entry.offset)
        assert ptr != 0, "%s has no handler" % entry.name


def test_gop_revision_is_a_u32_and_methods_start_at_0x08(emu):
    """The catalogue models Revision as a Field, so the first Method is 0x08."""
    entries = api.interface_of("EFI_GRAPHICS_OUTPUT_PROTOCOL")
    revisions = [e for e in entries if isinstance(e, api.Field)]
    methods = [e for e in entries if isinstance(e, api.Method)]
    assert revisions[0].name == "Revision" and revisions[0].offset == 0x00
    assert min(m.offset for m in methods) == 0x08


def test_method_in_interface_lookup():
    method = api.method_in_interface("EFI_FILE_PROTOCOL", 0x20)
    assert method is not None and method.name == "Read"
    assert api.method_in_interface("EFI_FILE_PROTOCOL", 0x04) is None


# -------------------------------------------------- argument shapes
def test_this_is_the_first_argument_where_present():
    """Interface methods list This explicitly; table methods do not."""
    for name, entries in api.INTERFACES.items():
        for entry in entries:
            if not isinstance(entry, api.Method):
                continue
            if entry.name == "Revision":
                continue
            assert entry.params, "%s::%s has no parameters" % (name, entry.name)
            assert entry.params[0].name == "This", (
                "%s::%s does not list This first" % (name, entry.name))


def test_get_variable_argument_count_and_directions():
    """Spot-check the call most loaders get wrong."""
    method = api.method_at("runtime", 0x48)
    assert [p.name for p in method.params] == [
        "VariableName", "VendorGuid", "Attributes", "DataSize", "Data"]
    assert [p.inout for p in method.params] == ["in", "in", "out", "inout", "out"]


def test_no_table_method_has_this():
    for table in TABLES:
        for method in api._TABLES[table]:
            for param in method.params:
                assert param.name != "This", (
                    "%s is a table method but lists This" % method.name)


def test_status_codes_match_the_constants():
    assert api.STATUS_CODES[C.EFI_SUCCESS] == "EFI_SUCCESS"
    assert api.STATUS_CODES[C.EFI_NOT_FOUND] == "EFI_NOT_FOUND"
    assert api.STATUS_CODES[C.EFI_BUFFER_TOO_SMALL] == "EFI_BUFFER_TOO_SMALL"
    for code in api.STATUS_CODES:
        assert C.status_name(code) == api.STATUS_CODES[code]
