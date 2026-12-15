"""Tests for the layout engine, validated against values it did not produce.

The engine in :mod:`tests.speccheck` computes struct layouts from C
declarations. The catalogue it is used to check is in ``emuefi/api.py``. If
both were checked against each other and both were wrong, the check would pass
and mean nothing -- which is exactly how four protocol GUIDs stayed wrong for
months.

So the ground truth here is a third artefact: offsets transcribed by hand from
the UEFI 2.10 specification text, written into this file as literals. These are
the numbers a firmware author reads off the page, not numbers any code in this
repository computed.
"""

import pathlib
import sys

import pytest

from tests import speccheck

# Hand-transcribed from UEFI 2.10. Every entry is (size, {field: offset}).
# A wrong number here is a wrong number in the test, so these deserve care:
# they are the only thing standing between "the engine works" and "the engine
# agrees with the catalogue".
SPEC = {
    # 4.2 EFI_TABLE_HEADER
    "EFI_TABLE_HEADER": (0x18, {
        "Signature": 0x00, "Revision": 0x08, "HeaderSize": 0x0C,
        "CRC32": 0x10, "Reserved": 0x14,
    }),
    # 4.3.3 EFI_SYSTEM_TABLE
    "EFI_SYSTEM_TABLE": (0x78, {
        "Hdr": 0x00, "FirmwareVendor": 0x18, "FirmwareRevision": 0x20,
        "ConsoleInHandle": 0x28, "ConIn": 0x30,
        "ConsoleOutHandle": 0x38, "ConOut": 0x40,
        "StandardErrorHandle": 0x48, "StdErr": 0x50,
        "RuntimeServices": 0x58, "BootServices": 0x60,
        "NumberOfTableEntries": 0x68, "ConfigurationTable": 0x70,
    }),
    # 4.4.1 EFI_BOOT_SERVICES. Header 0x18, then one 8-byte slot per method;
    # 44 methods after the header, so 0x18 + 44*8 = 0x178.
    "EFI_BOOT_SERVICES": (0x178, {
        "RaiseTPL": 0x18, "RestoreTPL": 0x20,
        "AllocatePages": 0x28, "FreePages": 0x30, "GetMemoryMap": 0x38,
        "AllocatePool": 0x40, "FreePool": 0x48,
        "CreateEvent": 0x50, "SetTimer": 0x58, "WaitForEvent": 0x60,
        "SignalEvent": 0x68, "CloseEvent": 0x70, "CheckEvent": 0x78,
        "InstallProtocolInterface": 0x80,
        "ReinstallProtocolInterface": 0x88,
        "UninstallProtocolInterface": 0x90,
        "HandleProtocol": 0x98, "Reserved": 0xA0,
        "RegisterProtocolNotify": 0xA8, "LocateHandle": 0xB0,
        "LocateDevicePath": 0xB8, "InstallConfigurationTable": 0xC0,
        "LoadImage": 0xC8, "StartImage": 0xD0, "Exit": 0xD8,
        "UnloadImage": 0xE0, "ExitBootServices": 0xE8,
        "GetNextMonotonicCount": 0xF0, "Stall": 0xF8,
        "SetWatchdogTimer": 0x100, "ConnectController": 0x108,
        "DisconnectController": 0x110, "OpenProtocol": 0x118,
        "CloseProtocol": 0x120, "OpenProtocolInformation": 0x128,
        "ProtocolsPerHandle": 0x130, "LocateHandleBuffer": 0x138,
        "LocateProtocol": 0x140, "InstallMultipleProtocolInterfaces": 0x148,
        "UninstallMultipleProtocolInterfaces": 0x150,
        "CalculateCrc32": 0x158, "CopyMem": 0x160, "SetMem": 0x168,
        "CreateEventEx": 0x170,
    }),
    # 4.5.1 EFI_RUNTIME_SERVICES -- 14 methods after the 0x18 header.
    "EFI_RUNTIME_SERVICES": (0x88, {
        "GetTime": 0x18, "SetTime": 0x20, "GetWakeupTime": 0x28,
        "SetWakeupTime": 0x30, "SetVirtualAddressMap": 0x38,
        "ConvertPointer": 0x40, "GetVariable": 0x48,
        "GetNextVariableName": 0x50, "SetVariable": 0x58,
        "GetNextHighMonotonicCount": 0x60, "ResetSystem": 0x68,
        "UpdateCapsule": 0x70, "QueryCapsuleCapabilities": 0x78,
        "QueryVariableInfo": 0x80,
    }),
    # 6.3 EFI_INPUT_KEY
    "EFI_INPUT_KEY": (0x04, {"ScanCode": 0x00, "UnicodeChar": 0x02}),
    # 8.5 EFI_MEMORY_DESCRIPTOR -- five members, no Pad member. Type is UINT32
    # and the compiler pads to 0x08 by itself, so the size is 0x28 and
    # DescriptorSize must therefore be 40, not 48.
    "EFI_MEMORY_DESCRIPTOR": (0x28, {
        "Type": 0x00, "PhysicalStart": 0x08, "VirtualStart": 0x10,
        "NumberOfPages": 0x18, "Attribute": 0x20,
    }),
    # 12.9.2.2 EFI_GRAPHICS_OUTPUT_MODE_INFORMATION -- PixelInformation is an
    # inline EFI_PIXEL_BITMASK (0x10 bytes), not a pointer, so the size is
    # 0x24 and not 0x30.
    "EFI_GRAPHICS_OUTPUT_MODE_INFORMATION": (0x24, {
        "Version": 0x00, "HorizontalResolution": 0x04,
        "VerticalResolution": 0x08, "PixelFormat": 0x0C,
        "PixelInformation": 0x10, "PixelsPerScanLine": 0x20,
    }),
    # 13.5.1 EFI_FILE_INFO -- fixed part ends at FileName, which is CHAR16[1]
    # in the header but variable in practice. sizeof of the *declaration* is
    # 0x58 (0x50 + 2, padded to 8); SIZE_OF_EFI_FILE_INFO is the 0x50 offset.
    "EFI_FILE_INFO": (0x58, {
        "Size": 0x00, "FileSize": 0x08, "PhysicalSize": 0x10,
        "CreateTime": 0x18, "LastAccessTime": 0x28,
        "ModificationTime": 0x38, "Attribute": 0x48, "FileName": 0x50,
    }),
    # 9.1 EFI_LOADED_IMAGE_PROTOCOL -- the struct whose tail was wrong for
    # months, so every field is spelled out.
    "EFI_LOADED_IMAGE_PROTOCOL": (0x60, {
        "Revision": 0x00, "ParentHandle": 0x08, "SystemTable": 0x10,
        "DeviceHandle": 0x18, "FilePath": 0x20, "Reserved": 0x28,
        "LoadOptionsSize": 0x30, "LoadOptions": 0x38, "ImageBase": 0x40,
        "ImageSize": 0x48, "ImageCodeType": 0x50, "ImageDataType": 0x54,
        "Unload": 0x58,
    }),
    # 12.3.1 EFI_SIMPLE_TEXT_OUTPUT_MODE
    "EFI_SIMPLE_TEXT_OUTPUT_MODE": (0x18, {
        "MaxMode": 0x00, "Mode": 0x04, "Attribute": 0x08,
        "CursorColumn": 0x0C, "CursorRow": 0x10, "CursorVisible": 0x14,
    }),
    # 8.3 EFI_TIME
    "EFI_TIME": (0x10, {
        "Year": 0x00, "Month": 0x02, "Day": 0x03, "Hour": 0x04,
        "Minute": 0x05, "Second": 0x06, "Pad1": 0x07, "Nanosecond": 0x08,
        "TimeZone": 0x0C, "Daylight": 0x0E, "Pad2": 0x0F,
    }),
}


@pytest.fixture(scope="module")
def types():
    return speccheck.load_types()


@pytest.fixture(scope="module")
def aggregates():
    return speccheck.aggregates()


@pytest.mark.parametrize("name", sorted(SPEC))
def test_engine_reproduces_the_specification(name, types, aggregates):
    total, align, fields = speccheck.describe(name, types, aggregates)
    want_total, want_fields = SPEC[name]

    offsets = {field: offset for offset, field, _type in fields}
    wrong = {
        field: (offsets.get(field), want)
        for field, want in want_fields.items()
        if offsets.get(field) != want
    }
    assert not wrong, (
        "%s: field offsets disagree with the specification: %r (engine said "
        "size 0x%x)" % (name, wrong, total))
    assert total == want_total, "%s: size 0x%x, spec 0x%x" % (
        name, total, want_total)


def test_the_engine_actually_computed_something(types, aggregates):
    """Guard against a vacuous pass: describe() must see real structure."""
    total, _align, fields = speccheck.describe(
        "EFI_BOOT_SERVICES", types, aggregates)
    assert len(fields) > 40
    assert total > 0x100


def test_vendored_headers_are_present():
    missing = [name for name in speccheck.VENDORED
               if not (speccheck.SPEC_DIR / name).exists()]
    assert not missing, "vendored headers missing: %r" % missing


def test_the_fetch_script_knows_every_vendored_header():
    """``tools/fetch_spec_headers.py`` must be able to refresh the whole set.

    Two lists of file names that are meant to agree will eventually not, and
    the failure is a test that passes while the refresh script silently leaves
    a stale header behind. This is the cheap check that keeps them together.
    """
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent
                           / "tools"))
    try:
        import fetch_spec_headers
    finally:
        sys.path.pop(0)
    assert set(speccheck.VENDORED) == set(fetch_spec_headers.SOURCES), (
        "vendored %r vs fetchable %r"
        % (sorted(set(speccheck.VENDORED) - set(fetch_spec_headers.SOURCES)),
           sorted(set(fetch_spec_headers.SOURCES) - set(speccheck.VENDORED))))


def test_type_table_resolves_typedef_chains(types):
    """The table must read typedefs, not a hand-written list.

    ``EFI_STATUS`` reaches its size through ``UINTN``; ``EFI_LBA`` through
    ``UINT64``. If either were hard-coded the test would still pass, so the
    point here is that an unknown name raises rather than guessing.
    """
    assert types.size_align("EFI_STATUS") == (8, 8)
    assert types.size_align("EFI_LBA") == (8, 8)
    assert types.size_align("EFI_PHYSICAL_ADDRESS") == (8, 8)
    assert types.size_align("EFI_GUID") == (16, 4)
    with pytest.raises(KeyError):
        types.size_align("NO_SUCH_TYPE")
