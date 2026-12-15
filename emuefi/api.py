"""A machine-readable catalogue of the UEFI surface this project supports.

Why this module exists
----------------------
Everything else in the toolkit -- the virtual firmware's tables, the C header
generator, the ``uefi api`` command, the disassembly annotator -- needs to know
"what is at offset 0x58 of Boot Services" and "how many arguments does
GetVariable take". If each of those kept its own table, they would disagree
eventually, and the disagreement would be silent: a wrong offset does not
crash, it calls the neighbouring function and returns a plausible status.

So the facts live here once, as data. ``emulator.py`` builds its tables from
this, and ``tests/test_api_catalog.py`` asserts that the firmware the emulator
actually constructs matches it. The catalogue cannot drift from the emulator
without a test failing.

What is here
------------
* :class:`Method` -- one function pointer: offset, argument list, return type.
* :class:`Struct` -- a layout: fields at byte offsets.
* :class:`Protocol` -- a GUID plus the struct that describes its interface.
* :data:`BOOT_SERVICES`, :data:`RUNTIME_SERVICES`, :data:`SYSTEM_TABLE`
* :data:`PROTOCOLS`
* :func:`method_at`, :func:`struct_for`, :func:`protocol_by_name`

Accuracy note
-------------
Offsets and argument counts are transcribed from UEFI 2.10. Where this file
and the specification disagree, the specification is right and this file is a
bug -- but the emulator is built from this file, so a mistake here would make
the emulator consistently wrong in a way its own tests could not see. That is
exactly how four protocol GUIDs were wrong for months. The defence is
``tests/test_api_catalog.py``, which checks the catalogue against hard-coded
values taken from the spec text rather than against itself.
"""

from collections import namedtuple

# --------------------------------------------------------------------------
# Types
# --------------------------------------------------------------------------

#: One parameter of a method.
#:
#: ``name``   -- the argument name, as the spec writes it.
#: ``type``   -- a C-ish type or a struct name from :data:`STRUCTS`.
#: ``inout``  -- ``"in"``, ``"out"``, or ``"inout"``. Direction is not
#:               decoration: an ``out`` parameter is the one a caller must
#:               point at a real buffer, and forgetting to initialise it is
#:               the most common way to get EFI_INVALID_PARAMETER.
Param = namedtuple("Param", "name type inout", defaults=("in",))

#: One function pointer in a table.
#:
#: ``offset``  -- byte offset from the start of the table, header included.
#: ``name``    -- the method name, without any prefix.
#: ``params``  -- tuple of :class:`Param`, *including* ``This`` as the first
#:                entry where the method takes one. ``This`` is listed
#:                explicitly because forgetting it is a classic mistake: the
#:                first argument register holds the interface pointer, not the
#:                first real argument.
#: ``returns`` -- C type of the return value.
#: ``note``    -- one line on anything surprising.
Method = namedtuple("Method", "offset name params returns note",
                    defaults=("EFI_STATUS", ""))

#: One field of a structure.
#:
#: ``offset`` -- byte offset.
#: ``name``   -- field name.
#: ``type``   -- C-ish type.
#: ``note``   -- optional.
Field = namedtuple("Field", "offset name type note", defaults=("",))

#: A structure layout.
#:
#: ``size``   -- total size in bytes, or ``None`` when the struct ends in a
#:               flexible array (EFI_FILE_INFO, EFI_PKG_HEADER).
Struct = namedtuple("Struct", "name size fields note", defaults=("",))

#: A protocol: its GUID in canonical text form plus the interface struct name.
Protocol = namedtuple("Protocol", "name guid struct note", defaults=("",))


def _m(offset, name, params, returns="EFI_STATUS", note=""):
    """Build a :class:`Method` from ``(name, type, inout)`` triples."""
    return Method(offset, name, tuple(Param(*p) for p in params), returns, note)


def _this(offset, name, rest, returns="EFI_STATUS", note=""):
    """Build a :class:`Method` for an interface method that takes ``This``."""
    return _m(offset, name, (("This", "VOID*", "in"),) + rest, returns, note)


# --------------------------------------------------------------------------
# Structures
# --------------------------------------------------------------------------

#: ``EFI_TABLE_HEADER`` -- the 24 bytes every services table starts with.
TABLE_HEADER = Struct("EFI_TABLE_HEADER", 0x18, (
    Field(0x00, "Signature", "UINT64"),
    Field(0x08, "Revision", "UINT32"),
    Field(0x0C, "HeaderSize", "UINT32",
          "Size of the whole table, not just the header."),
    Field(0x10, "CRC32", "UINT32"),
    Field(0x14, "Reserved", "UINT32"),
), "Offsets in this struct are shared by BootServices and RuntimeServices.")

SYSTEM_TABLE = Struct("EFI_SYSTEM_TABLE", 0x78, (
    Field(0x00, "Hdr", "EFI_TABLE_HEADER"),
    Field(0x18, "FirmwareVendor", "CHAR16*"),
    Field(0x20, "FirmwareRevision", "UINT32"),
    Field(0x28, "ConsoleInHandle", "EFI_HANDLE"),
    Field(0x30, "ConIn", "EFI_SIMPLE_TEXT_INPUT_PROTOCOL*"),
    Field(0x38, "ConsoleOutHandle", "EFI_HANDLE"),
    Field(0x40, "ConOut", "EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL*"),
    Field(0x48, "StandardErrorHandle", "EFI_HANDLE"),
    Field(0x50, "StdErr", "EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL*"),
    Field(0x58, "RuntimeServices", "EFI_RUNTIME_SERVICES*"),
    Field(0x60, "BootServices", "EFI_BOOT_SERVICES*"),
    Field(0x68, "NumberOfTableEntries", "UINTN"),
    Field(0x70, "ConfigurationTable", "EFI_CONFIGURATION_TABLE*"),
), "The struct image prints 'IBI SYST' because Signature is little-endian.")

LOADED_IMAGE = Struct("EFI_LOADED_IMAGE_PROTOCOL", 0x60, (
    Field(0x00, "Revision", "UINT32"),
    Field(0x08, "ParentHandle", "EFI_HANDLE"),
    Field(0x10, "SystemTable", "EFI_SYSTEM_TABLE*"),
    Field(0x18, "DeviceHandle", "EFI_HANDLE"),
    Field(0x20, "FilePath", "EFI_DEVICE_PATH_PROTOCOL*"),
    Field(0x28, "Reserved", "VOID*"),
    Field(0x30, "LoadOptionsSize", "UINT32"),
    Field(0x38, "LoadOptions", "VOID*"),
    Field(0x40, "ImageBase", "VOID*"),
    Field(0x48, "ImageSize", "UINT64"),
    Field(0x50, "ImageCodeType", "EFI_MEMORY_TYPE"),
    Field(0x54, "ImageDataType", "EFI_MEMORY_TYPE"),
    Field(0x58, "Unload", "EFI_IMAGE_UNLOAD"),
), "Revision is UINT32 but the next field is 8-byte aligned, so there is a gap. "
   "LoadOptionsSize/LoadOptions sit at 0x30/0x38, before the image fields; "
   "code that reads LoadOptions from 0x38 and expects the parent's options "
   "string is relying on exactly this ordering.")

MEMORY_DESCRIPTOR = Struct("EFI_MEMORY_DESCRIPTOR", 0x28, (
    Field(0x00, "Type", "UINT32"),
    Field(0x08, "PhysicalStart", "EFI_PHYSICAL_ADDRESS"),
    Field(0x10, "VirtualStart", "EFI_VIRTUAL_ADDRESS"),
    Field(0x18, "NumberOfPages", "UINT64"),
    Field(0x20, "Attribute", "UINT64"),
), "Five members, size 0x28. There is no Pad member: Type is UINT32 and the "
   "compiler inserts the four bytes of padding before PhysicalStart on its "
   "own, which is why a struct read out of a memory map shows zeros at 0x04 "
   "that belong to no field. DescriptorSize is reported by GetMemoryMap; never "
   "assume 0x28, and never write descriptors at any other stride.")

EFI_TIME = Struct("EFI_TIME", 0x10, (
    Field(0x00, "Year", "UINT16"),
    Field(0x02, "Month", "UINT8"),
    Field(0x03, "Day", "UINT8"),
    Field(0x04, "Hour", "UINT8"),
    Field(0x05, "Minute", "UINT8"),
    Field(0x06, "Second", "UINT8"),
    Field(0x07, "Pad1", "UINT8"),
    Field(0x08, "Nanosecond", "UINT32"),
    Field(0x0C, "TimeZone", "INT16", "-1440..1440, or EFI_UNSPECIFIED_TIMEZONE."),
    Field(0x0E, "Daylight", "UINT8"),
    Field(0x0F, "Pad2", "UINT8"),
), "Pad1 at 0x07 is why Nanosecond is at 0x08 and not 0x07.")

DEVICE_PATH_PROTOCOL = Struct("EFI_DEVICE_PATH_PROTOCOL", None, (
    Field(0x00, "Type", "UINT8"),
    Field(0x01, "SubType", "UINT8"),
    Field(0x02, "Length", "UINT8[2]"),
), "Variable-length; Length is little-endian and includes the 4-byte header.")

INPUT_KEY = Struct("EFI_INPUT_KEY", 0x04, (
    Field(0x00, "ScanCode", "UINT16",
          "0 means a Unicode character arrived; non-zero means a special key."),
    Field(0x02, "UnicodeChar", "CHAR16",
          "0 when ScanCode is non-zero."),
), "Four bytes, not eight: two UINT16-width fields with no padding after "
   "them. Arrow keys arrive as ScanCode 0x01..0x04 and leave UnicodeChar zero.")

FILE_INFO = Struct("EFI_FILE_INFO", None, (
    Field(0x00, "Size", "UINT64"),
    Field(0x08, "FileSize", "UINT64"),
    Field(0x10, "PhysicalSize", "UINT64"),
    Field(0x18, "CreateTime", "EFI_TIME"),
    Field(0x28, "LastAccessTime", "EFI_TIME"),
    Field(0x38, "ModificationTime", "EFI_TIME"),
    Field(0x48, "Attribute", "UINT64"),
    Field(0x50, "FileName", "CHAR16[]"),
), "Fixed part is 0x50; a smaller buffer gets EFI_BUFFER_TOO_SMALL.")

SIMPLE_TEXT_OUTPUT_MODE = Struct("EFI_SIMPLE_TEXT_OUTPUT_MODE", 0x18, (
    Field(0x00, "MaxMode", "INT32"),
    Field(0x04, "Mode", "INT32"),
    Field(0x08, "Attribute", "INT32"),
    Field(0x0C, "CursorColumn", "INT32"),
    Field(0x10, "CursorRow", "INT32"),
    Field(0x14, "CursorVisible", "BOOLEAN"),
), "Reached through ConOut->Mode, not a table of function pointers. "
   "Six fields to 0x14, plus padding to 0x18.")

GFX_MODE_INFO = Struct("EFI_GRAPHICS_OUTPUT_MODE_INFORMATION", 0x24, (
    Field(0x00, "Version", "UINT32"),
    Field(0x04, "HorizontalResolution", "UINT32"),
    Field(0x08, "VerticalResolution", "UINT32"),
    Field(0x0C, "PixelFormat", "UINT32"),
    # PixelInformation is an EFI_PIXEL_BITMASK: four UINT32, 16 bytes, which is
    # why PixelsPerScanLine lands at 0x24 and not at 0x14. The size used to be
    # listed as 0x28, which put PixelsPerScanLine four bytes too far along.
    Field(0x10, "RedMask", "UINT32"),
    Field(0x14, "GreenMask", "UINT32"),
    Field(0x18, "BlueMask", "UINT32"),
    Field(0x1C, "ReservedMask", "UINT32"),
    Field(0x20, "PixelsPerScanLine", "UINT32"),
), "Size 0x24. PixelFormat 0 = RGBR, 1 = BGRR; getting it backwards swaps "
   "red and blue in every pixel you write.")

#: Every struct, by name. ``struct_for`` looks here.
STRUCTS = {
    s.name: s for s in (
        TABLE_HEADER, SYSTEM_TABLE, LOADED_IMAGE, MEMORY_DESCRIPTOR,
        EFI_TIME, DEVICE_PATH_PROTOCOL, FILE_INFO, SIMPLE_TEXT_OUTPUT_MODE,
        GFX_MODE_INFO, INPUT_KEY,
    )
}


# --------------------------------------------------------------------------
# Boot Services
# --------------------------------------------------------------------------

BOOT_SERVICES = (
    _m(0x18, "RaiseTPL", (("NewTpl", "EFI_TPL", "in"),),
       "EFI_TPL", "Returns the previous TPL."),
    _m(0x20, "RestoreTPL", (("OldTpl", "EFI_TPL", "in"),), "VOID"),
    _m(0x28, "AllocatePages", (
        ("Type", "EFI_ALLOCATE_TYPE", "in"),
        ("MemoryType", "EFI_MEMORY_TYPE", "in"),
        ("Pages", "UINTN", "in"),
        ("Memory", "EFI_PHYSICAL_ADDRESS*", "inout"),
    ), note="Memory is IN OUT: pass a pointer to the address variable."),
    _m(0x30, "FreePages", (
        ("Memory", "EFI_PHYSICAL_ADDRESS", "in"),
        ("Pages", "UINTN", "in"),
    )),
    _m(0x38, "GetMemoryMap", (
        ("MemoryMapSize", "UINTN*", "inout"),
        ("MemoryMap", "EFI_MEMORY_DESCRIPTOR*", "out"),
        ("MapKey", "UINTN*", "out"),
        ("DescriptorSize", "UINTN*", "out"),
        ("DescriptorVersion", "UINT32*", "out"),
    ), note="Call twice: size first, then with a buffer. Size changes between calls."),
    _m(0x40, "AllocatePool", (
        ("PoolType", "EFI_MEMORY_TYPE", "in"),
        ("Size", "UINTN", "in"),
        ("Buffer", "VOID**", "out"),
    )),
    _m(0x48, "FreePool", (("Buffer", "VOID*", "in"),)),
    _m(0x50, "CreateEvent", (
        ("Type", "UINT32", "in"),
        ("NotifyTpl", "EFI_TPL", "in"),
        ("NotifyFunction", "EFI_EVENT_NOTIFY", "in"),
        ("NotifyContext", "VOID*", "in"),
        ("Event", "EFI_EVENT*", "out"),
    )),
    _m(0x58, "SetTimer", (
        ("Event", "EFI_EVENT", "in"),
        ("Type", "EFI_TIMER_DELAY", "in"),
        ("TriggerTime", "UINT64", "in"),
    )),
    _m(0x60, "WaitForEvent", (
        ("NumberOfEvents", "UINTN", "in"),
        ("Event", "EFI_EVENT*", "in"),
        ("Index", "UINTN*", "out"),
    )),
    _m(0x68, "SignalEvent", (("Event", "EFI_EVENT", "in"),)),
    _m(0x70, "CloseEvent", (("Event", "EFI_EVENT", "in"),)),
    _m(0x78, "CheckEvent", (("Event", "EFI_EVENT", "in"),)),
    _m(0x80, "InstallProtocolInterface", (
        ("Handle", "EFI_HANDLE*", "inout"),
        ("Protocol", "EFI_GUID*", "in"),
        ("InterfaceType", "EFI_INTERFACE_TYPE", "in"),
        ("Interface", "VOID*", "in"),
    )),
    _m(0x88, "ReinstallProtocolInterface", (
        ("Handle", "EFI_HANDLE", "in"),
        ("Protocol", "EFI_GUID*", "in"),
        ("OldInterface", "VOID*", "in"),
        ("NewInterface", "VOID*", "in"),
    )),
    _m(0x90, "UninstallProtocolInterface", (
        ("Handle", "EFI_HANDLE", "in"),
        ("Protocol", "EFI_GUID*", "in"),
        ("Interface", "VOID*", "in"),
    )),
    _m(0x98, "HandleProtocol", (
        ("Handle", "EFI_HANDLE", "in"),
        ("Protocol", "EFI_GUID*", "in"),
        ("Interface", "VOID**", "out"),
    ), note="Deprecated in favour of OpenProtocol, but everything uses it."),
    _m(0xA0, "Reserved", (), note="Was PublishHandle in EFI 1.0. Always NULL."),
    _m(0xA8, "RegisterProtocolNotify", (
        ("Protocol", "EFI_GUID*", "in"),
        ("Event", "EFI_EVENT", "in"),
        ("Registration", "VOID**", "out"),
    )),
    _m(0xB0, "LocateHandle", (
        ("SearchType", "EFI_LOCATE_SEARCH_TYPE", "in"),
        ("Protocol", "EFI_GUID*", "in"),
        ("SearchKey", "VOID*", "in"),
        ("BufferSize", "UINTN*", "inout"),
        ("Buffer", "EFI_HANDLE*", "inout"),
    )),
    _m(0xB8, "LocateDevicePath", (
        ("Protocol", "EFI_GUID*", "in"),
        ("DevicePath", "EFI_DEVICE_PATH_PROTOCOL**", "inout"),
        ("Device", "EFI_HANDLE*", "out"),
    )),
    _m(0xC0, "InstallConfigurationTable", (
        ("Guid", "EFI_GUID*", "in"),
        ("Table", "VOID*", "in"),
    )),
    _m(0xC8, "LoadImage", (
        ("BootPolicy", "BOOLEAN", "in"),
        ("ParentImageHandle", "EFI_HANDLE", "in"),
        ("DevicePath", "EFI_DEVICE_PATH_PROTOCOL*", "in"),
        ("SourceBuffer", "VOID*", "in"),
        ("SourceSize", "UINTN", "in"),
        ("ImageHandle", "EFI_HANDLE*", "out"),
    ), note="Either DevicePath or SourceBuffer, not both."),
    _m(0xD0, "StartImage", (
        ("ImageHandle", "EFI_HANDLE", "in"),
        ("ExitDataSize", "UINTN*", "out"),
        ("ExitData", "CHAR16**", "out"),
    )),
    _m(0xD8, "Exit", (
        ("ImageHandle", "EFI_HANDLE", "in"),
        ("ExitStatus", "EFI_STATUS", "in"),
        ("ExitDataSize", "UINTN", "in"),
        ("ExitData", "CHAR16*", "in"),
    ), "VOID", "Does not return."),
    _m(0xE0, "UnloadImage", (("ImageHandle", "EFI_HANDLE", "in"),)),
    _m(0xE8, "ExitBootServices", (
        ("ImageHandle", "EFI_HANDLE", "in"),
        ("MapKey", "UINTN", "in"),
    ), note="MapKey must come from the most recent GetMemoryMap or it fails."),
    _m(0xF0, "GetNextMonotonicCount", (("Count", "UINT64*", "out"),)),
    _m(0xF8, "Stall", (("Microseconds", "UINTN", "in"),)),
    _m(0x100, "SetWatchdogTimer", (
        ("Timeout", "UINTN", "in"),
        ("WatchdogCode", "UINT64", "in"),
        ("DataSize", "UINTN", "in"),
        ("WatchdogData", "CHAR16*", "in"),
    )),
    _m(0x108, "ConnectController", (
        ("ControllerHandle", "EFI_HANDLE", "in"),
        ("DriverImageHandle", "EFI_HANDLE*", "in"),
        ("RemainingDevicePath", "EFI_DEVICE_PATH_PROTOCOL*", "in"),
        ("Recursive", "BOOLEAN", "in"),
    )),
    _m(0x110, "DisconnectController", (
        ("ControllerHandle", "EFI_HANDLE", "in"),
        ("DriverImageHandle", "EFI_HANDLE", "in"),
        ("ChildHandle", "EFI_HANDLE", "in"),
    )),
    _m(0x118, "OpenProtocol", (
        ("Handle", "EFI_HANDLE", "in"),
        ("Protocol", "EFI_GUID*", "in"),
        ("Interface", "VOID**", "out"),
        ("AgentHandle", "EFI_HANDLE", "in"),
        ("ControllerHandle", "EFI_HANDLE", "in"),
        ("Attributes", "UINT32", "in"),
    )),
    _m(0x120, "CloseProtocol", (
        ("Handle", "EFI_HANDLE", "in"),
        ("Protocol", "EFI_GUID*", "in"),
        ("AgentHandle", "EFI_HANDLE", "in"),
        ("ControllerHandle", "EFI_HANDLE", "in"),
    )),
    _m(0x128, "OpenProtocolInformation", (
        ("Handle", "EFI_HANDLE", "in"),
        ("Protocol", "EFI_GUID*", "in"),
        ("EntryBuffer", "EFI_OPEN_PROTOCOL_INFORMATION_ENTRY**", "out"),
        ("EntryCount", "UINTN*", "out"),
    )),
    _m(0x130, "ProtocolsPerHandle", (
        ("Handle", "EFI_HANDLE", "in"),
        ("ProtocolBuffer", "EFI_GUID***", "out"),
        ("ProtocolBufferCount", "UINTN*", "out"),
    )),
    _m(0x138, "LocateHandleBuffer", (
        ("SearchType", "EFI_LOCATE_SEARCH_TYPE", "in"),
        ("Protocol", "EFI_GUID*", "in"),
        ("SearchKey", "VOID*", "in"),
        ("NoHandles", "UINTN*", "out"),
        ("Buffer", "EFI_HANDLE**", "out"),
    ), note="Allocates Buffer; caller must FreePool it."),
    _m(0x140, "LocateProtocol", (
        ("Protocol", "EFI_GUID*", "in"),
        ("Registration", "VOID*", "in"),
        ("Interface", "VOID**", "out"),
    ), note="The easiest way to get ConOut's siblings; no handle juggling."),
    _m(0x148, "InstallMultipleProtocolInterfaces", (
        ("Handle", "EFI_HANDLE*", "inout"),
        ("...", "VARARGS", "in"),
    ), note="Varargs terminated by a NULL GUID; cannot be modelled exactly."),
    _m(0x150, "UninstallMultipleProtocolInterfaces", (
        ("Handle", "EFI_HANDLE", "in"),
        ("...", "VARARGS", "in"),
    )),
    _m(0x158, "CalculateCrc32", (
        ("Data", "VOID*", "in"),
        ("DataSize", "UINTN", "in"),
        ("Crc32", "UINT32*", "out"),
    )),
    _m(0x160, "CopyMem", (
        ("Destination", "VOID*", "in"),
        ("Source", "VOID*", "in"),
        ("Length", "UINTN", "in"),
    ), "VOID"),
    _m(0x168, "SetMem", (
        ("Buffer", "VOID*", "in"),
        ("Size", "UINTN", "in"),
        ("Value", "UINT8", "in"),
    ), "VOID"),
    _m(0x170, "CreateEventEx", (
        ("Type", "UINT32", "in"),
        ("NotifyTpl", "EFI_TPL", "in"),
        ("NotifyFunction", "EFI_EVENT_NOTIFY", "in"),
        ("NotifyContext", "VOID*", "in"),
        ("EventGroup", "EFI_GUID*", "in"),
        ("Event", "EFI_EVENT*", "out"),
    ), note="Same as CreateEvent plus an event group. Six arguments: the "
            "EventGroup pointer is the fifth and travels in R9, the out "
            "pointer is the sixth and goes on the stack past the shadow "
            "space, which is the easiest one to get wrong."),
)


# --------------------------------------------------------------------------
# Runtime Services
# --------------------------------------------------------------------------

RUNTIME_SERVICES = (
    _m(0x18, "GetTime", (
        ("Time", "EFI_TIME*", "out"),
        ("Capabilities", "EFI_TIME_CAPABILITIES*", "out"),
    )),
    _m(0x20, "SetTime", (("Time", "EFI_TIME*", "in"),)),
    _m(0x28, "GetWakeupTime", (
        ("Enabled", "BOOLEAN*", "out"),
        ("Pending", "BOOLEAN*", "out"),
        ("Time", "EFI_TIME*", "out"),
    )),
    _m(0x30, "SetWakeupTime", (
        ("Enable", "BOOLEAN", "in"),
        ("Time", "EFI_TIME*", "in"),
    )),
    _m(0x38, "SetVirtualAddressMap", (
        ("MemoryMapSize", "UINTN", "in"),
        ("DescriptorSize", "UINTN", "in"),
        ("DescriptorVersion", "UINT32", "in"),
        ("VirtualMap", "EFI_MEMORY_DESCRIPTOR*", "in"),
    ), note="Only legal once, after ExitBootServices."),
    _m(0x40, "ConvertPointer", (
        ("DebugDisposition", "UINTN", "in"),
        ("Address", "VOID**", "inout"),
    ), note="Identity mapping here: the pointer is left untouched."),
    _m(0x48, "GetVariable", (
        ("VariableName", "CHAR16*", "in"),
        ("VendorGuid", "EFI_GUID*", "in"),
        ("Attributes", "UINT32*", "out"),
        ("DataSize", "UINTN*", "inout"),
        ("Data", "VOID*", "out"),
    ), note="Data==NULL is only valid while DataSize is too small."),
    _m(0x50, "GetNextVariableName", (
        ("VariableNameSize", "UINTN*", "inout"),
        ("VariableName", "CHAR16*", "inout"),
        ("VendorGuid", "EFI_GUID*", "inout"),
    ), note="Start with VariableName pointing at a single NUL."),
    _m(0x58, "SetVariable", (
        ("VariableName", "CHAR16*", "in"),
        ("VendorGuid", "EFI_GUID*", "in"),
        ("Attributes", "UINT32", "in"),
        ("DataSize", "UINTN", "in"),
        ("Data", "VOID*", "in"),
    ), note="DataSize 0 without APPEND_WRITE deletes the variable."),
    _m(0x60, "GetNextHighMonotonicCount", (("HighCount", "UINT32*", "out"),)),
    _m(0x68, "ResetSystem", (
        ("ResetType", "EFI_RESET_TYPE", "in"),
        ("ResetStatus", "EFI_STATUS", "in"),
        ("DataSize", "UINTN", "in"),
        ("ResetData", "VOID*", "in"),
    ), "VOID", "Does not return."),
    _m(0x70, "UpdateCapsule", (
        ("CapsuleHeaderArray", "EFI_CAPSULE_HEADER**", "in"),
        ("CapsuleCount", "UINTN", "in"),
        ("ScatterGatherList", "EFI_PHYSICAL_ADDRESS", "in"),
    )),
    _m(0x78, "QueryCapsuleCapabilities", (
        ("CapsuleHeaderArray", "EFI_CAPSULE_HEADER**", "in"),
        ("CapsuleCount", "UINTN", "in"),
        ("MaximumCapsuleSize", "UINT64*", "out"),
        ("ResetType", "EFI_RESET_TYPE*", "out"),
    )),
    _m(0x80, "QueryVariableInfo", (
        ("Attributes", "UINT32", "in"),
        ("MaximumVariableStorageSize", "UINT64*", "out"),
        ("RemainingVariableStorageSize", "UINT64*", "out"),
        ("MaximumVariableSize", "UINT64*", "out"),
    )),
)


# --------------------------------------------------------------------------
# Protocol interfaces
# --------------------------------------------------------------------------

SIMPLE_TEXT_OUTPUT = (
    _this(0x00, "Reset", (("ExtendedVerification", "BOOLEAN", "in"),)),
    _this(0x08, "OutputString", (("String", "CHAR16*", "in"),),
          note="The one you actually call. CRLF does not move to column 0 "
               "unless the device honours \\r; print the \\r yourself."),
    _this(0x10, "TestString", (("String", "CHAR16*", "in"),)),
    _this(0x18, "QueryMode", (
        ("ModeNumber", "UINTN", "in"),
        ("Columns", "UINTN*", "out"),
        ("Rows", "UINTN*", "out"),
    )),
    _this(0x20, "SetMode", (("ModeNumber", "UINTN", "in"),)),
    _this(0x28, "SetAttribute", (("Attribute", "UINTN", "in"),)),
    _this(0x30, "ClearScreen", ()),
    _this(0x38, "SetCursorPosition", (
        ("Column", "UINTN", "in"),
        ("Row", "UINTN", "in"),
    )),
    _this(0x40, "EnableCursor", (("Visible", "BOOLEAN", "in"),)),
    # Mode is not a method: it is a pointer to EFI_SIMPLE_TEXT_OUTPUT_MODE.
    # Listing it here keeps the interface description complete, and
    # ``method_in_interface`` still ignores it because it is a Field.
    Field(0x48, "Mode", "EFI_SIMPLE_TEXT_OUTPUT_MODE*"),
)

SIMPLE_TEXT_INPUT = (
    _this(0x00, "Reset", (("ExtendedVerification", "BOOLEAN", "in"),)),
    _this(0x08, "ReadKeyStroke", (("Key", "EFI_INPUT_KEY*", "out"),),
          note="Returns EFI_NOT_READY when no key is pending; poll or use WaitForKey."),
)

FILE_PROTOCOL = (
    Field(0x00, "Revision", "UINT64"),
    _this(0x08, "Open", (
        ("NewHandle", "EFI_FILE_PROTOCOL**", "out"),
        ("FileName", "CHAR16*", "in"),
        ("OpenMode", "UINT64", "in"),
        ("Attributes", "UINT64", "in"),
    ), note="OpenMode is READ|WRITE|CREATE; CREATE alone is not enough."),
    _this(0x10, "Close", ()),
    _this(0x18, "Delete", ()),
    _this(0x20, "Read", (
        ("BufferSize", "UINTN*", "inout"),
        ("Buffer", "VOID*", "out"),
    ), note="At EOF returns EFI_SUCCESS with BufferSize 0, not an error."),
    _this(0x28, "Write", (
        ("BufferSize", "UINTN*", "inout"),
        ("Buffer", "VOID*", "in"),
    )),
    _this(0x30, "GetPosition", (("Position", "UINT64*", "out"),)),
    _this(0x38, "SetPosition", (("Position", "UINT64", "in"),)),
    _this(0x40, "GetInfo", (
        ("InformationType", "EFI_GUID*", "in"),
        ("BufferSize", "UINTN*", "inout"),
        ("Buffer", "VOID*", "out"),
    )),
    _this(0x48, "SetInfo", (
        ("InformationType", "EFI_GUID*", "in"),
        ("BufferSize", "UINTN", "in"),
        ("Buffer", "VOID*", "in"),
    )),
    _this(0x50, "Flush", ()),
)

SIMPLE_FILE_SYSTEM = (
    _this(0x00, "Revision", (), "UINT64"),
    _this(0x08, "OpenVolume", (("Root", "EFI_FILE_PROTOCOL**", "out"),)),
)

GRAPHICS_OUTPUT = (
    Field(0x00, "Revision", "UINT32"),
    _this(0x08, "QueryMode", (
        ("ModeNumber", "UINT32", "in"),
        ("SizeOfInfo", "UINTN*", "out"),
        ("Info", "EFI_GRAPHICS_OUTPUT_MODE_INFORMATION**", "out"),
    )),
    _this(0x10, "SetMode", (("ModeNumber", "UINT32", "in"),)),
    _this(0x18, "Blt", (
        ("BltBuffer", "EFI_GRAPHICS_OUTPUT_BLT_PIXEL*", "in"),
        ("BltOperation", "EFI_GRAPHICS_OUTPUT_BLT_OPERATION", "in"),
        ("SourceX", "UINTN", "in"),
        ("SourceY", "UINTN", "in"),
        ("DestinationX", "UINTN", "in"),
        ("DestinationY", "UINTN", "in"),
        ("Width", "UINTN", "in"),
        ("Height", "UINTN", "in"),
        ("Delta", "UINTN", "in"),
    )),
    Field(0x20, "Mode", "EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE*"),
)

SIMPLE_NETWORK = (
    Field(0x00, "Revision", "UINT64"),
    _this(0x08, "Start", ()),
    _this(0x10, "Stop", ()),
    _this(0x18, "Initialize", (
        ("ExtraRxBufferSize", "UINTN", "in"),
        ("ExtraTxBufferSize", "UINTN", "in"),
    )),
    _this(0x20, "Reset", (("ExtendedVerification", "BOOLEAN", "in"),)),
    _this(0x28, "Shutdown", ()),
    _this(0x30, "ReceiveFilters", (
        ("Enable", "UINT32", "in"),
        ("Disable", "UINT32", "in"),
        ("ResetMCastFilter", "BOOLEAN", "in"),
        ("MCastFilterCnt", "UINTN", "in"),
        ("MCastFilter", "EFI_MAC_ADDRESS*", "in"),
    )),
    _this(0x38, "StationAddress", (
        ("Reset", "BOOLEAN", "in"),
        ("New", "EFI_MAC_ADDRESS*", "inout"),
    )),
    _this(0x40, "Statistics", (
        ("StatisticsSize", "UINTN*", "inout"),
        ("StatisticsTable", "EFI_NETWORK_STATISTICS*", "out"),
    )),
    _this(0x48, "MCastIpToMac", (
        ("IPv6", "BOOLEAN", "in"),
        ("IP", "EFI_IP_ADDRESS*", "in"),
        ("MAC", "EFI_MAC_ADDRESS*", "out"),
    )),
    _this(0x50, "NvData", (
        ("ReadWrite", "BOOLEAN", "in"),
        ("Offset", "UINTN", "in"),
        ("BufferSize", "UINTN", "in"),
        ("Buffer", "VOID*", "inout"),
    )),
    _this(0x58, "GetStatus", (
        ("InterruptStatus", "UINT32*", "out"),
        ("TxBuf", "VOID**", "out"),
    )),
    _this(0x60, "Transmit", (
        ("HeaderSize", "UINTN", "in"),
        ("BufferSize", "UINTN", "in"),
        ("Buffer", "VOID*", "in"),
        ("SourceAddr", "EFI_MAC_ADDRESS*", "in"),
        ("DestAddr", "EFI_MAC_ADDRESS*", "in"),
        ("Protocol", "UINT16*", "in"),
    )),
    _this(0x68, "Receive", (
        ("HeaderSize", "UINTN*", "inout"),
        ("BufferSize", "UINTN*", "inout"),
        ("Buffer", "VOID*", "out"),
        ("SourceAddr", "EFI_MAC_ADDRESS*", "out"),
        ("DestAddr", "EFI_MAC_ADDRESS*", "out"),
        ("Protocol", "UINT16*", "out"),
    ), note="EFI_NOT_READY when the queue is empty, not an error."),
    Field(0x70, "WaitForPacket", "EFI_EVENT"),
    Field(0x78, "Mode", "EFI_SIMPLE_NETWORK_MODE*"),
)


#: Table-shaped protocol interfaces, by name.
#:
#: ``FILE_PROTOCOL`` is listed separately below because it starts with a
#: revision field rather than a function pointer; ``interface_of`` handles both.
INTERFACES = {
    "EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL": SIMPLE_TEXT_OUTPUT,
    "EFI_SIMPLE_TEXT_INPUT_PROTOCOL": SIMPLE_TEXT_INPUT,
    "EFI_SIMPLE_FILE_SYSTEM_PROTOCOL": SIMPLE_FILE_SYSTEM,
    "EFI_FILE_PROTOCOL": FILE_PROTOCOL,
    "EFI_GRAPHICS_OUTPUT_PROTOCOL": GRAPHICS_OUTPUT,
    "EFI_SIMPLE_NETWORK_PROTOCOL": SIMPLE_NETWORK,
}


# --------------------------------------------------------------------------
# Protocols (GUID + interface)
# --------------------------------------------------------------------------

PROTOCOLS = {
    p.name: p for p in (
        Protocol("EFI_LOADED_IMAGE_PROTOCOL",
                 "5b1b31a1-9562-11d2-8e3f-00a0c969723b",
                 "EFI_LOADED_IMAGE_PROTOCOL"),
        Protocol("EFI_DEVICE_PATH_PROTOCOL",
                 "09576e91-6d3f-11d2-8e39-00a0c969723b",
                 "EFI_DEVICE_PATH_PROTOCOL"),
        Protocol("EFI_SIMPLE_FILE_SYSTEM_PROTOCOL",
                 "964e5b22-6459-11d2-8e39-00a0c969723b",
                 "EFI_SIMPLE_FILE_SYSTEM_PROTOCOL"),
        Protocol("EFI_FILE_INFO", "09576e92-6d3f-11d2-8e39-00a0c969723b",
                 "EFI_FILE_INFO",
                 "An information type for GetInfo/SetInfo, not a protocol."),
        Protocol("EFI_GRAPHICS_OUTPUT_PROTOCOL",
                 "9042a9de-23dc-4a38-96fb-7aded080516a",
                 "EFI_GRAPHICS_OUTPUT_PROTOCOL"),
        Protocol("EFI_SIMPLE_NETWORK_PROTOCOL",
                 "a19832b9-ac25-11d3-9a2d-0090273fc14d",
                 "EFI_SIMPLE_NETWORK_PROTOCOL"),
        Protocol("EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL",
                 "387477c2-69c7-11d2-8e39-00a0c969723b",
                 "EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL",
                 "Normally reached via SystemTable->ConOut, not by GUID."),
        Protocol("EFI_SIMPLE_TEXT_INPUT_PROTOCOL",
                 "387477c1-69c7-11d2-8e39-00a0c969723b",
                 "EFI_SIMPLE_TEXT_INPUT_PROTOCOL",
                 "Normally reached via SystemTable->ConIn."),
        Protocol("EFI_GLOBAL_VARIABLE",
                 "8be4df61-93ca-11d2-aa0d-00e098032b8c", None,
                 "Namespace GUID for BootOrder/Boot####, not a protocol."),
    )
}


# --------------------------------------------------------------------------
# Status codes worth naming in tooling output
# --------------------------------------------------------------------------

STATUS_CODES = {
    0x0000000000000000: "EFI_SUCCESS",
    0x8000000000000001: "EFI_LOAD_ERROR",
    0x8000000000000002: "EFI_INVALID_PARAMETER",
    0x8000000000000003: "EFI_UNSUPPORTED",
    0x8000000000000004: "EFI_BAD_BUFFER_SIZE",
    0x8000000000000005: "EFI_BUFFER_TOO_SMALL",
    0x8000000000000006: "EFI_NOT_READY",
    0x8000000000000007: "EFI_DEVICE_ERROR",
    0x8000000000000008: "EFI_WRITE_PROTECTED",
    0x8000000000000009: "EFI_OUT_OF_RESOURCES",
    0x800000000000000A: "EFI_VOLUME_CORRUPTED",
    0x800000000000000B: "EFI_VOLUME_FULL",
    0x800000000000000C: "EFI_NO_MEDIA",
    0x800000000000000D: "EFI_MEDIA_CHANGED",
    0x800000000000000E: "EFI_NOT_FOUND",
    0x800000000000000F: "EFI_ACCESS_DENIED",
    0x8000000000000012: "EFI_TIMEOUT",
    0x8000000000000013: "EFI_NOT_STARTED",
    0x8000000000000014: "EFI_ALREADY_STARTED",
    0x8000000000000015: "EFI_ABORTED",
    0x8000000000000018: "EFI_PROTOCOL_ERROR",
    0x800000000000001A: "EFI_SECURITY_VIOLATION",
}


# --------------------------------------------------------------------------
# Lookup
# --------------------------------------------------------------------------

#: Which table a method name belongs to, for :func:`method_at`.
_TABLES = {
    "boot": BOOT_SERVICES,
    "runtime": RUNTIME_SERVICES,
}


def method_at(table, offset):
    """Return the :class:`Method` at ``offset`` in ``table``, or ``None``.

    An offset that falls inside the 24-byte header returns ``None`` -- that is
    the header, not a method, and treating it as one is how a disassembly
    annotation ends up confidently naming the wrong function.
    """
    for method in _TABLES[table]:
        if method.offset == offset:
            return method
    return None


def methods(table):
    """All methods of ``table``, ordered by offset."""
    return sorted(_TABLES[table], key=lambda m: m.offset)


def table_size(table):
    """Header size a services table should report: last method + 8."""
    return methods(table)[-1].offset + 8


def struct_for(name):
    """Return the :class:`Struct` called ``name``, or ``None``."""
    return STRUCTS.get(name)


def interface_of(protocol_name):
    """Return the method/field tuple describing a protocol, or ``None``."""
    return INTERFACES.get(protocol_name)


def method_in_interface(protocol_name, offset):
    """Return the method at ``offset`` within a protocol interface, or ``None``."""
    for entry in INTERFACES.get(protocol_name) or ():
        if isinstance(entry, Method) and entry.offset == offset:
            return entry
    return None


def protocol_by_name(name):
    """Look a protocol up by either ``EFI_X_PROTOCOL`` or ``X``."""
    if name in PROTOCOLS:
        return PROTOCOLS[name]
    candidate = "EFI_%s_PROTOCOL" % name.upper()
    return PROTOCOLS.get(candidate)


def signature_for(table):
    """The 8-byte signature text a services table must start with."""
    return "BOOTSERV" if table == "boot" else "RUNTSERV"


def describe_method(table, offset):
    """One human-readable line for a function pointer, for CLI and traces."""
    method = method_at(table, offset)
    if method is None:
        return "%s+0x%03x  <not a method>" % (table, offset)
    args = ", ".join("%s %s" % (p.type, p.name) for p in method.params
                     if p.name != "This") or "void"
    return "%s+0x%03x  %s %s(%s)" % (table, offset, method.returns,
                                     method.name, args)
