"""EFI status codes, GUIDs, and spec constants.

Values are taken from the UEFI Specification 2.10. Fields that vary between
revisions are noted inline.
"""

# ---------------------------------------------------------------- status codes
EFI_SUCCESS = 0x0000000000000000
EFI_LOAD_ERROR = 0x8000000000000001
EFI_INVALID_PARAMETER = 0x8000000000000002
EFI_UNSUPPORTED = 0x8000000000000003
EFI_BAD_BUFFER_SIZE = 0x8000000000000004
EFI_BUFFER_TOO_SMALL = 0x8000000000000005
EFI_NOT_READY = 0x8000000000000006
EFI_DEVICE_ERROR = 0x8000000000000007
EFI_WRITE_PROTECTED = 0x8000000000000008
EFI_OUT_OF_RESOURCES = 0x8000000000000009
EFI_VOLUME_CORRUPTED = 0x800000000000000A
EFI_VOLUME_FULL = 0x800000000000000B
EFI_NO_MEDIA = 0x800000000000000C
EFI_MEDIA_CHANGED = 0x800000000000000D
EFI_NOT_FOUND = 0x800000000000000E
EFI_ACCESS_DENIED = 0x800000000000000F
EFI_NO_RESPONSE = 0x8000000000000010
EFI_NO_MAPPING = 0x8000000000000011
EFI_TIMEOUT = 0x8000000000000012
EFI_NOT_STARTED = 0x8000000000000013
EFI_ALREADY_STARTED = 0x8000000000000014
EFI_ABORTED = 0x8000000000000015
EFI_ICMP_ERROR = 0x8000000000000016
EFI_TFTP_ERROR = 0x8000000000000017
EFI_PROTOCOL_ERROR = 0x8000000000000018
EFI_INCOMPATIBLE_VERSION = 0x8000000000000019
EFI_SECURITY_VIOLATION = 0x800000000000001A
EFI_CRC_ERROR = 0x800000000000001B
EFI_END_OF_MEDIA = 0x800000000000001C
EFI_END_OF_FILE = 0x800000000000001F
EFI_INVALID_LANGUAGE = 0x8000000000000020
EFI_COMPROMISED_DATA = 0x8000000000000021
EFI_IP_ADDRESS_CONFLICT = 0x8000000000000022
EFI_HTTP_ERROR = 0x8000000000000023


_STATUS_NAMES = {
    v: k for k, v in list(globals().items())
    if k.startswith("EFI_") and isinstance(v, int)
}


def status_name(code):
    """Human-readable name for an EFI_STATUS value."""
    code &= 0xFFFFFFFFFFFFFFFF
    return _STATUS_NAMES.get(code, "0x%016x" % code)


def is_error(code):
    """True when the high bit is set (spec: bit 63 is the error flag)."""
    return bool((code >> 63) & 1)


def guid_str(guid):
    """Format 16 EFI-order bytes as the canonical ``xxxxxxxx-xxxx-...`` text.

    EFI stores Data1/Data2/Data3 little-endian, so a raw byte dump does not
    read as the GUID everyone quotes. Printing it wrong makes a trace line
    actively misleading, so the conversion lives here once.
    """
    if len(guid) != 16:
        return "invalid-guid(%d bytes)" % len(guid)
    d1 = int.from_bytes(guid[0:4], "little")
    d2 = int.from_bytes(guid[4:6], "little")
    d3 = int.from_bytes(guid[6:8], "little")
    d4 = guid[8:16].hex()
    return "%08x-%04x-%04x-%s-%s" % (d1, d2, d3, d4[:4], d4[4:])


def guid_bytes(text):
    """Inverse of :func:`guid_str`: canonical text -> 16 EFI-order bytes.

    ``bytes.fromhex`` on a de-hyphenated GUID gives *big*-endian Data1/Data2/
    Data3, which does not equal the EFI layout. Tests that build a GUID that
    way compare unequal to the spec value and look like a bug in the emulator.
    """
    parts = text.replace("-", "").strip()
    if len(parts) != 32:
        raise ValueError("GUID must be 32 hex digits: %r" % text)
    d1 = int(parts[0:8], 16)
    d2 = int(parts[8:12], 16)
    d3 = int(parts[12:16], 16)
    tail = bytes.fromhex(parts[16:32])
    return (d1.to_bytes(4, "little") + d2.to_bytes(2, "little")
            + d3.to_bytes(2, "little") + tail)


# ---------------------------------------------------------------- GUIDs
# All stored in EFI byte order: Data1/Data2/Data3 little-endian, Data4 as bytes.

# Each GUID is quoted in the spec's canonical text form above it. A raw byte
# dump is unreadable and, worse, unverifiable: four of these were previously
# wrong and nothing caught it because the tests used the same constants.

# 5b1b31a1-9562-11d2-8e3f-00a0c969723b
GUID_LOADED_IMAGE = bytes([
    0xA1, 0x31, 0x1B, 0x5B, 0x62, 0x95, 0xD2, 0x11,
    0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B])

# 964e5b22-6459-11d2-8e39-00a0c969723b
GUID_SIMPLE_FILE_SYSTEM = bytes([
    0x22, 0x5B, 0x4E, 0x96, 0x59, 0x64, 0xD2, 0x11,
    0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B])

# 09576e91-6d3f-11d2-8e39-00a0c969723b
GUID_DEVICE_PATH = bytes([
    0x91, 0x6E, 0x57, 0x09, 0x3F, 0x6D, 0xD2, 0x11,
    0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B])

# 09576e92-6d3f-11d2-8e39-00a0c969723b
GUID_FILE_INFO = bytes([
    0x92, 0x6E, 0x57, 0x09, 0x3F, 0x6D, 0xD2, 0x11,
    0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B])

# 9042a9de-23dc-4a38-96fb-7aded080516a
GUID_GRAPHICS_OUTPUT = bytes([
    0xDE, 0xA9, 0x42, 0x90, 0xDC, 0x23, 0x38, 0x4A,
    0x96, 0xFB, 0x7A, 0xDE, 0xD0, 0x80, 0x51, 0x6A])

# a19832b9-ac25-11d3-9a2d-0090273fc14d
GUID_SIMPLE_NETWORK = bytes([
    0xB9, 0x32, 0x98, 0xA1, 0x25, 0xAC, 0xD3, 0x11,
    0x9A, 0x2D, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D])

# 387477c2-69c7-11d2-8e39-00a0c969723b
GUID_SIMPLE_TEXT_OUTPUT = bytes([
    0xC2, 0x77, 0x74, 0x38, 0xC7, 0x69, 0xD2, 0x11,
    0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B])

# EFI_GLOBAL_VARIABLE — the namespace holding boot variables (BootOrder,
# Boot####, BootNext, ...). Variable names are only unique within a GUID.
GUID_GLOBAL_VARIABLE = bytes([
    0x61, 0xDF, 0xE4, 0x8B, 0xCA, 0x93, 0xD2, 0x11,
    0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C])

GUID_NULL = bytes(16)

# ---------------------------------------------------------------- protocol revs
EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_REVISION = 0x00010000
EFI_FILE_PROTOCOL_REVISION = 0x00010000
EFI_FILE_PROTOCOL_REVISION2 = 0x00020000
EFI_LOADED_IMAGE_PROTOCOL_REVISION = 0x1000
EFI_GRAPHICS_OUTPUT_PROTOCOL_REVISION = 0x00010000
EFI_SIMPLE_NETWORK_PROTOCOL_REVISION = 0x00010000

# ---------------------------------------------------------------- file open modes
EFI_FILE_MODE_READ = 0x0000000000000001
EFI_FILE_MODE_WRITE = 0x0000000000000002
EFI_FILE_MODE_CREATE = 0x8000000000000000

# ---------------------------------------------------------------- file attributes
EFI_FILE_READ_ONLY = 0x0000000000000001
EFI_FILE_HIDDEN = 0x0000000000000002
EFI_FILE_SYSTEM = 0x0000000000000004
EFI_FILE_RESERVED = 0x0000000000000008
EFI_FILE_DIRECTORY = 0x0000000000000010
EFI_FILE_ARCHIVE = 0x0000000000000020
EFI_FILE_VALID_ATTR = 0x0000000000000037

# ---------------------------------------------------------------- variables
# EFI_VARIABLE_ATTRIBUTES (UEFI 2.10 table 9-1). The high 32 bits are a
# vendor UUID; everything below is the attribute mask.
EFI_VARIABLE_NON_VOLATILE = 0x0000000000000001
EFI_VARIABLE_BOOTSERVICE_ACCESS = 0x0000000000000002
EFI_VARIABLE_RUNTIME_ACCESS = 0x0000000000000004
EFI_VARIABLE_HARDWARE_ERROR_RECORD = 0x0000000000000008
EFI_VARIABLE_AUTHENTICATED_WRITE_ACCESS = 0x0000000000000010
EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS = 0x0000000000000020
EFI_VARIABLE_APPEND_WRITE = 0x0000000000000040
EFI_VARIABLE_ENHANCED_AUTHENTICATED_ACCESS = 0x0000000000000080
# Deletion marker: SetVariable with DataSize 0 and no append flag.
EFI_VARIABLE_ATTRIBUTES_MASK = 0x00000000000000FF

# Attributes a variable must have to be readable from runtime. 6.2.1.
EFI_VARIABLE_ACCESS_MASK = (EFI_VARIABLE_BOOTSERVICE_ACCESS
                            | EFI_VARIABLE_RUNTIME_ACCESS)

# ---------------------------------------------------------------- locate search type
ALL_HANDLES = 0x00
BY_REGISTER_NOTIFY = 0x01
BY_PROTOCOL = 0x02

# ---------------------------------------------------------------- memory types
EfiReservedMemoryType = 0
EfiLoaderCode = 1
EfiLoaderData = 2
EfiBootServicesCode = 3
EfiBootServicesData = 4
EfiRuntimeServicesCode = 5
EfiRuntimeServicesData = 6
EfiConventionalMemory = 7
EfiMaxMemoryType = 14

# ---------------------------------------------------------------- allocate types
#: EFI_ALLOCATE_TYPE. AllocateAddress is a demand for one exact address and
#: AllocateMaxAddress for one at or below the value passed in; treating either
#: as "anywhere" gives the caller a success it cannot act on.
AllocateAnyPages = 0
AllocateMaxAddress = 1
AllocateAddress = 2

# --------------------------------------------------- memory map attributes
#: Memory a guest can read and write, cacheable and write-back.
EFI_MEMORY_WB = 0x0000000000000008
#: Uncacheable. Used here for regions that are mapped but not usable RAM.
EFI_MEMORY_UC = 0x0000000000000001

# ---------------------------------------------------------------- alloc pool types
EFI_BOOT_SERVICES_DATA = EfiBootServicesData
EFI_LOADER_DATA = EfiLoaderData

# ---------------------------------------------------------------- device path
DEVICE_PATH_TYPE_HARDWARE = 0x01
DEVICE_PATH_TYPE_ACPI = 0x02
DEVICE_PATH_TYPE_MESSAGING = 0x03
DEVICE_PATH_TYPE_MEDIA = 0x04
DEVICE_PATH_TYPE_END = 0x7F

MEDIA_DEVICE_PATH = DEVICE_PATH_TYPE_MEDIA
MEDIA_HARDDRIVE_DP = 0x01
MEDIA_FILEPATH_DP = 0x04

END_ENTIRE_DEVICE_PATH_SUBTYPE = 0xFF
END_INSTANCE_DEVICE_PATH_SUBTYPE = 0x01

# ---------------------------------------------------------------- net
EFI_SIMPLE_NETWORK_RECEIVE_INTERRUPT = 0x01
EFI_SIMPLE_NETWORK_TRANSMIT_INTERRUPT = 0x02
EFI_SIMPLE_NETWORK_COMMAND_INTERRUPT = 0x04
EFI_SIMPLE_NETWORK_SOFTWARE_INTERRUPT = 0x08

# ---------------------------------------------------------------- graphics
PixelRedGreenBlueReserved8BitPerColor = 0
PixelBlueGreenRedReserved8BitPerColor = 1
