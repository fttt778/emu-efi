"""Tests for the PE parser and builder."""

import pytest
from unicorn.x86_const import UC_X86_REG_RDX

from emuefi import Emulator, pe, pebuild

SIMPLE = """
    sub rsp, 0x28
    xor rcx, rcx
    add rsp, 0x28
    ret
"""


def _rdx_after(source, data):
    """Run ``source`` and return the value it left in RDX.

    Keystone chooses between a RIP-relative and an absolute encoding for a
    symbol reference depending on distance, so asserting on raw bytes would be
    brittle. Executing the instruction checks what the symbol really resolved
    to.
    """
    image = pebuild.build(source + "\n    ret\n", data=data)
    emu = Emulator(image).run()
    assert emu.fault is None, emu.fault
    return emu.uc.reg_read(UC_X86_REG_RDX)


def _data_start(data):
    image = pebuild.build("    ret\n", data=data)
    parsed = pe.PEImage(image, source="<t>")
    text = parsed.sections[0]
    blob = parsed.data[text.raw_off:text.raw_off + text.raw_size]
    return parsed.image_base + text.vaddr + blob.index(data)


def test_build_produces_parseable_image():
    parsed = pe.PEImage(pebuild.build(SIMPLE), source="<test>")
    assert parsed.machine == 0x8664
    assert parsed.num_sections == 1
    assert parsed.image_base == pebuild.DEFAULT_IMAGE_BASE
    assert parsed.subsystem == pebuild.SUBSYSTEM_EFI_APPLICATION
    assert parsed.is_efi_app
    assert [s.name for s in parsed.sections] == [".text"]


def test_build_is_reproducible():
    assert pebuild.build(SIMPLE, data=b"\x00" * 32) == \
        pebuild.build(SIMPLE, data=b"\x00" * 32)


def test_entry_offset_is_applied():
    parsed = pe.PEImage(pebuild.build(SIMPLE, entry=4), source="<test>")
    assert parsed.entry == pebuild.SECTION_RVA + 4


def test_data_is_inside_the_section():
    payload = pebuild.utf16z("hi")
    parsed = pe.PEImage(pebuild.build(SIMPLE, data=payload), source="<test>")
    text = parsed.sections[0]
    blob = parsed.data[text.raw_off:text.raw_off + text.raw_size]
    assert payload in blob
    assert blob.index(payload) % pebuild.DATA_ALIGN == 0


def test_data_symbol_points_at_first_data_byte():
    payload = pebuild.utf16z("probe")
    assert _rdx_after("    lea rdx, [__DATA__]", payload) == _data_start(payload)


def test_data_symbol_supports_offsets():
    payload = bytes(range(0x80))
    assert _rdx_after("    lea rdx, [__DATA__ + 0x20]", payload) == \
        _data_start(payload) + 0x20


def test_empty_source_is_rejected():
    with pytest.raises(pebuild.BuildError):
        pebuild.build("")


def test_bad_entry_offset_is_rejected():
    with pytest.raises(pebuild.BuildError):
        pebuild.build(SIMPLE, entry=999)


def test_rejects_non_mz():
    with pytest.raises(ValueError):
        pe.PEImage(b"\x00" * 128)


def test_rejects_truncated_header():
    with pytest.raises(ValueError):
        pe.PEImage(b"MZ" + b"\x00" * 10)


def test_utf16z_shape():
    assert pebuild.utf16z("A") == b"A\x00\x00\x00"


def test_align():
    assert pebuild.align(1, 0x1000) == 0x1000
    assert pebuild.align(0x1000, 0x1000) == 0x1000
    assert pebuild.align(0x1001, 0x1000) == 0x2000


# ------------------------------------------------------------------- PE32
def _pe32_image(section_names=(".text",), imports=()):
    """A minimal, structurally valid PE32 (32-bit) image.

    Built here rather than taken from a Windows installation so the parser's
    32-bit path is covered on any host. ``imports`` is a list of DLL names
    that get an import directory; an empty list means no directory at all.
    """
    import struct
    e_lfanew = 0x100
    opt_size = 0xE0
    headers = e_lfanew + 4 + 20 + opt_size + 40 * len(section_names)
    headers = (headers + 0x1FF) // 0x200 * 0x200
    data = bytearray(headers)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, e_lfanew)
    data[e_lfanew:e_lfanew + 4] = b"PE\x00\x00"
    coff = e_lfanew + 4
    struct.pack_into("<H", data, coff, 0x014C)             # i386
    struct.pack_into("<H", data, coff + 2, len(section_names))
    struct.pack_into("<H", data, coff + 16, opt_size)
    opt = coff + 20
    struct.pack_into("<H", data, opt, 0x10B)               # PE32
    struct.pack_into("<I", data, opt + 16, 0x1000)         # entry RVA
    struct.pack_into("<I", data, opt + 28, 0x400000)       # ImageBase
    struct.pack_into("<I", data, opt + 32, 0x1000)         # section align
    struct.pack_into("<I", data, opt + 36, 0x200)          # file align
    struct.pack_into("<I", data, opt + 56, 0x2000)         # SizeOfImage
    struct.pack_into("<I", data, opt + 60, headers)        # SizeOfHeaders
    struct.pack_into("<H", data, opt + 68, 1)              # native
    struct.pack_into("<I", data, opt + 92, 16)             # NumberOfRvaAndSizes

    table = opt + opt_size
    rva = 0x1000
    raw_cursor = headers
    raw_offsets = []
    for index, name in enumerate(section_names):
        entry = table + 40 * index
        data[entry:entry + 8] = name.encode("ascii")[:8].ljust(8, b"\x00")
        struct.pack_into("<I", data, entry + 8, 0x1000)     # VirtualSize
        struct.pack_into("<I", data, entry + 12, rva)       # VirtualAddress
        struct.pack_into("<I", data, entry + 16, 0x1000)    # SizeOfRawData
        struct.pack_into("<I", data, entry + 20, raw_cursor)
        struct.pack_into("<I", data, entry + 36, 0x60000020)
        raw_offsets.append(raw_cursor)
        raw_cursor += 0x1000
        rva += 0x1000
    data.extend(b"\x00" * (raw_cursor - len(data)))

    if imports:
        # Import descriptors live at the start of .text's raw bytes; names
        # follow them in the same section.
        blob = raw_offsets[0]
        rva0 = 0x1000
        name_rva = rva0 + 20 * (len(imports) + 1)
        cursor = blob + 20 * (len(imports) + 1)
        for i, dll in enumerate(imports):
            struct.pack_into("<IIIII", data, blob + 20 * i,
                             0, 0, 0, name_rva, 0)
            encoded = dll.encode("ascii") + b"\x00"
            data[cursor:cursor + len(encoded)] = encoded
            name_rva += len(encoded)
            cursor += len(encoded)
        # Import directory entry 1 in the PE32 data directory (at opt + 96).
        struct.pack_into("<II", data, opt + 96 + 8, rva0, 20 * (len(imports) + 1))
    return bytes(data)


def test_pe32_is_parsed_not_rejected():
    """32-bit drivers exist on a stock machine; the parser must read them.

    It used to refuse anything but x86-64, which made two real drivers show
    up as "unreadable". The emulator still refuses to execute them; the
    parser and the inspector do not need to.
    """
    image = pe.PEImage(_pe32_image(), source="<pe32>")
    assert image.machine == 0x014C
    assert image.is_64bit is False
    assert image.image_base == 0x400000
    assert image.entry == 0x1000
    assert image.subsystem == 1
    assert [s.name for s in image.sections] == [".text"]


def test_pe32_import_directory_is_read():
    image = pe.PEImage(_pe32_image(imports=["ntoskrnl.exe", "hal.dll"]))
    assert image.imports() == ["ntoskrnl.exe", "hal.dll"]


def test_an_image_without_imports_returns_an_empty_list():
    assert pe.PEImage(_pe32_image()).imports() == []
    assert pe.PEImage(pebuild.build(SIMPLE)).imports() == []


def test_pe32_with_unknown_magic_is_rejected():
    data = bytearray(_pe32_image())
    e_lfanew = 0x3C
    import struct
    opt = struct.unpack_from("<I", data, e_lfanew)[0] + 4 + 20
    struct.pack_into("<H", data, opt, 0x107)               # ROM image
    with pytest.raises(ValueError):
        pe.PEImage(bytes(data))


def test_the_emulator_refuses_32bit_code():
    """Parsing is shared; execution is not. The message names the machine."""
    with pytest.raises(ValueError) as caught:
        Emulator(_pe32_image())
    assert "0x014c" in str(caught.value)
