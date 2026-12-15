"""Build a minimal PE32+ EFI application from x86-64 assembly.

The emulator needs something to execute. Rather than ship opaque prebuilt
binaries, examples and tests are assembled from source at build time, so the
whole project stays self-contained and reviewable.

Assembling uses keystone. If it is not installed, ``build()`` raises
``BuildError`` with a clear message -- importing the package and using
``Emulator`` on an existing image needs no assembler at all.

What keystone accepts
---------------------
It is an assembler, not a linker, and its directive support is narrow:
``.byte``, ``.ascii``, ``.align``, ``.equ`` work; ``db``/``dw``/``dd``/``dq``,
``times``, and C-style escapes inside ``.ascii`` do not. So all data in this
project is emitted with ``.byte``, and wide values are encoded by Python.

Addressing ``__DATA__``
-----------------------
Text comes first, data follows in the same section, and ``__DATA__`` is a
*label* placed at the end of the text -- not a ``.equ`` constant. The
difference matters, and it cost a debugging session:

keystone treats an ``.equ`` symbol used inside a memory operand as an extern
needing relocation, so::

    .equ __DATA__, 0x101040
    mov r11, [__DATA__]        # -> 4c8b1d40101000  =  mov r11,[rip+0x101040]

It encodes RIP-relative and the effective address lands at ``rip + 0x101040``,
nowhere near the data. The same expression inside ``lea`` is encoded correctly,
which makes the bug maddening: some references to the blob work and others
read garbage.

A locally defined label is resolved during assembly and encodes absolutely::

    mov r11, [__DATA__]        # -> 4c8b1c2520101000  =  mov r11,[0x101020]
    ...
    .align 16
    __DATA__:

So ``build()`` appends that label after the caller's source and needs no
iteration at all: the label's address *is* the assembled text length, and
nothing in the text depends on it.
"""

import struct
from collections import namedtuple

DEFAULT_IMAGE_BASE = 0x00100000
SECTION_RVA = 0x1000
FILE_ALIGN = 0x200
SECTION_ALIGN = 0x1000
HEADER_SIZE = 0x40 + 4 + 20 + 0xF0 + 40
SUBSYSTEM_EFI_APPLICATION = 10
DATA_ALIGN = 16

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000

class BuildError(RuntimeError):
    pass


#: Result of :func:`build_ex`. ``data_address`` is the absolute virtual address
#: of the first data byte, i.e. what ``__DATA__`` resolves to -- needed by
#: callers that want to read back or patch the data region after a run.
Layout = namedtuple("Layout", "image data_address text_size")


def _assembler():
    try:
        from keystone import KS_ARCH_X86, KS_MODE_64, Ks
    except ImportError as exc:
        raise BuildError(
            "keystone-engine is required to assemble programs: "
            "pip install keystone-engine (%s)" % exc) from exc
    return Ks(KS_ARCH_X86, KS_MODE_64)


def assemble(source, address=DEFAULT_IMAGE_BASE + SECTION_RVA, assembler=None):
    """Assemble ``source`` as if it were loaded at ``address``."""
    ks = assembler or _assembler()
    try:
        encoded, count = ks.asm(source, address)
    except Exception as exc:                          # noqa: BLE001
        raise BuildError("keystone rejected the source: %s" % exc) from exc
    if not encoded:
        raise BuildError("keystone produced no output for the given source")
    return bytes(encoded), count


def align(value, alignment):
    return (value + alignment - 1) // alignment * alignment


#: Appended to every source so ``__DATA__`` resolves to the first data byte.
#: The alignment is a directive, so the label lands on a 16-byte boundary and
#: the data needs no further padding.
DATA_LABEL = "\n.align %d\n__DATA__:\n" % DATA_ALIGN


def build(source, data=b"", image_base=DEFAULT_IMAGE_BASE,
          section_rva=SECTION_RVA, entry=None,
          subsystem=SUBSYSTEM_EFI_APPLICATION):
    """Assemble ``source`` plus a ``data`` blob into a PE32+ EFI application.

    Inside ``source``, ``__DATA__`` expands to the absolute virtual address of
    the first data byte. ``entry`` is a byte offset into the assembled text;
    the default 0 means execution begins at the first instruction.
    """
    return build_ex(source, data, image_base=image_base,
                    section_rva=section_rva, entry=entry,
                    subsystem=subsystem).image


def build_ex(source, data=b"", image_base=DEFAULT_IMAGE_BASE,
             section_rva=SECTION_RVA, entry=None,
             subsystem=SUBSYSTEM_EFI_APPLICATION):
    """:func:`build`, but also report where the data landed."""
    data = bytes(data)
    code_base = image_base + section_rva
    text, _count = assemble(source + DATA_LABEL, code_base)

    # The label sits at the end of the text, so its offset is the text length.
    # A trailing label assembles to nothing, which is why this is exact rather
    # than iterative.
    offset = len(text)
    if offset % DATA_ALIGN:
        raise BuildError("data label is not %d-byte aligned (text is %d bytes)"
                         % (DATA_ALIGN, offset))

    total = offset + len(data)
    if not total:
        raise BuildError("empty image")
    if entry is None:
        entry_offset = 0
    else:
        entry_offset = int(entry)
        if not 0 <= entry_offset < len(text):
            raise BuildError("entry offset %d outside the %d-byte text section"
                             % (entry_offset, len(text)))

    blob = text + data
    image = _wrap(blob, image_base, section_rva, entry_offset, subsystem)
    return Layout(image, code_base + offset, offset)


def _wrap(blob, image_base, section_rva, entry_offset, subsystem):
    """Wrap a flat blob in PE headers."""
    vsize = len(blob)
    raw_size = align(vsize, FILE_ALIGN)
    headers_size = align(HEADER_SIZE, FILE_ALIGN)
    size_of_image = align(section_rva + vsize, SECTION_ALIGN)

    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)

    coff = struct.pack(
        "<4sHHIIIHH",
        b"PE\x00\x00",   # signature
        0x8664,          # Machine: AMD64
        1,               # NumberOfSections
        0,               # TimeDateStamp: zero for reproducible builds
        0,               # PointerToSymbolTable
        0,               # NumberOfSymbols
        0xF0,            # SizeOfOptionalHeader
        0x0022,          # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
    )

    opt = bytearray(0xF0)
    struct.pack_into("<H", opt, 0x00, 0x20B)                        # PE32+
    struct.pack_into("<I", opt, 0x10, section_rva + entry_offset)    # EntryPoint
    struct.pack_into("<I", opt, 0x14, section_rva)                   # BaseOfCode
    struct.pack_into("<Q", opt, 0x18, image_base)                    # ImageBase
    struct.pack_into("<I", opt, 0x20, SECTION_ALIGN)                 # SectionAlign
    struct.pack_into("<I", opt, 0x24, FILE_ALIGN)                    # FileAlign
    struct.pack_into("<HH", opt, 0x28, 0, 0)
    struct.pack_into("<HH", opt, 0x2C, 0, 0)
    struct.pack_into("<HH", opt, 0x30, 0, 0)
    struct.pack_into("<I", opt, 0x38, size_of_image)                 # SizeOfImage
    struct.pack_into("<I", opt, 0x3C, headers_size)                  # SizeOfHeaders
    struct.pack_into("<H", opt, 0x44, subsystem)                     # Subsystem
    struct.pack_into("<Q", opt, 0x48, 0x100000)                      # StackReserve
    struct.pack_into("<Q", opt, 0x50, 0x1000)                        # StackCommit
    struct.pack_into("<Q", opt, 0x58, 0x100000)                      # HeapReserve
    struct.pack_into("<Q", opt, 0x60, 0x1000)                        # HeapCommit
    struct.pack_into("<I", opt, 0x6C, 16)                            # NumRvaAndSizes

    characteristics = (IMAGE_SCN_CNT_CODE | IMAGE_SCN_CNT_INITIALIZED_DATA
                       | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ
                       | IMAGE_SCN_MEM_WRITE)
    section = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        vsize,
        section_rva,
        raw_size,
        headers_size,
        0, 0, 0, 0,
        characteristics,
    )

    header = bytes(dos) + coff + bytes(opt) + section
    if len(header) > headers_size:
        raise BuildError("PE headers overflow: %d > %d bytes"
                         % (len(header), headers_size))
    header = header.ljust(headers_size, b"\x00")
    return header + blob + b"\x00" * (raw_size - len(blob))


# ---------------------------------------------------------------- data helpers
def utf16z(text):
    """UTF-16LE bytes with a NUL terminator, as UEFI strings are stored."""
    return text.encode("utf-16-le") + b"\x00\x00"


def as_bytes(values):
    """Flatten ints and byte strings into one blob."""
    out = bytearray()
    for value in values:
        if isinstance(value, int):
            out.append(value & 0xFF)
        else:
            out += bytes(value)
    return bytes(out)


def qword(value):
    return struct.pack("<Q", value & 0xFFFFFFFFFFFFFFFF)


def dword(value):
    return struct.pack("<I", value & 0xFFFFFFFF)


def word(value):
    return struct.pack("<H", value & 0xFFFF)


def build_file(source_path, output_path, data=b"", **kwargs):
    """Assemble a ``.asm`` file and write the resulting PE image."""
    with open(source_path, encoding="utf-8") as handle:
        source = handle.read()
    image = build(source, data=data, **kwargs)
    with open(output_path, "wb") as handle:
        handle.write(image)
    return output_path


def main(argv=None):
    """``python -m emuefi.pebuild SOURCE.asm OUTPUT.efi``"""
    import os
    import sys

    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 2:
        print("usage: python -m emuefi.pebuild SOURCE.asm OUTPUT.efi")
        return 2
    try:
        path = build_file(argv[0], argv[1])
    except (BuildError, OSError) as exc:
        print("error: %s" % exc)
        return 1
    print("wrote %s (%d bytes)" % (path, os.path.getsize(path)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
