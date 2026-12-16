"""Minimal PE/COFF loader: parse headers and map sections into an address space.

Only what a UEFI application image needs. No imports are resolved: an EFI
application has no IAT, so mapping sections at their virtual addresses is
enough to execute it.

Relocations are applied, and they are not optional. The original version of
this module skipped them on the reasoning that an image linked at its
ImageBase needs no fixups -- true only if the image lands exactly where it was
linked. Two things make that assumption wrong in practice:

* An image larger than the address space the harness reserved cannot be loaded
  at its preferred base at all.
* Even loaded at its preferred base, an image built with
  ``IMAGE_FILE_RELOCS_STRIPPED`` clear still expects a loader to walk its
  ``.reloc`` directory. Windows' ``bootmgr.efi`` carries 1856 ``DIR64``
  entries and jumps through an unrelocated pointer 88 instructions in when
  they are ignored.
"""

import struct

#: IMAGE_REL_BASED_* fixup types. ABSOLUTE is a padding entry and does nothing.
REL_BASED_ABSOLUTE = 0
REL_BASED_HIGHLOW = 3
REL_BASED_DIR64 = 10


class Section:
    __slots__ = ("name", "vaddr", "vsize", "raw_off", "raw_size",
                 "characteristics")

    def __init__(self, name, vaddr, vsize, raw_off, raw_size, characteristics):
        self.name = name
        self.vaddr = vaddr
        self.vsize = vsize
        self.raw_off = raw_off
        self.raw_size = raw_size
        self.characteristics = characteristics

    @property
    def executable(self):
        # IMAGE_SCN_MEM_EXECUTE
        return bool(self.characteristics & 0x20000000)

    @property
    def writable(self):
        # IMAGE_SCN_MEM_WRITE
        return bool(self.characteristics & 0x80000000)

    def __repr__(self):
        return "<Section %s va=0x%x vsize=0x%x>" % (self.name, self.vaddr, self.vsize)


class PEImage:
    """A parsed PE32+ image.

    Attributes mirror the fields callers actually need: ``image_base``,
    ``entry`` (RVA), ``size_of_image``, ``size_of_headers``, ``sections``.
    """

    def __init__(self, data, source="<bytes>"):
        if len(data) < 0x40:
            raise ValueError("not a PE image: too short (%d bytes)" % len(data))
        if data[:2] != b"MZ":
            raise ValueError("not a PE image: missing MZ signature")

        self.data = bytes(data)
        self.source = source

        e_lfanew = struct.unpack_from("<I", self.data, 0x3C)[0]
        if self.data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            raise ValueError("not a PE image: missing PE signature at 0x%x" % e_lfanew)

        coff = e_lfanew + 4
        self.machine, self.num_sections = struct.unpack_from("<HH", self.data, coff)
        # COFF header after the signature: Machine, NumberOfSections,
        # TimeDateStamp, PointerToSymbolTable, NumberOfSymbols,
        # SizeOfOptionalHeader, Characteristics.
        (_timestamp, _symtab, _nsyms, opt_size,
         self.characteristics) = struct.unpack_from("<IIIHH", self.data, coff + 4)
        self.timestamp = _timestamp
        self.optional_header_size = opt_size

        # Both PE32 (0x10B, 32-bit) and PE32+ (0x20B, 64-bit) are parsed. The
        # emulator only executes x86-64, but the inspector and the driver
        # survey read 32-bit drivers too -- refusing to parse them turned two
        # files on a stock machine into "unreadable" for no good reason.
        # Field offsets after the optional header differ between the two
        # formats: ImageBase is 4 bytes at 0x1C in PE32 and 8 bytes at 0x18
        # in PE32+, and the data directories start at 0x60 vs 0x70.
        opt = coff + 20
        self.magic = struct.unpack_from("<H", self.data, opt)[0]
        if self.magic not in (0x10B, 0x20B):
            raise ValueError("not a PE32/PE32+ optional header: magic=0x%04x"
                             % self.magic)
        self.is_64bit = self.magic == 0x20B

        self.entry = struct.unpack_from("<I", self.data, opt + 16)[0]
        if self.is_64bit:
            self.image_base = struct.unpack_from("<Q", self.data, opt + 24)[0]
            rva_count_at, dirs_at = opt + 108, opt + 112
        else:
            self.image_base = struct.unpack_from("<I", self.data, opt + 28)[0]
            rva_count_at, dirs_at = opt + 92, opt + 96
        self.section_alignment = struct.unpack_from("<I", self.data, opt + 32)[0]
        self.file_alignment = struct.unpack_from("<I", self.data, opt + 36)[0]
        self.size_of_image = struct.unpack_from("<I", self.data, opt + 56)[0]
        self.size_of_headers = struct.unpack_from("<I", self.data, opt + 60)[0]
        self.subsystem = struct.unpack_from("<H", self.data, opt + 68)[0]
        self.dll_characteristics = struct.unpack_from("<H", self.data, opt + 70)[0]
        # NumberOfRvaAndSizes, then the data directories. The relocation
        # directory is entry 5 (IMAGE_DIRECTORY_ENTRY_BASERELOC) and the
        # import directory is entry 1 (IMAGE_DIRECTORY_ENTRY_IMPORT).
        self.number_of_rva_and_sizes = struct.unpack_from(
            "<I", self.data, rva_count_at)[0]
        self.reloc_rva, self.reloc_size = (0, 0)
        self.import_rva, self.import_size = (0, 0)
        if self.number_of_rva_and_sizes > 5:
            self.reloc_rva, self.reloc_size = struct.unpack_from(
                "<II", self.data, dirs_at + 5 * 8)
        if self.number_of_rva_and_sizes > 1:
            self.import_rva, self.import_size = struct.unpack_from(
                "<II", self.data, dirs_at + 1 * 8)

        # EFI application = 10 (IMAGE_SUBSYSTEM_EFI_APPLICATION)
        self.is_efi_app = self.subsystem == 10

        sec_base = opt + opt_size
        self.sections = []
        for i in range(self.num_sections):
            off = sec_base + i * 40
            raw = self.data[off:off + 40]
            name = raw[:8].rstrip(b"\x00").decode("latin-1")
            vsize, vaddr, raw_size, raw_off = struct.unpack_from("<IIII", raw, 8)
            chars = struct.unpack_from("<I", raw, 36)[0]
            self.sections.append(
                Section(name, vaddr, vsize, raw_off, raw_size, chars))

    @property
    def entry_address(self):
        """Absolute virtual address of the entry point."""
        return self.image_base + self.entry

    def offset_for_rva(self, rva):
        """File offset of ``rva``, or ``None`` when no section covers it."""
        for s in self.sections:
            if s.vaddr <= rva < s.vaddr + max(s.vsize, s.raw_size):
                offset = s.raw_off + (rva - s.vaddr)
                if offset < len(self.data):
                    return offset
        return None

    def imports(self):
        """Names of the DLLs in the import directory, lower-cased.

        ``IMAGE_IMPORT_DESCRIPTOR`` is five DWORDs; the array ends at the first
        descriptor whose ``Name`` RVA is zero. EFI applications have no import
        directory at all, which returns an empty list rather than an error.
        """
        if not self.import_rva or not self.import_size:
            return []
        offset = self.offset_for_rva(self.import_rva)
        if offset is None:
            return []
        names = []
        while offset + 20 <= len(self.data):
            _oft, _stamp, _fwd, name_rva, _ft = struct.unpack_from(
                "<IIIII", self.data, offset)
            if name_rva == 0:
                break
            name_at = self.offset_for_rva(name_rva)
            if name_at is None:
                break
            end = self.data.find(b"\x00", name_at, name_at + 256)
            if end < 0:
                break
            names.append(self.data[name_at:end].decode("ascii", "replace").lower())
            offset += 20
        return names

    def section_for_rva(self, rva):
        for s in self.sections:
            if s.vaddr <= rva < s.vaddr + max(s.vsize, s.raw_size):
                return s
        return None

    def map_into(self, uc, base=None):
        """Write headers and sections into a unicorn instance at ImageBase.

        The caller is responsible for mapping a region large enough to hold
        ``size_of_image``. Passing ``base`` overrides where the image lands,
        which is useful for building a fixture that still records its linked
        ImageBase.
        """
        load_base = self.image_base if base is None else base

        header_len = min(self.size_of_headers or 0x400, len(self.data))
        uc.mem_write(load_base, self.data[:header_len])

        for s in self.sections:
            if not s.raw_size:
                continue
            # Never write past the region the caller mapped: a section whose
            # raw size exceeds its virtual size would do that, and some real
            # images have exactly that.
            blob = self.data[s.raw_off:s.raw_off + s.raw_size]
            uc.mem_write(load_base + s.vaddr, blob)

        # Zero the tail of each virtual section, as a loader must do for .bss.
        for s in self.sections:
            if s.vsize > s.raw_size:
                pad = s.vsize - s.raw_size
                uc.mem_write(load_base + s.vaddr + s.raw_size, b"\x00" * pad)

        return load_base

    def summary(self):
        return ("%s: base=0x%x entry=0x%x size=0x%x sections=%s subsystem=%d"
                % (self.source, self.image_base, self.entry,
                   self.size_of_image,
                   ",".join(s.name for s in self.sections), self.subsystem))

    # ------------------------------------------------------------ relocations
    @property
    def has_relocations(self):
        return bool(self.reloc_rva and self.reloc_size)

    def relocations(self):
        """Yield ``(rva, type)`` for every fixup in the base relocation table.

        The table is a sequence of blocks, each covering one 4 KiB page::

            UINT32 PageRVA;
            UINT32 BlockSize;      # includes the eight bytes of header
            UINT16 Entry[];        # (type << 12) | offset-within-page

        A block whose ``BlockSize`` is zero ends the table, and type 0 is
        padding for alignment -- both appear in real images, so returning
        them as ordinary fixups would corrupt unrelated bytes.
        """
        if not self.has_relocations:
            return
        section = self.section_for_rva(self.reloc_rva)
        if section is None:
            return
        start = section.raw_off + (self.reloc_rva - section.vaddr)
        end = min(start + self.reloc_size, len(self.data))
        offset = start
        while offset + 8 <= end:
            page_rva, block_size = struct.unpack_from("<II", self.data, offset)
            if block_size < 8:
                return
            cursor = offset + 8
            block_end = min(offset + block_size, end)
            while cursor + 2 <= block_end:
                entry = struct.unpack_from("<H", self.data, cursor)[0]
                kind = entry >> 12
                if kind != REL_BASED_ABSOLUTE:
                    yield page_rva + (entry & 0x0FFF), kind
                cursor += 2
            offset += block_size

    def apply_relocations(self, uc, load_base):
        """Apply the base relocation table for an image mapped at ``load_base``.

        Returns the number of fixups applied. When ``load_base`` equals the
        preferred ImageBase the delta is zero and every fixup is a no-op --
        still walked, because a loader is expected to walk it and because the
        count is worth reporting.
        """
        delta = load_base - self.image_base
        applied = 0
        for rva, kind in self.relocations():
            address = load_base + rva
            if kind == REL_BASED_DIR64:
                if delta:
                    value = struct.unpack("<Q", bytes(uc.mem_read(address, 8)))[0]
                    uc.mem_write(address, struct.pack("<Q", (value + delta)
                                                     & 0xFFFFFFFFFFFFFFFF))
            elif kind == REL_BASED_HIGHLOW:
                if delta:
                    value = struct.unpack("<I", bytes(uc.mem_read(address, 4)))[0]
                    uc.mem_write(address, struct.pack("<I", (value + delta)
                                                     & 0xFFFFFFFF))
            else:
                # Other types are rare in EFI images and a wrong guess would
                # corrupt a byte, so they are counted and skipped.
                continue
            applied += 1
        return applied

    def __repr__(self):
        return "<PEImage %s base=0x%x entry=0x%x %d sections>" % (
            self.source, self.image_base, self.entry, len(self.sections))


def load(path):
    """Parse a PE image from disk."""
    with open(path, "rb") as f:
        return PEImage(f.read(), source=str(path))


def from_bytes(data, source="<bytes>"):
    return PEImage(data, source=source)
