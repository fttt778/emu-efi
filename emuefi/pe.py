"""Minimal PE/COFF loader: parse headers and map sections into an address space.

Only what a UEFI application image needs. No imports are resolved, no
relocations are applied -- an EFI application is linked at its ImageBase with
no IAT, so mapping sections at their virtual addresses is enough to execute it.
"""

import struct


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

        if self.machine != 0x8664:
            raise ValueError("not an x64 image: machine=0x%04x" % self.machine)

        opt = coff + 20
        magic = struct.unpack_from("<H", self.data, opt)[0]
        if magic != 0x20B:
            raise ValueError("not PE32+: magic=0x%04x" % magic)

        self.entry = struct.unpack_from("<I", self.data, opt + 16)[0]
        self.image_base = struct.unpack_from("<Q", self.data, opt + 24)[0]
        self.section_alignment = struct.unpack_from("<I", self.data, opt + 32)[0]
        self.file_alignment = struct.unpack_from("<I", self.data, opt + 36)[0]
        self.size_of_image = struct.unpack_from("<I", self.data, opt + 56)[0]
        self.size_of_headers = struct.unpack_from("<I", self.data, opt + 60)[0]
        self.subsystem = struct.unpack_from("<H", self.data, opt + 68)[0]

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
            blob = self.data[s.raw_off:s.raw_off + s.raw_size]
            uc.mem_write(load_base + s.vaddr, blob)

        # Zero the tail of each virtual section, as a loader must do for .bss.
        for s in self.sections:
            if s.vsize > s.raw_size and s.raw_size:
                pad = s.vsize - s.raw_size
                uc.mem_write(load_base + s.vaddr + s.raw_size, b"\x00" * pad)

        return load_base

    def summary(self):
        return ("%s: base=0x%x entry=0x%x size=0x%x sections=%s subsystem=%d"
                % (self.source, self.image_base, self.entry,
                   self.size_of_image,
                   ",".join(s.name for s in self.sections), self.subsystem))

    def __repr__(self):
        return "<PEImage %s base=0x%x entry=0x%x %d sections>" % (
            self.source, self.image_base, self.entry, len(self.sections))


def load(path):
    """Parse a PE image from disk."""
    with open(path, "rb") as f:
        return PEImage(f.read(), source=str(path))


def from_bytes(data, source="<bytes>"):
    return PEImage(data, source=source)
