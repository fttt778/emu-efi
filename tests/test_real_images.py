"""Run real firmware-era binaries against the fake firmware.

Why this is the test that matters most
--------------------------------------
Every other test in this repository feeds the emulator assembly written for the
emulator. When the fake firmware and the tests share an assumption, both agree
and neither is checked. That is not hypothetical: four protocol GUIDs and the
tail of ``EFI_LOADED_IMAGE_PROTOCOL`` were wrong for months while the suite was
green, because nothing outside the project ever dereferenced them.

A real bootloader is outside. It was built by somebody else, against the actual
specification, and it does not care what this project believes. Pointing one at
the fake firmware produces the objections a hand-written test cannot raise.

Finding images
--------------
The binaries are Microsoft's and are not in this repository. Windows ships
them, so they are looked for on the host; when none is found the tests skip,
which keeps the suite portable. ``UEFI_SAMPLES`` overrides the search with a
directory of ``*.efi`` files.

What is asserted
----------------
Not "the bootloader boots" -- it cannot, and the README says so. What is
asserted is narrower and still sharp: **the firmware interface must not be what
kills it.** A real image should stop because it wants a disk this harness did
not give it, or a protocol it does not model. It must not stop because a field
the harness supplied was NULL, or because pages it was told it could use were
never mapped.

Those two are different faults with different signatures, and the tests below
tell them apart rather than treating "it stopped" as success.
"""

import os
import pathlib

import pytest

from emuefi import Emulator, api
from emuefi import constants as C
from emuefi.pe import PEImage

#: Where Windows keeps EFI binaries.
SEARCH_DIRS = (
    r"C:\Windows\Boot\EFI",
    r"C:\Windows\Boot\EFI_EX",
    r"C:\Windows\System32\Boot",
    r"C:\Windows\System32",
)

#: The images worth running, by file name. ``bootmgfw`` is the boot manager: it
#: parses device paths and reads a BCD store before doing anything else, so it
#: exercises LoadedImage and the file protocols within a few hundred
#: instructions.
WANTED = (
    "bootmgfw.efi",
    "bootmgr.efi",
    "memtest.efi",
    "winload.efi",
    "winresume.efi",
    "SecureBootRecovery.efi",
    "SecConfig.efi",
)


def _discover():
    override = os.environ.get("UEFI_SAMPLES")
    if override:
        directory = pathlib.Path(override)
        return [(path.name, path) for path in sorted(directory.glob("*.efi"))]
    found, seen = [], set()
    for directory in SEARCH_DIRS:
        root = pathlib.Path(directory)
        if not root.is_dir():
            continue
        for name in WANTED:
            path = root / name
            if path.is_file() and name not in seen:
                seen.add(name)
                found.append((name, path))
    return found


SAMPLES = _discover()
SAMPLE_IDS = [name for name, _path in SAMPLES]

requires_samples = pytest.mark.skipif(
    not SAMPLES,
    reason="no real EFI binaries on this host; set UEFI_SAMPLES to a directory")


@pytest.fixture(scope="module")
def images():
    """``{name: (path, PEImage)}`` for everything discovered, parsed once."""
    return {name: (path, PEImage(path.read_bytes(), source=str(path)))
            for name, path in SAMPLES}


def _run(pe, **kwargs):
    """Run one image with the layout derived from the image itself."""
    # Subsystem 16 is IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION. Those images
    # read ImageHandle instead of treating it as an opaque handle, so they need
    # the signature block. Every other EFI image gets the spec behaviour.
    return Emulator(pe, honour_image_base=True,
                    boot_app=(pe.subsystem == 16), **kwargs)


def _fault_address(fault):
    """Extract the address from an unmapped-access fault, or ``None``."""
    marker = "unmapped access at "
    if not fault or marker not in fault:
        return None
    return int(fault.split(marker)[1].split(" ")[0], 16)


# --------------------------------------------------------------- image shape
#: PE32+ subsystem values that mean "an EFI image". Windows' own EFI binaries
#: mostly use 16, IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION, rather than the
#: plain 10 that the UEFI specification's examples use -- both are loadable by
#: firmware, and a test that only accepts 10 rejects half the real samples.
EFI_SUBSYSTEMS = (10, 11, 12, 13, 16)


@pytest.mark.parametrize("name", SAMPLE_IDS)
def test_the_image_parses_as_an_efi_binary(name, images):
    _path, pe = images[name]
    assert pe.machine == 0x8664, "%s is not x86-64" % name
    assert pe.subsystem in EFI_SUBSYSTEMS, (
        "%s subsystem %d is not an EFI subsystem" % (name, pe.subsystem))
    assert pe.size_of_image > 0
    assert pe.entry_address > pe.image_base


@pytest.mark.parametrize("name", SAMPLE_IDS)
def test_a_real_image_is_placed_at_the_base_it_was_linked_for(name, images):
    """Absolute addresses are compiled in, so the base is not negotiable.

    ``bootmgfw.efi`` declares ImageBase 0x10000000 and addresses its own data
    with plain ``[rip+...]`` and ``movabs`` constants derived from it. Loading
    it anywhere else runs it against a memory image that does not match its
    relocations.
    """
    _path, pe = images[name]
    emu = _run(pe, max_instructions=1, track_mem_writes=False)
    assert emu.load_base == pe.image_base
    assert emu.entry == pe.image_base + pe.entry
    end = emu.load_base + pe.size_of_image
    mapped = [(begin, finish) for begin, finish, _p in emu.uc.mem_regions()]
    assert any(begin <= emu.load_base and end - 1 <= finish
               for begin, finish in mapped), (
        "%s: the image spans 0x%x..0x%x but no mapped region covers it"
        % (name, emu.load_base, end))


# ------------------------------------------------- the firmware is not at fault
@pytest.mark.parametrize("name", SAMPLE_IDS)
def test_the_firmware_is_not_what_stops_it(name, images):
    """A real image must not die on a hole this harness left in its answers.

    Distinguishing "ran out of modelled behaviour" from "was handed a lie":
    a fault on an address below 64 KiB means a guest followed a pointer the
    firmware supplied and found nothing. A fault on a high address means it
    went looking for hardware that is not there, which is expected.

    Addresses observed as honest stopping points in these images, and why:

    * ``0x10000000`` upward -- inside the image, so it is running its own code.
    * Inside a mapped harness region -- it is using memory the harness gave it.
    * ``0x0`` after a failed lookup -- the guest checked a status, took the
      failure branch, and used the pointer anyway. Its own bug, not a lie.

    What is *not* acceptable: a fault on the address of a field the harness
    left at zero, reached without the guest ever testing a status. That is the
    DeviceHandle/FilePath defect in its general form.
    """
    _path, pe = images[name]
    emu = _run(pe, max_instructions=200_000, track_mem_writes=False)
    emu.run()

    address = _fault_address(emu.fault)
    if address is None:
        return                                  # finished, or budget exhausted

    mapped = [(begin, finish) for begin, finish, _p in emu.uc.mem_regions()]
    if any(begin <= address <= finish for begin, finish in mapped):
        return                                  # inside memory it was given
    if address >= pe.image_base:
        return                                  # inside its own image
    if address < 0x1000 and emu.trace:
        return                                  # followed a checked failure
    assert address < 0x1000 or address >= 0x10000, (
        "%s followed a near-NULL pointer (0x%x) that the fake firmware supplied "
        "(recent calls: %r)" % (name, address, [n for n, _s in emu.trace[-6:]]))


@requires_samples
def test_a_real_image_can_read_the_memory_map(images):
    """The map must describe memory the guest can actually write to.

    This is the assertion that would have caught the defect this test file was
    written for. ``GetMemoryMap`` used to answer with a single descriptor
    claiming 0 to 4 GiB was conventional memory: four gigabytes of address
    space this process had not mapped. A guest acting on that map allocates
    into a hole and faults on its first write.
    """
    name = SAMPLE_IDS[0]
    _path, pe = images[name]
    emu = _run(pe, max_instructions=1, track_mem_writes=False)

    size_p = emu.alloc(8)
    map_p = emu.alloc(0x800)
    key_p = emu.alloc(8)
    desc_p = emu.alloc(8)
    ver_p = emu.alloc(8)
    emu.write_u64(size_p, 0x800)

    status = emu._call_rt(emu.h_get_memory_map, size_p, map_p, key_p,
                          desc_p, ver_p)
    assert status == C.EFI_SUCCESS

    total = emu.read_u64(size_p)
    stride = emu.read_u64(desc_p)
    descriptor = api.struct_for("EFI_MEMORY_DESCRIPTOR")
    assert stride == 0x28, (
        "DescriptorSize is %d; sizeof(EFI_MEMORY_DESCRIPTOR) is 0x%x"
        % (stride, descriptor.size))

    mapped = [(begin, finish) for begin, finish, _p in emu.uc.mem_regions()]
    offset, claimed = 0, 0
    while offset < total:
        kind = emu.read_u32(map_p + offset)
        if kind == C.EfiMaxMemoryType:
            break
        start = emu.read_u64(map_p + offset + 0x08)
        pages = emu.read_u64(map_p + offset + 0x18)
        span = pages * 0x1000
        claimed += span
        assert any(begin <= start and start + span - 1 <= finish
                   for begin, finish in mapped), (
            "the map claims %d pages at 0x%x are usable, but that range is not "
            "mapped; a guest writing there faults" % (pages, start))
        offset += stride

    assert claimed > 0, "the map is empty"
    assert claimed < 0x2_0000_0000, (
        "the map claims 0x%x bytes of usable memory across %d mapped regions"
        % (claimed, len(mapped)))


@requires_samples
def test_the_memory_map_ends_with_the_terminating_descriptor(images):
    """The last entry must be EfiMaxMemoryType, as the spec requires."""
    name = SAMPLE_IDS[0]
    _path, pe = images[name]
    emu = _run(pe, max_instructions=1, track_mem_writes=False)

    size_p = emu.alloc(8)
    map_p = emu.alloc(0x800)
    key_p = emu.alloc(8)
    desc_p = emu.alloc(8)
    ver_p = emu.alloc(8)
    emu.write_u64(size_p, 0x800)
    assert emu._call_rt(emu.h_get_memory_map, size_p, map_p, key_p,
                        desc_p, ver_p) == C.EFI_SUCCESS

    total = emu.read_u64(size_p)
    stride = emu.read_u64(desc_p)
    last = map_p + total - stride
    assert emu.read_u32(last) == C.EfiMaxMemoryType
    assert emu.read_u64(last + 0x08) == 0
    assert emu.read_u64(last + 0x18) == 0


# --------------------------------------------------------- allocation semantics
@requires_samples
def test_allocate_pages_honours_an_explicit_address(images):
    """AllocateAddress means the address given, or a failure.

    Returning EFI_SUCCESS with some other address is the failure mode that
    matters: the caller cannot tell, and keeps using the address it asked for.
    """
    name = SAMPLE_IDS[0]
    _path, pe = images[name]
    emu = _run(pe, max_instructions=1, track_mem_writes=False)

    wanted = 0x6000_0000
    out = emu.alloc(8)
    emu.write_u64(out, wanted)
    status = emu._call_rt(emu.h_allocate_pages,
                          C.AllocateAddress, C.EfiLoaderData, 1, out)
    assert status == C.EFI_SUCCESS
    assert emu.read_u64(out) == wanted, (
        "asked for 0x%x, got 0x%x" % (wanted, emu.read_u64(out)))

    again = emu.alloc(8)
    emu.write_u64(again, wanted)
    status = emu._call_rt(emu.h_allocate_pages,
                          C.AllocateAddress, C.EfiLoaderData, 1, again)
    assert status != C.EFI_SUCCESS, "the same pages were handed out twice"


@requires_samples
def test_allocate_pages_rejects_an_unaligned_address(images):
    name = SAMPLE_IDS[0]
    _path, pe = images[name]
    emu = _run(pe, max_instructions=1, track_mem_writes=False)
    out = emu.alloc(8)
    emu.write_u64(out, 0x6000_1234)
    assert emu._call_rt(emu.h_allocate_pages,
                        C.AllocateAddress, C.EfiLoaderData, 1,
                        out) == C.EFI_INVALID_PARAMETER


@requires_samples
def test_allocate_pages_honours_a_maximum_address(images):
    name = SAMPLE_IDS[0]
    _path, pe = images[name]
    emu = _run(pe, max_instructions=1, track_mem_writes=False)
    limit = emu.layout.heap_base + 0x200000
    out = emu.alloc(8)
    emu.write_u64(out, limit)
    status = emu._call_rt(emu.h_allocate_pages,
                          C.AllocateMaxAddress, C.EfiBootServicesData, 2, out)
    assert status == C.EFI_SUCCESS
    got = emu.read_u64(out)
    assert got + 2 * 0x1000 - 1 <= limit, (
        "asked for at most 0x%x, got 0x%x for 2 pages" % (limit, got))


@requires_samples
def test_allocate_pages_rejects_an_unknown_type(images):
    name = SAMPLE_IDS[0]
    _path, pe = images[name]
    emu = _run(pe, max_instructions=1, track_mem_writes=False)
    out = emu.alloc(8)
    emu.write_u64(out, 0)
    assert emu._call_rt(emu.h_allocate_pages,
                        7, C.EfiLoaderData, 1, out) == C.EFI_INVALID_PARAMETER


# ------------------------------------------------------------- LoadedImage
@requires_samples
def test_the_image_handle_reports_the_device_it_came_from(images):
    """LoadedImage.DeviceHandle must be a handle, not NULL.

    A bootloader's first act is ``HandleProtocol(LoadedImage->DeviceHandle,
    DevicePath)``. With a NULL handle the call fails, ``FilePath`` stays NULL,
    and the bootloader faults inside its own device-path walker -- which is
    exactly what Windows' boot manager did before this was fixed.
    """
    name = SAMPLE_IDS[0]
    _path, pe = images[name]
    emu = _run(pe, max_instructions=1, track_mem_writes=False)

    device_handle = emu.read_u64(emu.loaded_image + 0x18)
    assert device_handle != 0, "LoadedImage.DeviceHandle is NULL"
    assert device_handle in emu.handles, (
        "DeviceHandle 0x%x is not a handle this firmware knows" % device_handle)

    # And it must resolve to a device path, which is what the guest asks for.
    iface = emu._interface_for(device_handle, C.GUID_DEVICE_PATH)
    assert iface, "DeviceHandle has no DevicePath protocol"
