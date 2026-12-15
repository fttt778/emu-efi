"""Structural checks on the fake firmware tables.

These do not exercise guest code. They verify that the tables are shaped the way
UEFI 2.10 describes, because a wrong offset here does not crash -- it silently
reports the wrong function name in the trace, which is worse. Debugging
"why does my ConOut.OutputString show up as QueryMode" costs far more than
asserting the table up front.
"""

import pytest

from emuefi import Emulator, FakeVolume, pebuild
from emuefi.constants import (
    EFI_FILE_PROTOCOL_REVISION,
    EFI_GRAPHICS_OUTPUT_PROTOCOL_REVISION,
    EFI_SIMPLE_NETWORK_PROTOCOL_REVISION,
)

TABLE_SIZES = {
    "conout": 0x48,
    "conin": 0x10,
    "gop_protocol": 0x28,
    "snp_protocol": 0x80,
}


@pytest.fixture
def emu():
    return Emulator(pebuild.build("    ret\n"), volumes=[FakeVolume("FS0")])


def _entries(emu, base, size, skip=()):
    """Return ``{offset: pointer}`` for every non-null slot."""
    out = {}
    for offset in range(0, size, 8):
        value = emu.read_u64(base + offset)
        if value and offset not in skip:
            out[offset] = value
    return out


def test_conout_slots_are_all_distinct(emu):
    """A shared slot makes two different methods report the same name."""
    entries = _entries(emu, emu.conout, TABLE_SIZES["conout"])
    assert len(entries) == 9
    assert len(set(entries.values())) == 9, (
        "duplicate shim slot in ConOut: %r" % entries)


def test_conout_offsets_match_the_specification(emu):
    expected = [0x00, 0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38, 0x40]
    assert sorted(_entries(emu, emu.conout, TABLE_SIZES["conout"])) == expected


def test_conin_has_two_methods(emu):
    assert sorted(_entries(emu, emu.conin, TABLE_SIZES["conin"])) == [0x00, 0x08]


def test_gop_revision_is_a_32_bit_field(emu):
    """GOP opens with UINT32 Revision, so the first pointer is at 0x08."""
    assert emu.read_u32(emu.gop_protocol) == EFI_GRAPHICS_OUTPUT_PROTOCOL_REVISION
    assert emu.read_u64(emu.gop_protocol + 0x08) != 0


def test_gop_methods_are_querymode_setmode_blt(emu):
    """QueryMode 0x08, SetMode 0x10, Blt 0x18, Mode 0x20.

    SetMode is at 0x10, not 0x08 -- a guest written against an off-by-one table
    calls QueryMode and gets a plausible answer, which is why this is asserted.
    """
    pointers = _entries(emu, emu.gop_protocol, TABLE_SIZES["gop_protocol"],
                        skip=(0x00, 0x20))
    assert sorted(pointers) == [0x08, 0x10, 0x18]
    assert len(set(pointers.values())) == 3


def test_snp_revision_and_optional_waitforpacket(emu):
    """WaitForPacket is optional, so it stays null rather than being faked."""
    assert emu.read_u64(emu.snp_protocol) == EFI_SIMPLE_NETWORK_PROTOCOL_REVISION
    assert emu.read_u64(emu.snp_protocol + 0x70) == 0
    assert emu.read_u64(emu.snp_protocol + 0x78) != 0       # Mode


def test_snp_method_slots_are_distinct(emu):
    pointers = _entries(emu, emu.snp_protocol, TABLE_SIZES["snp_protocol"],
                        skip=(0x00, 0x70, 0x78))
    assert len(pointers) == 13
    assert len(set(pointers.values())) == 13


def test_file_protocol_revision_and_slots(emu):
    volume = FakeVolume("FS0")
    volume.add("\\a.txt", content=b"")
    emu = Emulator(pebuild.build("    ret\n"), volumes=[volume]).run()

    # Reach a file instance by walking the chain from the volume interface.
    from emuefi import FileHandle
    handle = FileHandle(volume, volume.get("\\a.txt"), "a.txt", 0)
    instance = emu._make_file_instance(handle)
    assert emu.read_u64(instance) == EFI_FILE_PROTOCOL_REVISION

    pointers = _entries(emu, instance, 0x58, skip=(0x00,))
    assert sorted(pointers) == [0x08, 0x10, 0x18, 0x20, 0x28,
                                0x30, 0x38, 0x40, 0x48, 0x50]
    assert len(set(pointers.values())) == 10
