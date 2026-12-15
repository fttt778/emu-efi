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
