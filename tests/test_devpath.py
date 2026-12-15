"""Tests for EFI device path parsing and construction.

The builder functions return raw bytes, which is what the firmware passes
around; ``parse`` turns them back into ``DevicePathNode`` objects for
inspection. These tests pin both directions plus the parser's tolerance for
malformed input.
"""

from emuefi import devpath


def test_filepath_roundtrip():
    raw = devpath.build(devpath.filepath_node("\\EFI\\BOOT\\BOOTX64.EFI"))
    nodes = devpath.parse(raw)

    assert len(nodes) == 2
    assert nodes[0].type == devpath.MEDIA_DEVICE_PATH
    assert nodes[0].subtype == devpath.MEDIA_FILEPATH_DP
    assert nodes[0].filepath == "\\EFI\\BOOT\\BOOTX64.EFI"
    assert nodes[1].is_end
    assert devpath.filepath_of(raw) == "\\EFI\\BOOT\\BOOTX64.EFI"
    assert devpath.is_terminated(raw)


def test_filepath_body_is_utf16_with_nul():
    raw = devpath.filepath_node("\\a")
    length = int.from_bytes(raw[2:4], "little")
    assert length == len(raw)
    assert raw[4:] == "\\a".encode("utf-16-le") + b"\x00\x00"


def test_filepath_normalises_forward_slashes():
    raw = devpath.filepath_node("/EFI/BOOT/X.EFI")
    assert devpath.filepath_of(raw) == "\\EFI\\BOOT\\X.EFI"


def test_harddrive_node_is_42_bytes():
    raw = devpath.harddrive_node(partition_number=4)
    assert len(raw) == 42
    node = devpath.parse(raw)[0]
    assert node.kind == "HardDrive"
    assert node.type == devpath.MEDIA_DEVICE_PATH
    assert node.subtype == devpath.MEDIA_HARDDRIVE_DP


def test_harddrive_node_field_order():
    """Partition number, then start LBA, then size, then signature."""
    raw = devpath.harddrive_node(partition_number=3, start=0x800, size=0x96000,
                                 signature=bytes(range(16)))
    assert int.from_bytes(raw[4:8], "little") == 3
    assert int.from_bytes(raw[8:16], "little") == 0x800
    assert int.from_bytes(raw[16:24], "little") == 0x96000
    assert raw[24:40] == bytes(range(16))


def test_harddrive_rejects_bad_signature():
    import pytest
    with pytest.raises(ValueError):
        devpath.harddrive_node(signature=b"\x00" * 3)


def test_pci_node_fields():
    raw = devpath.pci_node(vendor=0x8086, device=0x1234, function=2, bus=7)
    node = devpath.parse(raw)[0]
    assert node.type == 0x01
    assert node.subtype == 0x01
    assert node.kind == "PCI"
    # Function, Device, VendorId, DeviceId, ChildController, Segment, Bus.
    assert len(raw) == 13
    assert raw[4] == 2                       # Function
    assert raw[5] == 0x34                    # Device
    assert int.from_bytes(raw[6:8], "little") == 0x8086   # VendorId
    assert int.from_bytes(raw[8:10], "little") == 0x1234   # DeviceId
    assert raw[12] == 7                      # BusNumber


def test_end_node_is_four_bytes():
    raw = devpath.end_node()
    assert raw == bytes([devpath.DEVICE_PATH_TYPE_END,
                         devpath.END_ENTIRE_DEVICE_PATH_SUBTYPE, 0x04, 0x00])


def test_build_appends_terminator_by_default():
    raw = devpath.build(devpath.filepath_node("\\x"))
    assert devpath.is_terminated(raw)

    unterm = devpath.build(devpath.filepath_node("\\x"), terminated=False)
    assert not devpath.is_terminated(unterm)


def test_parse_stops_at_end_entire():
    node = devpath.filepath_node("\\x")
    raw = node + devpath.end_node() + node + devpath.end_node()
    nodes = devpath.parse(raw)
    assert len(nodes) == 2, "parser must stop at the first END_ENTIRE"
    assert nodes[-1].is_end


def test_parse_tolerates_garbage():
    """Malformed device paths are attacker-controlled; never raise."""
    for blob in (b"", b"\x00", b"\x00\x00\x00", b"\xff" * 64,
                 b"\x04\x04\x00\x00"):
        assert isinstance(devpath.parse(blob), list)


def test_parse_marks_truncated_node_invalid():
    # Declares length 8 but only 4 bytes follow.
    nodes = devpath.parse(b"\x04\x04\x08\x00")
    assert len(nodes) == 1
    assert not nodes[0].valid


def test_parse_rejects_impossible_length():
    # A length below the 4-byte header cannot advance the cursor.
    nodes = devpath.parse(b"\x04\x04\x02\x00" + b"\xff" * 8)
    assert len(nodes) == 1
    assert not nodes[0].valid


def test_describe_lists_every_node():
    raw = devpath.build(devpath.harddrive_node(partition_number=4),
                        devpath.filepath_node("\\EFI\\BOOT\\BOOTX64.EFI"))
    text = devpath.describe(raw)
    assert "[0]" in text and "[1]" in text and "[2]" in text
    assert "HardDrive" in text
    assert "BOOTX64.EFI" in text


def test_describe_handles_empty():
    assert "empty" in devpath.describe(b"")


def test_filepath_of_returns_none_when_absent():
    assert devpath.filepath_of(b"") is None
    assert devpath.filepath_of(devpath.build(devpath.pci_node())) is None
