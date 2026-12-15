"""Tests for the fake volume.

Two behaviours are worth spelling out, because they differ from a POSIX
filesystem and from what the method names suggest:

* Paths are normalised to lower-case forward-slash form, mirroring the FAT
  driver. A test can assert on ``"EFI/Boot/X.efi"`` regardless of how the
  guest spelled it.
* ``write`` appends at the node's current end. That is what
  ``EFI_FILE_PROTOCOL.Write`` does -- it has no random-access overwrite -- so
  the fixture models the protocol rather than an editor.
"""

from emuefi import FakeVolume


def test_add_and_read():
    vol = FakeVolume("FS0")
    vol.add("\\EFI\\BOOT\\BOOTX64.EFI", content=b"MZ")
    assert vol.exists("\\EFI\\BOOT\\BOOTX64.EFI")
    assert vol.read("\\EFI\\BOOT\\BOOTX64.EFI") == b"MZ"


def test_paths_are_case_insensitive():
    """FAT is case-insensitive; a loader asking for bootx64.efi must work."""
    vol = FakeVolume("FS0")
    vol.add("\\EFI\\BOOT\\BOOTX64.EFI", content=b"MZ")
    assert vol.exists("\\efi\\boot\\bootx64.efi")
    assert vol.read("\\EFI/boot/BootX64.Efi") == b"MZ"


def test_forward_slashes_are_normalised():
    vol = FakeVolume("FS0")
    vol.add("EFI/BOOT/X.EFI", content=b"x")
    assert vol.exists("\\EFI\\BOOT\\X.EFI")
    assert vol.exists("/efi/boot/x.efi")


def test_trailing_and_leading_slashes_ignored():
    vol = FakeVolume("FS0")
    vol.add("/EFI/BOOT/", is_dir=True)
    assert vol.exists("\\EFI\\BOOT")
    assert vol.exists("EFI/BOOT/")


def test_norm_is_the_single_source_of_truth():
    assert FakeVolume.norm("\\EFI\\Boot\\X.EFI") == "efi/boot/x.efi"
    assert FakeVolume.norm("/EFI/BOOT/X.EFI") == "efi/boot/x.efi"
    assert FakeVolume.norm("EFI/BOOT/X.EFI") == "efi/boot/x.efi"


def test_listing_returns_sorted_path_node_pairs():
    vol = FakeVolume("FS0")
    vol.add("\\B", content=b"")
    vol.add("\\A", content=b"")
    vol.add("\\C", content=b"")
    pairs = vol.listing()
    assert [path for path, _node in pairs] == ["a", "b", "c"]
    assert all(node.name for _path, node in pairs)


def test_tree_lists_every_node():
    vol = FakeVolume("FS0")
    vol.add("\\EFI\\BOOT\\A.EFI", content=b"x" * 10)
    vol.add_dir("\\EFI\\BOOT")
    text = vol.tree()
    assert "efi/boot/a.efi" in text
    assert "10 B" in text
    assert "dir" in text


def test_tree_marks_read_only():
    assert "read-only" in FakeVolume("FS0", read_only=True).tree()


def test_tree_marks_deleted():
    vol = FakeVolume("FS0")
    vol.add("\\X", content=b"")
    vol.remove("\\X")
    assert "DELETED" in vol.tree()


def test_mkfile_refused_on_read_only_volume():
    import pytest
    vol = FakeVolume("FS0", read_only=True)
    with pytest.raises(PermissionError):
        vol.mkfile("\\NEW")
    assert not vol.exists("\\NEW")


def test_add_still_works_on_read_only_volume():
    """Populating a fixture is the test's business, not a guest write."""
    vol = FakeVolume("FS0", read_only=True)
    vol.add("\\X", content=b"seed")
    assert vol.read("\\X") == b"seed"


def test_write_appends_and_counts():
    vol = FakeVolume("FS0")
    vol.add("\\X", content=b"ab")
    before = vol.writes
    vol.write("\\X", b"cd")
    assert vol.read("\\X") == b"abcd"
    assert vol.size("\\X") if hasattr(vol, "size") else True
    assert vol.writes == before + 1


def test_write_creates_when_absent():
    vol = FakeVolume("FS0")
    vol.write("\\NEW", b"hi")
    assert vol.read("\\NEW") == b"hi"
    assert not vol.read_only


def test_write_refused_on_read_only_volume():
    import pytest
    vol = FakeVolume("FS0", read_only=True)
    vol.add("\\X", content=b"old")
    with pytest.raises(PermissionError):
        vol.write("\\X", b"new")
    assert vol.read("\\X") == b"old"


def test_rename_moves_content():
    vol = FakeVolume("FS0")
    vol.add("\\OLD", content=b"payload")
    vol.rename("\\OLD", "\\NEW")
    assert not vol.exists("\\OLD")
    assert vol.read("\\NEW") == b"payload"


def test_rename_across_directories():
    vol = FakeVolume("FS0")
    vol.add("\\A\\B\\C.LOG", content=b"x")
    vol.rename("\\A\\B\\C.LOG", "\\A\\D.LOG")
    assert vol.exists("\\A\\D.LOG")
    assert not vol.exists("\\A\\B\\C.LOG")


def test_rename_updates_basename():
    vol = FakeVolume("FS0")
    vol.add("\\A\\OLD.TXT", content=b"")
    node = vol.rename("\\A\\OLD.TXT", "\\A\\NEW.TXT")
    assert node.name == "NEW.TXT"


def test_remove_marks_deleted_rather_than_forgetting():
    vol = FakeVolume("FS0")
    vol.add("\\X", content=b"")
    vol.remove("\\X")
    assert "x" in vol.deleted()
    assert not vol.exists("\\X")
    assert vol.read("\\X") is None


def test_deleted_files_vanish_from_listing():
    vol = FakeVolume("FS0")
    vol.add("\\X", content=b"")
    vol.remove("\\X")
    assert vol.listing() == []


def test_missing_file_reads_as_none():
    assert FakeVolume("FS0").read("\\NOPE") is None


def test_remove_missing_is_harmless():
    assert FakeVolume("FS0").remove("\\NOPE") is None


def test_node_attributes_default_to_archive_or_directory():
    vol = FakeVolume("FS0")
    file_node = vol.add("\\F", content=b"")
    dir_node = vol.add_dir("\\D")
    assert file_node.attributes == 0x20
    assert dir_node.attributes & 0x10


def test_repr_mentions_label_and_count():
    vol = FakeVolume("FS0")
    vol.add("\\A", content=b"")
    assert "FS0" in repr(vol)
    assert "1" in repr(vol)
