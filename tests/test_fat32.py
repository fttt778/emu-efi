"""FAT32 images, checked by an independent reader.

The reader in ``fat32_reader.py`` is written from the specification, not by
inverting the writer. That distinction is the whole point: a reader that shares
the writer's assumptions agrees with it by construction and proves nothing --
the same trap the protocol GUIDs fell into earlier in this project, where every
test compared a constant against itself.

So the checks here are: does an independent parser accept the BPB, does it walk
the tree, and does the data it reads back match byte for byte. Two of the bugs
this file was written to catch were exactly of that kind -- a nested file whose
directory entry was right and whose clusters were never written, and a
multi-cluster file whose chain was correct but offset by one.
"""

import os
import struct
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fat32_reader import Fat32, FatError  # noqa: E402

from emuefi import fat32  # noqa: E402

SECTOR = 512


def small_efi(size=4096, fill=None):
    """A recognisable payload, so a byte-for-byte comparison means something."""
    body = fill if fill is not None else bytes(
        (i * 7 + 13) & 0xFF for i in range(size))
    return b"MZ" + body


# ------------------------------------------------------------------ boot area
def test_boot_sector_has_the_signature_and_a_sane_bpb():
    image = fat32.build([fat32.Entry("A.TXT", b"x")])
    bpb = image[0:SECTOR]

    assert bpb[510:512] == b"\x55\xAA"
    assert struct.unpack("<H", bpb[11:13])[0] == 512      # bytes per sector
    assert bpb[13] in (1, 2, 4, 8, 16, 32, 64, 128)       # power of two
    assert bpb[16] == 2                                   # two FATs
    assert struct.unpack("<H", bpb[17:19])[0] == 0        # FAT32: no root entries
    assert bpb[21] == 0xF8                                # fixed disk media
    assert struct.unpack("<H", bpb[22:24])[0] == 0        # FAT32: no 16-bit size
    assert bpb[66] == 0x29                                # extended boot signature
    assert bpb[82:90] == b"FAT32   "


def test_backup_boot_sector_matches_the_primary():
    """Firmware falls back to sector 6 when the primary is damaged."""
    image = fat32.build([fat32.Entry("A.TXT", b"x")])
    assert image[6 * SECTOR:7 * SECTOR] == image[0:SECTOR]


def test_fsinfo_is_present_and_signed():
    image = fat32.build([fat32.Entry("A.TXT", b"x")])
    fsinfo = image[1 * SECTOR:2 * SECTOR]
    assert struct.unpack("<I", fsinfo[0:4])[0] == 0x41615252
    assert struct.unpack("<I", fsinfo[484:488])[0] == 0x61417272
    assert struct.unpack("<I", fsinfo[508:512])[0] == 0xAA550000


def test_image_is_large_enough_to_be_fat32():
    """FAT32 is only recognised above 65525 clusters.

    An image below that parses as FAT12/16 and a firmware expecting FAT32 will
    refuse it, so the minimum is a real constraint and not a nicety.
    """
    image = fat32.build([fat32.Entry("A.TXT", b"x")])
    fs = Fat32(image)
    clusters = fs.total_sectors // fs.sectors_per_cluster
    assert clusters >= 65525, clusters


def test_two_fats_are_identical():
    image = fat32.build([fat32.Entry("A.TXT", b"x" * 100)])
    fs = Fat32(image)
    start = fs.reserved_sectors * SECTOR
    size = fs.fat_sectors * SECTOR
    first = image[start:start + size]
    second = image[start + size:start + 2 * size]
    assert first == second


# ---------------------------------------------------------------- the reader
def test_reader_rejects_a_non_fat_image():
    with pytest.raises(FatError):
        Fat32(b"\x00" * 4096)


def test_reader_sees_the_volume_label():
    image = fat32.build([fat32.Entry("A.TXT", b"x")], label="MYSNAKE")
    assert Fat32(image).label == "MYSNAKE"


# ------------------------------------------------------------ the boot file
def test_bootx64_lands_where_firmware_looks():
    payload = small_efi()
    image = fat32.build(fat32.bootx64(payload))
    fs = Fat32(image)
    assert fs.exists("EFI/BOOT/BOOTX64.EFI")
    assert fs.read("EFI/BOOT/BOOTX64.EFI") == payload


def test_nested_directories_are_all_present():
    image = fat32.build(fat32.bootx64(small_efi()))
    fs = Fat32(image)
    root = fs.listdir()
    assert "EFI" in root
    efi = fs.listdir(root["EFI"][1])
    assert "BOOT" in efi
    boot = fs.listdir(efi["BOOT"][1])
    assert "BOOTX64.EFI" in boot


def test_a_file_inside_a_directory_has_its_bytes_written():
    """The first version gave nested files a correct entry and a correct size
    and never wrote their clusters, so they read back as the right length of
    zeros. Nothing complained; nothing booted."""
    payload = small_efi(3000)
    image = fat32.build([fat32.Entry("DEEP/DIR/FILE.BIN", payload)])
    fs = Fat32(image)
    got = fs.read("DEEP/DIR/FILE.BIN")
    assert got == payload, "content differs at byte %d" % next(
        (i for i, (a, b) in enumerate(zip(got, payload)) if a != b), -1)


@pytest.mark.parametrize("size", [1, 511, 512, 513, 1024, 5000, 12345])
def test_files_of_awkward_sizes_round_trip(size):
    """Cluster-chain off-by-ones show up at the boundaries, not in the middle."""
    payload = small_efi(size)
    # small_efi prepends "MZ", so the file is two bytes longer than ``size``.
    assert len(payload) == size + 2
    image = fat32.build([fat32.Entry("F.BIN", payload)])
    fs = Fat32(image)
    got = fs.read("F.BIN")
    assert len(got) == size + 2
    assert got == payload


# -------------------------------------------------------------- cluster chains
def test_a_multi_cluster_file_has_a_terminated_chain():
    payload = small_efi(4000)
    image = fat32.build([fat32.Entry("F.BIN", payload)])
    fs = Fat32(image)
    attributes, first, size = fs.listdir()["F.BIN"]
    chain = fs.chain(first)
    assert len(chain) == (size + 511) // 512
    # The last cluster must be the end marker, not a pointer to the next one.
    assert fs.next_cluster(chain[-1]) >= 0x0FFFFFF8


def test_two_files_do_not_share_clusters():
    a = small_efi(2000, b"A" * 2000)
    b = small_efi(2000, b"B" * 2000)
    image = fat32.build([fat32.Entry("A.BIN", a), fat32.Entry("B.BIN", b)])
    fs = Fat32(image)
    _, first_a, _ = fs.listdir()["A.BIN"]
    _, first_b, _ = fs.listdir()["B.BIN"]
    chain_a = set(fs.chain(first_a))
    chain_b = set(fs.chain(first_b))
    assert not (chain_a & chain_b)
    assert fs.read("A.BIN") == a
    assert fs.read("B.BIN") == b


def test_root_directory_is_cluster_two():
    image = fat32.build([fat32.Entry("A.TXT", b"x")])
    assert Fat32(image).root_cluster == 2


# ------------------------------------------------------------- long file names
def test_a_long_name_survives_the_round_trip():
    image = fat32.build([fat32.Entry("A-Very-Long-File-Name.txt", b"hi")])
    fs = Fat32(image)
    names = list(fs.listdir())
    assert "A-Very-Long-File-Name.txt" in names, names
    assert fs.read("A-Very-Long-File-Name.txt") == b"hi"


def test_long_name_entries_are_ordered_correctly():
    """Fragments are stored last-part-first on disk.

    Writing them in reading order is the classic mistake and produces a name
    that comes back inside out. The reader here sorts independently, so a
    reversed write shows up as a garbled name rather than passing.
    """
    name = "BootLoaderConfigurationSettings.efi"
    image = fat32.build([fat32.Entry(name, b"payload")])
    fs = Fat32(image)
    assert name in fs.listdir()


def test_short_names_still_work():
    image = fat32.build([fat32.Entry("A.TXT", b"short name")])
    fs = Fat32(image)
    assert "A.TXT" in fs.listdir()
    assert fs.read("A.TXT") == b"short name"


def test_names_that_collide_in_8_3_stay_distinct():
    """Two names that shorten to the same 8.3 form must both be reachable."""
    names = ["LongFileNameOne.txt", "LongFileNameTwo.txt"]
    image = fat32.build([fat32.Entry(n, n.encode()) for n in names])
    fs = Fat32(image)
    entries = fs.listdir()
    for name in names:
        assert name in entries, entries
        assert fs.read(name) == name.encode()


# ---------------------------------------------------------------- round trips
def test_a_whole_boot_layout_round_trips():
    """The shape an actual stick has: a boot file plus a config beside it."""
    efi = small_efi(8000)
    config = b"[boot]\ntimeout=3\n"
    image = fat32.build(
        fat32.bootx64(efi, [("EFI/BOOT/config.txt", config),
                            ("startup.nsh", b"fs0:\\EFI\\BOOT\\BOOTX64.EFI\n")]),
        label="EMUEFI")
    fs = Fat32(image)

    assert fs.read("EFI/BOOT/BOOTX64.EFI") == efi
    assert fs.read("EFI/BOOT/config.txt") == config
    assert fs.read("startup.nsh") == b"fs0:\\EFI\\BOOT\\BOOTX64.EFI\n"
    assert fs.label == "EMUEFI"


def test_describe_lists_every_entry():
    entries = fat32.bootx64(small_efi(), [("EFI/BOOT/extra.txt", b"extra")])
    text = fat32.describe(entries)
    assert "BOOTX64.EFI" in text
    assert "extra.txt" in text


# ------------------------------------------------------------------- guards
def test_a_path_running_through_a_file_is_rejected():
    """A file cannot also be a directory; better to say so than to write a
    filesystem with a hole in it."""
    with pytest.raises(ValueError, match="runs through a file"):
        fat32.build([fat32.Entry("A.TXT", b"x"),
                     fat32.Entry("A.TXT/inside.txt", b"y")])


def test_an_empty_path_is_rejected():
    with pytest.raises(ValueError):
        fat32.build([fat32.Entry("", b"x")])
