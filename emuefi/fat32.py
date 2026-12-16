"""Build a bootable FAT32 disk image in pure Python.

Why not just copy files onto a USB stick
----------------------------------------
Because "copy the .efi file to the stick" is not what makes a machine boot it.
The firmware looks for a FAT filesystem with a valid BPB, a root directory it
can enumerate, and a file at ``\\EFI\\BOOT\\BOOTX64.EFI`` whose *cluster chain*
it can follow. Get the BPB wrong and the firmware does not see a filesystem at
all; get the chain wrong and it reads the wrong bytes or reports a truncated
file.

``mkfs.vfat`` would do this, and does not exist here. So this module does it
from the Microsoft FAT specification, with no dependencies, which means the
result can be inspected and argued about rather than trusted.

The layout, in the order it is written
--------------------------------------
1. Geometry: work out how many clusters are needed, and therefore how big the
   FAT has to be. FAT32 requires at least 65525 clusters or it is not FAT32.
2. Allocate: walk the tree, give every file and every directory a cluster
   chain, and record where each one starts.
3. Render: now that every cluster number is known, write the directory entries.
   Parent before child is not required, which is what keeps this simple -- the
   earlier attempt wrote parents first and patched child cluster numbers in
   afterwards, and got the patch offset wrong for any directory spanning more
   than one cluster.

Supported: nested directories, long file names, 512-byte sectors, one sector
per cluster. Not supported: FAT12/16, fragmentation, timestamps that mean
anything. A boot stick needs none of them.
"""

import struct

SECTOR = 512

#: Directory entry attribute bits (FAT spec, table 8).
ATTR_READ_ONLY = 0x01
ATTR_HIDDEN = 0x02
ATTR_SYSTEM = 0x04
ATTR_VOLUME_ID = 0x08
ATTR_DIRECTORY = 0x10
ATTR_ARCHIVE = 0x20
ATTR_LONG_NAME = 0x0F

#: Any value at or above this marks the last cluster of a chain.
EOC = 0x0FFFFFFF

#: FAT32 refuses to mount below this cluster count, so the image cannot be tiny.
MIN_CLUSTERS = 66000

#: A fixed timestamp: 2026-01-01 00:00:00. A boot stick does not care when it
#: was written, and a constant makes the image byte-for-byte reproducible.
FAT_DATE = ((2026 - 1980) << 9) | (1 << 5) | 1
FAT_TIME = 0


class Entry:
    """One file for the filesystem. ``path`` uses backslashes or slashes."""

    def __init__(self, path, data, attributes=ATTR_ARCHIVE):
        self.path = path.replace("/", "\\").strip("\\")
        self.data = data
        self.attributes = attributes


def bootx64(efi_image, extra=None):
    """The entries a UEFI firmware looks for on a removable disk."""
    out = [Entry("EFI\\BOOT\\BOOTX64.EFI", efi_image)]
    for path, data in (extra or []):
        out.append(Entry(path, data))
    return out


# ---------------------------------------------------------------------------
# Directory entries
# ---------------------------------------------------------------------------

_SHORT_OK = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789$%'-_@~`!(){}^#&")


def _short_name(name, used):
    """An 8.3 name for ``name``, unique within ``used``.

    The long name carries the real name; the short one only has to be valid and
    unique. Every name here is ASCII, so the converter is deliberately simple.
    """
    upper = name.upper()
    stem, dot, ext = upper.rpartition(".")
    if not dot:
        stem, ext = upper, ""

    def clean(text):
        return "".join(c if c in _SHORT_OK else "_" for c in text)

    stem = clean(stem)[:8] or "_"
    ext = clean(ext)[:3]

    candidate = stem.ljust(8) + ext.ljust(3)
    counter = 1
    while candidate in used:
        suffix = "~%d" % counter
        candidate = (stem[:8 - len(suffix)] + suffix).ljust(8) + ext.ljust(3)
        counter += 1
    used.add(candidate)
    return candidate, stem, ext


def _checksum(short_name_11):
    """The checksum tying long-name entries to their 8.3 entry (spec 6.2)."""
    total = 0
    for byte in short_name_11.encode("ascii"):
        total = (((total & 1) << 7) + (total >> 1) + byte) & 0xFF
    return total


def _lfn_entries(name, checksum):
    """Long-name entries for ``name``, ordered as the spec requires.

    On disk the fragments run backwards: the entry with the highest sequence
    number comes first, and its 0x40 bit marks it as the last logical fragment.
    Writing them in reading order is the classic mistake and produces a name
    that reads inside out.
    """
    encoded = name.encode("utf-16-le")
    units = [encoded[i:i + 2] for i in range(0, len(encoded), 2)]
    per_entry = 13

    padded = list(units)
    padded.append(b"\x00\x00")               # NUL terminator
    while len(padded) % per_entry:
        padded.append(b"\xFF\xFF")           # padding, as the spec says

    count = len(padded) // per_entry
    slots = (1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30)
    entries = []
    for index in range(count):
        chunk = padded[index * per_entry:(index + 1) * per_entry]
        order = index + 1
        if index == count - 1:
            order |= 0x40
        raw = bytearray(32)
        raw[0] = order
        for offset, unit in zip(slots, chunk):
            raw[offset:offset + 2] = unit
        raw[11] = ATTR_LONG_NAME
        raw[13] = checksum
        entries.append(bytes(raw))
    entries.reverse()
    return entries


def _short_entry(short_name, attributes, cluster, size):
    """A 32-byte 8.3 directory entry."""
    raw = bytearray(32)
    raw[0:8] = short_name[0:8].encode("ascii")
    raw[8:11] = short_name[8:11].encode("ascii")
    raw[11] = attributes
    raw[14:16] = struct.pack("<H", FAT_TIME)      # created
    raw[16:18] = struct.pack("<H", FAT_DATE)
    raw[18:20] = struct.pack("<H", FAT_DATE)      # accessed
    raw[20:22] = struct.pack("<H", (cluster >> 16) & 0xFFFF)
    raw[22:24] = struct.pack("<H", FAT_TIME)      # written
    raw[24:26] = struct.pack("<H", FAT_DATE)
    raw[26:28] = struct.pack("<H", cluster & 0xFFFF)
    raw[28:32] = struct.pack("<I", size)
    return bytes(raw)


def _needs_long_name(name):
    """True when the name cannot be represented as 8.3 as-is."""
    if len(name) > 12 or name.count(".") > 1:
        return True
    stem, dot, ext = name.rpartition(".")
    if not dot:
        stem, ext = name, ""
    if len(stem) > 8 or len(ext) > 3:
        return True
    return any(c not in _SHORT_OK for c in name.upper())


def _entries_size(name):
    """Bytes ``name`` costs in a directory: its long-name entries plus the 8.3."""
    total = 32
    if _needs_long_name(name):
        units = len(name.encode("utf-16-le")) // 2 + 1
        total += ((units + 12) // 13) * 32
    return total


# ---------------------------------------------------------------------------
# The image
# ---------------------------------------------------------------------------


def build(entries, total_sectors=None, label="EMUEFI", oem="EMUEFI  "):
    """Build a FAT32 image containing ``entries``. Returns the image bytes."""
    sectors_per_cluster = 1
    reserved_sectors = 32
    num_fats = 2

    # ---------------------------------------------------------- the tree
    root = {}
    for entry in entries:
        node = root
        parts = [p for p in entry.path.split("\\") if p]
        if not parts:
            raise ValueError("empty path in %r" % entry)
        for part in parts[:-1]:
            child = node.setdefault(part, {})
            if not isinstance(child, dict):
                raise ValueError("path %r runs through a file" % entry.path)
            node = child
        node[parts[-1]] = entry

    # ------------------------------------------------------------- geometry
    def dir_bytes(node):
        return sum(_entries_size(name) for name in node)

    def count_clusters(node):
        """Clusters needed below ``node``, directories included."""
        total = 0
        for value in node.values():
            if isinstance(value, dict):
                total += max(1, (dir_bytes(value) + SECTOR - 1) // SECTOR)
                total += count_clusters(value)
            else:
                total += max(1, (len(value.data) + SECTOR - 1) // SECTOR)
        return total

    root_clusters = max(1, (dir_bytes(root) + 32 + SECTOR - 1) // SECTOR)
    needed = root_clusters + count_clusters(root)

    # FAT32 must have at least MIN_CLUSTERS clusters to be recognised as FAT32.
    total_clusters = max(needed + 8, MIN_CLUSTERS)
    fat_sectors = ((total_clusters + 2) * 4 + SECTOR - 1) // SECTOR
    data_start_sector = reserved_sectors + num_fats * fat_sectors
    if total_sectors is not None:
        # A caller-supplied size makes the cluster count larger than ``needed``,
        # and a larger cluster count needs a larger FAT. The first version
        # recomputed ``total_clusters`` here without recomputing
        # ``fat_sectors``, so the FAT was sized for the old count and the tail
        # was silently truncated -- every cluster past the table's reach had a
        # FAT entry of zero, which Linux's vfat driver reports as an I/O error
        # on the first directory whose chain runs off the end. This project's
        # own reader does not consult the FAT, so it saw nothing wrong.
        #
        # The two values depend on each other: more clusters need more FAT
        # sectors, which moves the data area, which changes the cluster count.
        # A few rounds converge; the loop stops as soon as it is stable.
        for _ in range(16):
            data_start_sector = reserved_sectors + num_fats * fat_sectors
            total_clusters = ((total_sectors - data_start_sector)
                              // sectors_per_cluster)
            wanted_fat = ((total_clusters + 2) * 4 + SECTOR - 1) // SECTOR
            if wanted_fat == fat_sectors:
                break
            fat_sectors = wanted_fat
    total_sectors = data_start_sector + total_clusters * sectors_per_cluster

    image = bytearray(total_sectors * SECTOR)

    # ------------------------------------------------------------- boot area
    def boot_sector():
        bpb = bytearray(SECTOR)
        bpb[0:3] = b"\xEB\x58\x90"
        bpb[3:11] = oem.encode("ascii")[:8].ljust(8)
        bpb[11:13] = struct.pack("<H", SECTOR)
        bpb[13] = sectors_per_cluster
        bpb[14:16] = struct.pack("<H", reserved_sectors)
        bpb[16] = num_fats
        bpb[17:19] = struct.pack("<H", 0)
        bpb[19:21] = struct.pack("<H", 0)
        bpb[21] = 0xF8
        bpb[22:24] = struct.pack("<H", 0)
        bpb[24:26] = struct.pack("<H", 32)
        bpb[26:28] = struct.pack("<H", 64)
        bpb[28:32] = struct.pack("<I", 0)
        bpb[32:36] = struct.pack("<I", total_sectors)
        bpb[36:40] = struct.pack("<I", fat_sectors)
        bpb[40:42] = struct.pack("<H", 0)
        bpb[42:44] = struct.pack("<H", 0)
        bpb[44:48] = struct.pack("<I", 2)
        bpb[48:50] = struct.pack("<H", 1)
        bpb[50:52] = struct.pack("<H", 6)
        bpb[64] = 0x80
        bpb[66] = 0x29
        bpb[67:71] = struct.pack("<I", 0x12345678)
        bpb[71:82] = label.encode("ascii")[:11].ljust(11)
        bpb[82:90] = b"FAT32   "
        bpb[510:512] = b"\x55\xAA"
        return bytes(bpb)

    image[0:SECTOR] = boot_sector()
    image[6 * SECTOR:7 * SECTOR] = boot_sector()      # backup

    fsinfo = bytearray(SECTOR)
    fsinfo[0:4] = struct.pack("<I", 0x41615252)
    fsinfo[484:488] = struct.pack("<I", 0x61417272)
    fsinfo[488:492] = struct.pack("<I", total_clusters - needed)
    fsinfo[492:496] = struct.pack("<I", 3)
    fsinfo[508:512] = struct.pack("<I", 0xAA550000)
    image[1 * SECTOR:2 * SECTOR] = fsinfo

    # ------------------------------------------------------------ allocation
    data_offset = data_start_sector * SECTOR

    fat = [0] * (total_clusters + 2)
    fat[0] = 0x0FFFFF00 | 0xF8
    fat[1] = 0xFFFFFFFF
    cursor = [2]                       # next free cluster, in a mutable box

    def take(count):
        """Reserve ``count`` clusters and link them into a chain."""
        first = cursor[0]
        for index in range(count):
            cluster = first + index
            fat[cluster] = cluster + 1 if index + 1 < count else EOC
        cursor[0] += count
        return first

    def cluster_offset(cluster):
        return data_offset + (cluster - 2) * sectors_per_cluster * SECTOR

    def write_chain(first, data):
        count = max(1, (len(data) + SECTOR - 1) // SECTOR)
        for index in range(count):
            chunk = data[index * SECTOR:(index + 1) * SECTOR]
            offset = cluster_offset(first + index)
            image[offset:offset + len(chunk)] = chunk

    # The root directory always lives at cluster 2.
    take(root_clusters)
    root_first = 2

    # Every file gets its chain now; directories are measured first so their
    # chains can be taken in the same pass.
    file_clusters = {}
    dir_clusters = {}

    def reserve(node, is_root=False):
        for value in node.values():
            if isinstance(value, dict):
                clusters = max(1, (dir_bytes(value) + SECTOR - 1) // SECTOR)
                dir_clusters[id(value)] = take(clusters)
                reserve(value)
            else:
                clusters = max(1, (len(value.data) + SECTOR - 1) // SECTOR)
                file_clusters[id(value)] = take(clusters)

    reserve(root)

    # ------------------------------------------------------------- rendering
    def render(node):
        body = bytearray()
        used = set()
        for name in sorted(node):
            value = node[name]
            short, _stem, _ext = _short_name(name, used)
            if _needs_long_name(name):
                for lfn in _lfn_entries(name, _checksum(short)):
                    body += lfn
            if isinstance(value, dict):
                body += _short_entry(short, ATTR_DIRECTORY,
                                     dir_clusters[id(value)], 0)
            else:
                body += _short_entry(short, value.attributes,
                                     file_clusters[id(value)], len(value.data))
        return bytes(body)

    def write_dir(node, first, prefix=b"", parent_cluster=0):
        # Every directory except the root starts with a ``.`` entry pointing at
        # itself and a ``..`` entry pointing at its parent. Linux's
        # ``fat_validate_dir`` refuses a directory whose link count is below 2,
        # which is what those two entries are counted as, and reports it as
        # "corrupted directory (invalid entries)" -- an I/O error on the first
        # stat of any subdirectory. This project's own reader never looked, so
        # the gap was invisible until a real kernel mounted the image.
        dot = b""
        if first != root_first:
            dot = (_short_entry(".          ", ATTR_DIRECTORY, first, 0)
                   + _short_entry("..         ", ATTR_DIRECTORY,
                                  parent_cluster, 0))
        body = bytearray(prefix) + bytearray(dot) + bytearray(render(node))
        if len(body) % SECTOR:
            body += b"\x00" * (SECTOR - len(body) % SECTOR)
        write_chain(first, bytes(body))
        # Recurse into subdirectories *and* write every file in this node as we
        # go. The first version only wrote files found at the root, so anything
        # below a directory got a correct cluster chain and correct size in its
        # entry, and zero bytes on disk -- a file that reads as the right
        # length and the wrong content, which is worse than a missing one
        # because nothing complains.
        for value in node.values():
            if isinstance(value, dict):
                write_dir(value, dir_clusters[id(value)], parent_cluster=first)
            else:
                write_chain(file_clusters[id(value)], value.data)

    label_raw = bytearray(32)
    label_raw[0:11] = label.encode("ascii")[:11].ljust(11)
    label_raw[11] = ATTR_VOLUME_ID
    write_dir(root, root_first, prefix=bytes(label_raw))

    # ------------------------------------------------------------------ FATs
    fat_bytes = bytearray()
    for value in fat:
        fat_bytes += struct.pack("<I", value)
    fat_bytes = bytes(fat_bytes[:fat_sectors * SECTOR]).ljust(
        fat_sectors * SECTOR, b"\x00")
    for index in range(num_fats):
        start = (reserved_sectors + index * fat_sectors) * SECTOR
        image[start:start + len(fat_bytes)] = fat_bytes

    return bytes(image)


def node_items(node):
    return list(node.items())


def describe(entries):
    """One line per entry, for the CLI."""
    return "\n".join("  %-32s %7d B" % (e.path, len(e.data)) for e in entries)
