"""An independent FAT32 reader, for verifying what build_fat32 writes.

This is deliberately written from the specification rather than by inverting the
writer. A reader that shares the writer's assumptions agrees with it by
construction and proves nothing -- the same trap the GUID tests fell into
earlier in this project.

Only what a firmware needs is implemented: parse the BPB, walk the FAT, read
the root directory, follow subdirectories, resolve long names. Enough to answer
"would a machine boot this".
"""

import struct

SECTOR = 512
ATTR_LONG_NAME = 0x0F
ATTR_DIRECTORY = 0x10
ATTR_VOLUME_ID = 0x08


class FatError(Exception):
    pass


class Fat32:
    """A read-only view of a FAT32 image held in memory."""

    def __init__(self, image):
        self.image = bytes(image)
        if len(self.image) < 512:
            raise FatError("image is smaller than one sector")
        if self.image[510:512] != b"\x55\xAA":
            raise FatError("no boot signature at 510")

        bpb = self.image[0:512]
        self.bytes_per_sector = struct.unpack("<H", bpb[11:13])[0]
        self.sectors_per_cluster = bpb[13]
        self.reserved_sectors = struct.unpack("<H", bpb[14:16])[0]
        self.num_fats = bpb[16]
        self.fat_sectors = struct.unpack("<I", bpb[36:40])[0]
        self.root_cluster = struct.unpack("<I", bpb[44:48])[0]
        self.total_sectors = struct.unpack("<I", bpb[32:36])[0]
        self.label = bpb[71:82].decode("ascii", "replace").strip()

        if self.bytes_per_sector != 512:
            raise FatError("unexpected sector size %d" % self.bytes_per_sector)
        if self.fat_sectors == 0:
            raise FatError("FAT32 must have a 32-bit FAT size")
        if self.root_cluster < 2:
            raise FatError("root cluster %d is not valid" % self.root_cluster)

        self.fat_offset = self.reserved_sectors * self.bytes_per_sector
        self.data_offset = ((self.reserved_sectors
                             + self.num_fats * self.fat_sectors)
                            * self.bytes_per_sector)
        self.cluster_bytes = self.sectors_per_cluster * self.bytes_per_sector

    # ------------------------------------------------------------------ FAT
    def next_cluster(self, cluster):
        entry_offset = self.fat_offset + cluster * 4
        value = struct.unpack("<I", self.image[entry_offset:entry_offset + 4])[0]
        return value & 0x0FFFFFFF

    def chain(self, first, limit=10000):
        """The cluster chain starting at ``first``."""
        out = []
        cluster = first
        while 2 <= cluster < 0x0FFFFFF8 and len(out) < limit:
            out.append(cluster)
            cluster = self.next_cluster(cluster)
        if len(out) >= limit:
            raise FatError("cluster chain from %d does not terminate" % first)
        return out

    def read_cluster(self, cluster):
        offset = self.data_offset + (cluster - 2) * self.cluster_bytes
        return self.image[offset:offset + self.cluster_bytes]

    def read_file(self, first, size):
        data = b"".join(self.read_cluster(c) for c in self.chain(first))
        return data[:size]

    # ------------------------------------------------------------ directory
    def listdir(self, cluster=None):
        """``{name: (attributes, first_cluster, size)}`` for one directory."""
        cluster = self.root_cluster if cluster is None else cluster
        raw = b"".join(self.read_cluster(c) for c in self.chain(cluster))

        entries = {}
        long_parts = []
        for offset in range(0, len(raw), 32):
            item = raw[offset:offset + 32]
            if len(item) < 32 or item[0] == 0x00:
                break
            if item[0] == 0xE5:
                long_parts = []
                continue

            attributes = item[11]
            if attributes & 0x3F == ATTR_LONG_NAME:
                # Long name fragment: order in item[0], UTF-16 in 1..31.
                order = item[0] & 0x1F
                units = b"".join(item[a:a + 2] for a in
                                 (1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30))
                text = units.decode("utf-16-le", "replace")
                text = text.split("\x00")[0].replace("\uffff", "")
                long_parts.append((order, text))
                continue

            if attributes & ATTR_VOLUME_ID:
                long_parts = []
                continue

            short = item[0:8].decode("ascii", "replace").rstrip()
            ext = item[8:11].decode("ascii", "replace").rstrip()
            short_name = short + ("." + ext if ext else "")
            first_cluster = (struct.unpack("<H", item[20:22])[0] << 16) | \
                struct.unpack("<H", item[26:28])[0]
            size = struct.unpack("<I", item[28:32])[0]

            if long_parts:
                # ``order`` counts from 1 for the *first* fragment of the name,
                # and the spec stores fragments last-first on disk. So sorting
                # by order ascending reassembles the name in reading order --
                # sorting descending (which looks natural given the on-disk
                # layout) produces it inside out.
                ordered = [t for _, t in sorted(long_parts)]
                name = "".join(ordered)
            else:
                name = short_name
            long_parts = []
            entries[name] = (attributes, first_cluster, size)

        return entries

    def exists(self, path):
        return self._resolve(path) is not None

    def read(self, path):
        found = self._resolve(path)
        if found is None:
            raise FatError("no such file: %s" % path)
        _, first, size = found
        return self.read_file(first, size)

    def _resolve(self, path):
        parts = [p for p in path.replace("/", "\\").split("\\") if p]
        if not parts:
            return None
        entries = self.listdir()
        found = None
        for index, part in enumerate(parts):
            if part not in entries:
                # Case-insensitive fallback, as a firmware would do.
                match = [k for k in entries if k.lower() == part.lower()]
                if not match:
                    return None
                part = match[0]
            found = entries[part]
            attributes, first, size = found
            last = index == len(parts) - 1
            if not last:
                if not (attributes & ATTR_DIRECTORY):
                    return None
                entries = self.listdir(first)
        return found


def describe(image):
    """A short human summary, for the CLI and for failure messages."""
    fs = Fat32(image)
    lines = ["label=%s sectors=%d cluster=%d"
             % (fs.label, fs.total_sectors, fs.cluster_bytes)]
    for name, (attributes, first, size) in sorted(fs.listdir().items()):
        kind = "dir " if attributes & ATTR_DIRECTORY else "file"
        lines.append("  %s %-24s cluster=%-4d size=%d"
                     % (kind, name, first, size))
    return "\n".join(lines)
