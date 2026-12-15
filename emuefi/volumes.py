"""In-memory volume that stands in for a FAT filesystem behind SimpleFileSystem."""

import os

from .constants import EFI_FILE_DIRECTORY


class FNode:
    """One file or directory on a ``FakeVolume``."""

    __slots__ = ("name", "size", "content", "is_dir", "deleted", "attr")

    def __init__(self, name, size=0, content=b"", is_dir=False, attr=None):
        self.name = name
        self.content = bytearray(content)
        self.size = size if size else len(self.content)
        self.is_dir = is_dir
        self.deleted = False
        self.attr = attr

    @property
    def attributes(self):
        if self.attr is not None:
            return self.attr
        return EFI_FILE_DIRECTORY if self.is_dir else 0x20

    def __repr__(self):
        flags = ""
        if self.is_dir:
            flags += " DIR"
        if self.deleted:
            flags += " DEL"
        return "<FNode %r size=%d%s>" % (self.name, self.size, flags)


class FakeVolume:
    """A filesystem image addressed by case-insensitive forward-slash paths.

    Paths are stored and compared in a normalised form: backslashes become
    forward slashes, leading and trailing slashes are stripped, and everything
    is lower-cased. That mirrors how the FAT driver in real firmware treats
    paths, and it means a test can assert on ``"EFI/Microsoft/Boot/x.efi"``
    without worrying about how the guest spelled it.
    """

    def __init__(self, label="FS0", read_only=False):
        self.label = label
        self.read_only = read_only
        self.nodes = {}
        self.writes = 0

    # ------------------------------------------------------------ paths
    @staticmethod
    def norm(path):
        return path.replace("\\", "/").strip("/").lower()

    @staticmethod
    def basename(path):
        return os.path.basename(path.replace("\\", "/").rstrip("/"))

    # ------------------------------------------------------------ mutation
    def add(self, path, size=0, content=b"", is_dir=False):
        """Create or replace a node. Returns the node."""
        node = FNode(self.basename(path), size, content, is_dir)
        self.nodes[self.norm(path)] = node
        return node

    def add_dir(self, path):
        return self.add(path, is_dir=True)

    def mkfile(self, path):
        """Open-with-create target. Fails on a read-only volume."""
        if self.read_only:
            raise PermissionError("volume %s is read-only" % self.label)
        self.writes += 1
        node = FNode(self.basename(path))
        self.nodes[self.norm(path)] = node
        return node

    def remove(self, path):
        node = self.nodes.get(self.norm(path))
        if node is not None:
            node.deleted = True
        return node

    def rename(self, old, new):
        key = self.norm(old)
        node = self.nodes.pop(key)
        node.name = self.basename(new)
        self.nodes[self.norm(new)] = node
        return node

    def write(self, path, data):
        if self.read_only:
            raise PermissionError("volume %s is read-only" % self.label)
        node = self.get(path)
        if node is None:
            node = self.mkfile(path)
        node.content += data
        node.size = len(node.content)
        self.writes += 1
        return node

    # ------------------------------------------------------------ queries
    def get(self, path):
        """Live node or None. Deleted nodes are invisible, as on real FAT."""
        node = self.nodes.get(self.norm(path))
        if node is None or node.deleted:
            return None
        return node

    def exists(self, path):
        return self.get(path) is not None

    def read(self, path):
        node = self.get(path)
        return bytes(node.content) if node else None

    def listing(self):
        """Sorted (path, node) pairs for live nodes."""
        return sorted((k, v) for k, v in self.nodes.items() if not v.deleted)

    def deleted(self):
        return sorted(k for k, v in self.nodes.items() if v.deleted)

    def tree(self):
        """Multi-line listing suitable for test failure messages."""
        lines = ["volume %s%s" % (self.label, " (read-only)" if self.read_only else "")]
        for path, node in sorted(self.nodes.items()):
            mark = "  DELETED" if node.deleted else ""
            kind = "dir" if node.is_dir else "%d B" % node.size
            lines.append("  %-46s %-10s%s" % (path, kind, mark))
        return "\n".join(lines)

    def __repr__(self):
        return "<FakeVolume %s %d nodes>" % (self.label, len(self.nodes))
