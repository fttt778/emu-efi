"""UEFI device path construction and parsing.

Everything here works on the raw byte form, which is what the firmware hands
to Boot Services. Parsing is deliberately permissive: a malformed node is
reported rather than raising, because the whole point of the emulator is to
show you what a buggy generator actually produced.
"""

import struct

from .constants import (
    DEVICE_PATH_TYPE_END,
    DEVICE_PATH_TYPE_MESSAGING,
    END_ENTIRE_DEVICE_PATH_SUBTYPE,
    MEDIA_DEVICE_PATH,
    MEDIA_FILEPATH_DP,
    MEDIA_HARDDRIVE_DP,
)

# Messaging sub-types worth naming in reports.
_MESSAGING_NAMES = {
    0x01: "ATAPI",
    0x02: "SCSI",
    0x03: "FibreChannel",
    0x04: "1394",
    0x05: "USB",
    0x06: "I2O",
    0x09: "MAC",
    0x0A: "IPv4",
    0x0B: "IPv6",
    0x0C: "InfiniBand",
    0x0D: "UART",
    0x0E: "Vendor",
    0x0F: "MAC",
    0x10: "IPv4",
    0x11: "IPv6",
    0x12: "UART",
    0x13: "USBClass",
    0x14: "USBWWID",
    0x15: "DeviceLogicalUnit",
    0x16: "SATA",
    0x17: "iSCSI",
    0x18: "VLAN",
    0x19: "FibreChannelEx",
    0x1A: "SASEx",
    0x1B: "NVMe",
    0x1C: "URI",
    0x1D: "UFS",
    0x1E: "SD",
    0x1F: "Bluetooth",
    0x20: "WiFi",
    0x21: "eMMC",
    0x22: "BluetoothLE",
    0x23: "DNS",
    0x24: "NVDIMM",
    0x25: "REST",
}

_HARDWARE_NAMES = {0x01: "PCI", 0x02: "PCCARD", 0x03: "MemoryMapped",
                   0x04: "Vendor", 0x05: "Controller", 0x06: "BMC"}


class DevicePathNode:
    """One device path node: type, sub-type, and the bytes after the header."""

    __slots__ = ("type", "subtype", "length", "body", "truncated")

    def __init__(self, dtype, subtype, length, body, truncated=False):
        self.type = dtype
        self.subtype = subtype
        self.length = length
        self.body = body
        self.truncated = truncated

    @property
    def is_end(self):
        return (self.type == DEVICE_PATH_TYPE_END
                and self.subtype == END_ENTIRE_DEVICE_PATH_SUBTYPE)

    @property
    def filepath(self):
        """Decoded path for a FILEPATH node, else None."""
        if (self.type, self.subtype) != (MEDIA_DEVICE_PATH, MEDIA_FILEPATH_DP):
            return None
        if self.truncated or not self.body:
            return None
        return self.body.decode("utf-16-le", "replace").split("\x00")[0]

    @property
    def kind(self):
        if self.is_end:
            return "END"
        if self.type == MEDIA_DEVICE_PATH:
            if self.subtype == MEDIA_HARDDRIVE_DP:
                return "HardDrive"
            if self.subtype == MEDIA_FILEPATH_DP:
                return "FilePath"
            return "Media(0x%02x)" % self.subtype
        if self.type == DEVICE_PATH_TYPE_MESSAGING:
            return _MESSAGING_NAMES.get(self.subtype, "Msg(0x%02x)" % self.subtype)
        if self.type == 0x01:
            return _HARDWARE_NAMES.get(self.subtype, "HW(0x%02x)" % self.subtype)
        if self.type == 0x02:
            return "ACPI"
        return "Type(0x%02x)/0x%02x" % (self.type, self.subtype)

    @property
    def valid(self):
        """True when the declared length could be honoured from the buffer.

        A node truncated by the end of the buffer keeps its header for the
        report but is flagged invalid, so callers can tell "this node says
        length 8" from "8 bytes were actually present".
        """
        return self.length >= 4 and self.truncated is False

    def describe(self):
        extra = ""
        if self.filepath is not None:
            extra = " path=%r" % self.filepath
        flag = " TRUNCATED" if self.truncated else ""
        return "type=0x%02x sub=0x%02x len=%d %s%s%s" % (
            self.type, self.subtype, self.length, self.kind, extra, flag)

    def __repr__(self):
        return "<Node %s>" % self.describe()


def parse(raw):
    """Parse raw device path bytes into a list of nodes.

    Stops at the END node (inclusive) or at the first node whose length field
    is impossible to honour. Never raises on bad input; a bad node is returned
    with ``valid`` False so a report can show it.
    """
    nodes = []
    i = 0
    n = len(raw)
    while i + 4 <= n:
        dtype = raw[i]
        subtype = raw[i + 1]
        length = struct.unpack_from("<H", raw, i + 2)[0]

        if length < 4 or i + length > n:
            nodes.append(DevicePathNode(dtype, subtype, length, b"",
                                        truncated=True))
            break

        body = raw[i + 4:i + length]
        node = DevicePathNode(dtype, subtype, length, body)
        nodes.append(node)
        i += length

        if node.is_end:
            break

    return nodes


def filepath_node(path):
    """Build a Media/FilePath node for a backslash-separated path."""
    text = path.replace("/", "\\")
    body = text.encode("utf-16-le") + b"\x00\x00"
    length = 4 + len(body)
    return bytes([MEDIA_DEVICE_PATH, MEDIA_FILEPATH_DP]) + \
        struct.pack("<H", length) + body


def end_node():
    return bytes([DEVICE_PATH_TYPE_END, END_ENTIRE_DEVICE_PATH_SUBTYPE, 0x04, 0x00])


def pci_node(vendor=0x8086, device=0x1234, function=0, bus=0):
    """Hardware/PCI node (type 0x01, sub 0x01).

    Layout per UEFI 2.10, section 10.4.2.1::

        UINT8   Function
        UINT8   Device
        UINT16  VendorId
        UINT16  DeviceId
        UINT16  ChildControllerNumber
        UINT16  SegmentNumber
        UINT8   BusNumber

    The trailing ``BusNumber`` is why the fixed part is 4 + 9 = 13 bytes and
    not the 12 that a naive guess produces.
    """
    body = (bytes([function, device & 0xFF])
            + struct.pack("<HHH", vendor, device, 0)
            + struct.pack("<B", bus & 0xFF))
    return bytes([0x01, 0x01]) + struct.pack("<H", 4 + len(body)) + body


def harddrive_node(partition_number=0, start=0, size=0x200000,
                   signature=b"\x00" * 16, mbr_type=0x02, sig_type=0x02):
    """Media/HardDrive node (type 0x04, sub 0x01), always 42 bytes."""
    if len(signature) != 16:
        raise ValueError("signature must be 16 bytes")
    body = (struct.pack("<I", partition_number)
            + struct.pack("<Q", start)
            + struct.pack("<Q", size)
            + signature
            + bytes([mbr_type, sig_type]))
    assert len(body) == 38, len(body)
    return bytes([MEDIA_DEVICE_PATH, MEDIA_HARDDRIVE_DP, 42, 0x00]) + body


def build(*nodes, terminated=True):
    """Concatenate nodes, appending an END node by default."""
    raw = b"".join(nodes)
    if terminated:
        raw += end_node()
    return raw


def filepath_of(raw):
    """First FILEPATH string in a raw device path, or None."""
    for node in parse(raw):
        fp = node.filepath
        if fp is not None:
            return fp
    return None


def is_terminated(raw):
    nodes = parse(raw)
    return bool(nodes) and nodes[-1].is_end


def describe(raw):
    """Readable one-per-line description of a raw device path."""
    lines = []
    for i, node in enumerate(parse(raw)):
        lines.append("  [%d] %s" % (i, node.describe()))
    if not lines:
        lines.append("  <empty or truncated>")
    return "\n".join(lines)
