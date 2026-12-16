"""The emulator: map a PE image, fake the firmware tables, run the entry point.

How it works
------------
A real UEFI application calls firmware through function pointers in tables.
``Bs->OpenProtocol(...)`` compiles to something like ``call qword ptr [rax+0x120]``.
So the trick is:

1. Map a page of ``ret`` instructions -- the "shim page".
2. Point every firmware function slot at a distinct shim address.
3. Hook ``UC_HOOK_CODE`` over that page. When execution lands on a shim, Python
   reads the arguments out of registers and stack, does the work, writes the
   return value into RAX, and lets the ``ret`` return to the guest.

The guest never knows the difference, and every argument it passes is
observable -- which is the whole point.

Calling convention
------------------
x64 UEFI uses the Microsoft ABI: RCX, RDX, R8, R9 hold arguments 1-4, argument
5 onwards lives at ``[RSP+0x28]``, ``[RSP+0x30]``, ... The ``0x28`` offset is
the return address (8 bytes) plus shadow space (0x20 bytes).

For protocol methods, argument 1 is always ``This`` -- the interface pointer
the caller dereferenced. Handlers take that into account: ``_arg(uc, 2)`` is
the first real parameter of a ``FileProtocol->Open`` call.

Table offsets follow the UEFI Specification 2.10. They are spelled out as
module constants rather than magic numbers so a future revision is easy to
diff against.
"""

import os
import struct
from collections import namedtuple

from unicorn import (
    UC_ARCH_X86,
    UC_HOOK_CODE,
    UC_HOOK_MEM_UNMAPPED,
    UC_HOOK_MEM_WRITE,
    UC_MODE_64,
    Uc,
)
from unicorn.x86_const import (
    UC_X86_REG_R8,
    UC_X86_REG_R9,
    UC_X86_REG_RAX,
    UC_X86_REG_RBP,
    UC_X86_REG_RCX,
    UC_X86_REG_RDX,
    UC_X86_REG_RIP,
    UC_X86_REG_RSP,
)

from . import api, devpath
from . import constants as C
from .pe import PEImage
from .volumes import FakeVolume

# ---------------------------------------------------------------- memory layout
IMG_BASE = 0x00100000
IMG_SIZE = 0x00100000
STACK_BASE = 0x10000000
STACK_SIZE = 0x00100000
HEAP_BASE = 0x20000000
HEAP_SIZE = 0x01000000
SHIM_BASE = 0x30000000
SHIM_SIZE = 0x00001000
DATA_BASE = 0x40000000
DATA_SIZE = 0x00010000

SHIM_STRIDE = 0x10
SHIM_SLOTS = SHIM_SIZE // SHIM_STRIDE

#: Where a ``ret`` from the entry point lands. Execution stops here.
HALT_ADDR = DATA_BASE

#: A memory layout the constructor can vary. The module constants above are the
#: defaults, and every existing caller keeps getting them.
#:
#: Why this exists: a real EFI image is linked at the image base its linker
#: chose -- ``0x10000000`` for Windows' boot manager, higher for its OS loader
#: -- and its code uses absolute addresses derived from that base. Loading it
#: at the fixed ``0x100000`` puts it somewhere none of its own references point,
#: and a 1.8 MiB image does not fit in the 1 MiB window anyway. Being able to
#: say "put it where it asked to be, and move the rest out of the way" is the
#: difference between running a real binary and only running one this project
#: assembled.
Layout = namedtuple(
    "Layout",
    "img_base img_size stack_base stack_size heap_base heap_size "
    "shim_base shim_size data_base data_size")


def _layout_regions(layout):
    """``((base, size), ...)`` for every region a layout maps."""
    return ((layout.img_base, layout.img_size),
            (layout.stack_base, layout.stack_size),
            (layout.heap_base, layout.heap_size),
            (layout.shim_base, layout.shim_size),
            (layout.data_base, layout.data_size))


Layout.mapped_regions = _layout_regions

#: Where the harness puts its own regions when the image claims the low
#: addresses. Chosen far above anything a PC firmware image links at, and
#: page-aligned with room between regions so a runaway guest is easier to read.
RELOCATED_LAYOUT = Layout(
    img_base=IMG_BASE, img_size=IMG_SIZE,
    stack_base=0x7000_0000_0000, stack_size=STACK_SIZE,
    heap_base=0x7100_0000_0000, heap_size=HEAP_SIZE,
    shim_base=0x7200_0000_0000, shim_size=SHIM_SIZE,
    data_base=0x7300_0000_0000, data_size=DATA_SIZE)

#: What a Windows boot application expects at the address in ``RCX`` on entry.
#:
#: ``IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION`` (16) images -- Windows'
#: bootmgr.efi, memtest.efi, winload.efi -- do not treat ``ImageHandle`` as the
#: opaque handle the UEFI specification describes. They read it: the first
#: eight bytes must be this signature, or they refuse to run. That is a private
#: convention between Microsoft's firmware and Microsoft's boot code, not
#: something the specification promises, so it is opt-in here rather than
#: applied to every guest.
BOOT_APP_SIGNATURE = b"BOOT APP"

DEFAULT_LAYOUT = Layout(
    IMG_BASE, IMG_SIZE, STACK_BASE, STACK_SIZE, HEAP_BASE, HEAP_SIZE,
    SHIM_BASE, SHIM_SIZE, DATA_BASE, DATA_SIZE)

#: Default ceiling on executed instructions. A guest that never returns (a
#: spin loop, a corrupted return address, a jump into zeroed memory) would
#: otherwise run until Unicorn's own timeout, which on this platform simply
#: returns without raising -- leaving ``fault`` empty and the caller unable to
#: tell "finished" from "gave up". Counting instructions ourselves makes a
#: runaway loop an explicit, inspectable condition.
DEFAULT_MAX_INSTRUCTIONS = 50_000_000

#: Initial stack pointer. Leave room for shadow space and stack arguments.
INITIAL_RSP = STACK_BASE + STACK_SIZE - 0x1000

#: Size of the fixed part of EFI_FILE_INFO, i.e. the offset of FileName[].
FILE_INFO_FIXED = 0x50

#: EFI_MEMORY_DESCRIPTOR as the headers declare it: five members, 0x28 bytes.
#: tests/test_bootservices.py checks this against api.struct_for(); the
#: constant exists so GetMemoryMap can report it before any test runs.
_DESCRIPTOR_SIZE = 0x28

# ---------------------------------------------------------------- BS offsets
# EFI_BOOT_SERVICES, after the 24-byte EFI_TABLE_HEADER.
BS_RAISE_TPL = 0x18
BS_RESTORE_TPL = 0x20
BS_ALLOCATE_PAGES = 0x28
BS_FREE_PAGES = 0x30
BS_GET_MEMORY_MAP = 0x38
BS_ALLOCATE_POOL = 0x40
BS_FREE_POOL = 0x48
BS_CREATE_EVENT = 0x50
BS_SET_TIMER = 0x58
BS_WAIT_FOR_EVENT = 0x60
BS_SIGNAL_EVENT = 0x68
BS_CLOSE_EVENT = 0x70
BS_CHECK_EVENT = 0x78
BS_INSTALL_PROTOCOL_INTERFACE = 0x80
BS_REINSTALL_PROTOCOL_INTERFACE = 0x88
BS_UNINSTALL_PROTOCOL_INTERFACE = 0x90
BS_HANDLE_PROTOCOL = 0x98
BS_RESERVED = 0xA0
BS_REGISTER_PROTOCOL_NOTIFY = 0xA8
BS_LOCATE_HANDLE = 0xB0
BS_LOCATE_DEVICE_PATH = 0xB8
BS_INSTALL_CONFIGURATION_TABLE = 0xC0
BS_LOAD_IMAGE = 0xC8
BS_START_IMAGE = 0xD0
BS_EXIT = 0xD8
BS_UNLOAD_IMAGE = 0xE0
BS_EXIT_BOOT_SERVICES = 0xE8
BS_GET_NEXT_MONOTONIC_COUNT = 0xF0
BS_STALL = 0xF8
BS_SET_WATCHDOG_TIMER = 0x100
BS_CONNECT_CONTROLLER = 0x108
BS_DISCONNECT_CONTROLLER = 0x110
BS_OPEN_PROTOCOL = 0x118
BS_CLOSE_PROTOCOL = 0x120
BS_OPEN_PROTOCOL_INFORMATION = 0x128
BS_PROTOCOLS_PER_HANDLE = 0x130
BS_LOCATE_HANDLE_BUFFER = 0x138
BS_LOCATE_PROTOCOL = 0x140
BS_INSTALL_MULTIPLE_PROTOCOL_INTERFACES = 0x148
BS_UNINSTALL_MULTIPLE_PROTOCOL_INTERFACES = 0x150
BS_CALCULATE_CRC32 = 0x158
BS_COPY_MEM = 0x160
BS_SET_MEM = 0x168
BS_CREATE_EVENT_EX = 0x170

# ---------------------------------------------------------------- ST offsets
ST_SIGNATURE = 0x00
ST_FIRMWARE_VENDOR = 0x18
ST_FIRMWARE_REVISION = 0x20
ST_CONSOLE_IN_HANDLE = 0x28
ST_CON_IN = 0x30
ST_CONSOLE_OUT_HANDLE = 0x38
ST_CON_OUT = 0x40
ST_STDERR_HANDLE = 0x48
ST_STD_ERR = 0x50
ST_RUNTIME_SERVICES = 0x58
ST_BOOT_SERVICES = 0x60
ST_NUMBER_OF_TABLE_ENTRIES = 0x68
ST_CONFIGURATION_TABLE = 0x70

SYSTEM_TABLE_SIGNATURE = 0x5453595320494249   # 'IBI SYST'
BOOT_SERVICES_SIGNATURE = 0x56524553544F4F42  # 'BOOTSERV'
RUNTIME_SERVICES_SIGNATURE = 0x56524553544E5552  # 'RUNTSERV'

# Runtime Services table offsets (UEFI 2.10 table 4-15). The header occupies
# 0x00..0x17, so GetTime starts at 0x18 — not 0x08.
RT_GET_TIME = 0x18
RT_SET_TIME = 0x20
RT_GET_WAKEUP_TIME = 0x28
RT_SET_WAKEUP_TIME = 0x30
RT_SET_VIRTUAL_ADDRESS_MAP = 0x38
RT_CONVERT_POINTER = 0x40
RT_GET_VARIABLE = 0x48
RT_GET_NEXT_VARIABLE_NAME = 0x50
RT_SET_VARIABLE = 0x58
RT_GET_NEXT_HIGH_MONOTONIC_COUNT = 0x60
RT_RESET_SYSTEM = 0x68
RT_UPDATE_CAPSULE = 0x70
RT_QUERY_CAPSULE_CAPABILITIES = 0x78
RT_QUERY_VARIABLE_INFO = 0x80


class FileHandle:
    """State behind one EFI_FILE_PROTOCOL instance."""

    _next_id = 1

    def __init__(self, volume, node, key, mode, tag=""):
        self.id = FileHandle._next_id
        FileHandle._next_id += 1
        self.volume = volume
        self.node = node
        self.key = key
        self.mode = mode
        self.tag = tag
        self.pos = 0
        self.closed = False
        self.instance = None

    def __repr__(self):
        return "<FileHandle#%d %r pos=%d%s>" % (
            self.id, self.key, self.pos, " CLOSED" if self.closed else "")


class GraphicsOutput:
    """Backing state for a fake GOP."""

    def __init__(self, width=1024, height=768):
        self.width = width
        self.height = height
        self.mode = 0
        self.supported_modes = 1
        self.flushes = 0
        self.blts = []
        self.mode_sets = []


class SimpleNetwork:
    """Backing state for a fake SNP instance.

    ``rx_queue`` feeds ``Receive``. An empty queue makes ``Receive`` return
    ``EFI_NOT_READY``, which is what real hardware does with an empty ring --
    worth testing against, because a driver that spins on ``Receive`` without
    checking the status will hang.
    """

    def __init__(self, mac=b"\x52\x54\x00\x12\x34\x56", rx_queue=None):
        self.mac = bytes(mac)
        self.rx_queue = list(rx_queue or [])
        self.tx_frames = []
        self.started = False
        self.initialized = False
        self.receive_filters = 0
        self.mtu = 1500
        self.stats = {"rx_ok": 0, "tx_ok": 0, "rx_err": 0, "tx_err": 0}


class Emulator:
    """Run one PE image against a fake UEFI firmware.

    Example
    -------
    ::

        from emuefi import Emulator, FakeVolume

        vol = FakeVolume("FS0")
        vol.add("EFI/BOOT/app.efi", content=open("app.efi", "rb").read())

        emu = Emulator("app.efi", volumes=[vol])
        emu.run()
        print(emu.screen)
        print(emu.trace_summary())
    """

    def __init__(self, image, volumes=None, keys=(), verbose=False,
                 load_status=C.EFI_SUCCESS, start_status=0x1234,
                 graphics=None, network=None, track_mem_writes=True,
                 extra_protocols=None, max_instructions=DEFAULT_MAX_INSTRUCTIONS,
                 layout=None, honour_image_base=False, boot_app=False):
        """
        ``image`` may be a filesystem path, raw bytes, or a ``PEImage``.
        ``keys`` is a list of ``(status, char_code, scan_code)`` tuples consumed
        by ``ConIn.ReadKeyStroke``; when exhausted, ReadKeyStroke returns
        ``EFI_NOT_READY``.

        ``layout`` overrides :data:`DEFAULT_LAYOUT`, which is useful when the
        guest needs more room than the default 1 MiB image window.
        ``honour_image_base`` places the image at the base it was linked for and
        moves the harness's own regions to ``0x7000_...`` and above. Real
        firmware binaries need both: they are linked high and use absolute
        addresses. An image assembled by :mod:`emuefi.pebuild` does not, so the
        default keeps the compact layout the tests assert against.

        ``boot_app`` makes ``ImageHandle`` point at memory beginning with
        :data:`BOOT_APP_SIGNATURE`, which is what a Windows
        ``IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION`` image insists on finding.
        See that constant for why this is not the default.
        """
        self.pe = image if isinstance(image, PEImage) else _load_pe(image)
        # The parser reads 32-bit images too (the inspector and the driver
        # survey need that), but only x86-64 code can be executed here.
        if self.pe.machine != 0x8664:
            raise ValueError("the emulator runs x86-64 only; this image is "
                             "machine=0x%04x" % self.pe.machine)
        self.efi_path = self.pe.source

        self.layout = self._resolve_layout(layout, honour_image_base)

        self.volumes = list(volumes) if volumes else [FakeVolume("FS0")]
        self.keys = list(keys)
        self.verbose = verbose
        self.load_status = load_status
        self.start_status = start_status
        self.gop = graphics or GraphicsOutput()
        self.snp = network or SimpleNetwork()

        #: Extra (GUID bytes -> interface pointer) pairs exposed on the app handle.
        self.extra_protocols = dict(extra_protocols or {})

        self.uc = Uc(UC_ARCH_X86, UC_MODE_64)
        for base, size in self.layout.mapped_regions():
            self.uc.mem_map(base, size)

        self._heap_ptr = self.layout.heap_base + 0x1000
        self._data_ptr = self.layout.data_base + 0x1000
        self._shim_handlers = {}
        #: Pages a guest obtained through AllocatePages, so GetMemoryMap can
        #: describe them instead of pretending they were always there.
        self._allocated_regions = []
        #: AllocateAddress results, keyed by address, so a second request for
        #: the same pages fails the way a real allocator does.
        self._fixed_allocs = {}
        self.handles = {}
        self.file_instances = {}
        self._next_handle = 0x1000

        self.output = []       # console text chunks, in order
        # The console as a grid. OutputString writes at the cursor and advances
        # it; SetCursorPosition moves it; ClearScreen blanks it. A guest that
        # draws by position -- a game board, a table, a progress bar -- needs
        # this, and without it the text arrives in cursor order with no notion
        # of where it landed.
        self.columns = 80
        self.rows = 25
        self.console = [[" "] * self.columns for _ in range(self.rows)]
        self.cursor_col = 0
        self.cursor_row = 0
        self.trace = []        # (name, status) in call order
        self.notes = []        # emulator annotations
        self.mem_writes = []   # writes into the image, capped

        self.loadimage_devpath = None
        self.loadimage_calls = []
        self.startimage_called = False
        self.startimage_handle = None
        # NVRAM: {(guid_bytes, name): (attributes, bytes)}. Names are only
        # unique within a GUID, so both go in the key.
        self.variables = {}
        self.variable_reads = 0
        self.variable_writes = 0
        self.virtual_mode = False
        self.exit_code = None
        self.exited = False
        #: True until ExitBootServices succeeds. After that only Runtime
        #: Services remain; a call into anything else is answered with
        #: EFI_UNSUPPORTED and noted, instead of silently working.
        self.boot_services_live = True
        #: The MapKey GetMemoryMap last handed out. ExitBootServices must be
        #: called with this value (spec 7.4); anything else is stale.
        self.map_key = 1
        #: What the entry point left in RAX when it returned normally (the
        #: ``ret`` path, as opposed to ``BS.Exit``). None until a run ends at
        #: the halt address; distinct from ``exit_code``, which is the status
        #: passed to ``BS.Exit`` and is None when the guest never called it.
        self.return_value = None
        self.fault = None
        self.hooks_called = 0
        self.max_instructions = int(max_instructions)
        self.instructions = 0
        self.returned = False

        self._track_mem_writes = track_mem_writes
        self.boot_app = bool(boot_app)

        self._build_shim_page()
        self._build_console()
        self._build_boot_services()
        self._build_runtime_services()
        self._build_system_table()
        self._build_volume_interfaces()
        self._map_image()
        self._build_gop()
        self._build_snp()

        self.uc.hook_add(UC_HOOK_CODE, self._on_code,
                         begin=self.layout.shim_base,
                         end=self.layout.shim_base + self.layout.shim_size - 1)
        self.uc.hook_add(UC_HOOK_CODE, self._on_instruction)
        self.uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._on_unmapped)
        if track_mem_writes:
            self.uc.hook_add(UC_HOOK_MEM_WRITE, self._on_write)

    # ============================================================== primitives
    def read(self, addr, size):
        return bytes(self.uc.mem_read(addr, size))

    # ----------------------------------------------------------------- layout
    def _resolve_layout(self, layout, honour_image_base):
        """Pick the memory layout for this image.

        Three cases, in order of precedence: an explicit ``layout`` wins;
        ``honour_image_base`` derives one from the image and moves the rest;
        otherwise the compact default the rest of the test suite asserts on.
        """
        if layout is not None:
            return layout
        if not honour_image_base:
            return DEFAULT_LAYOUT

        base = self.pe.image_base
        size = max((self.pe.size_of_image + 0xFFF) & ~0xFFF, 0x1000)
        template = RELOCATED_LAYOUT

        # The image must not land on top of anything else in the layout.
        for other_base, other_size in _layout_regions(template)[1:]:
            if base < other_base + other_size and other_base < base + size:
                raise ValueError(
                    "image at 0x%x..0x%x overlaps a harness region at 0x%x; "
                    "pass an explicit layout" % (base, base + size, other_base))
        return template._replace(img_base=base, img_size=size)

    def write(self, addr, data):
        self.uc.mem_write(addr, bytes(data))

    def read_u64(self, addr):
        return struct.unpack("<Q", self.read(addr, 8))[0]

    def read_u32(self, addr):
        return struct.unpack("<I", self.read(addr, 4))[0]

    def read_u16(self, addr):
        return struct.unpack("<H", self.read(addr, 2))[0]

    def read_u8(self, addr):
        return self.read(addr, 1)[0]

    def write_u64(self, addr, value):
        self.write(addr, struct.pack("<Q", value & 0xFFFFFFFFFFFFFFFF))

    def write_u32(self, addr, value):
        self.write(addr, struct.pack("<I", value & 0xFFFFFFFF))

    def write_u16(self, addr, value):
        self.write(addr, struct.pack("<H", value & 0xFFFF))

    def write_u8(self, addr, value):
        self.write(addr, bytes([value & 0xFF]))

    def alloc(self, size, align=16, zero=True):
        """Bump-allocate from the emulated heap."""
        size = max(int(size), 1)
        self._heap_ptr = (self._heap_ptr + align - 1) // align * align
        addr = self._heap_ptr
        self._heap_ptr += (size + align - 1) // align * align
        if self._heap_ptr > self.layout.heap_base + self.layout.heap_size:
            raise RuntimeError("emulated heap exhausted (%d bytes requested)" % size)
        if zero:
            self.write(addr, b"\x00" * size)
        return addr

    def alloc_pages(self, size, align=0x1000):
        return self.alloc(max(size, 1) + 0x1000, align=align)

    def put_utf16(self, text):
        raw = text.encode("utf-16-le") + b"\x00\x00"
        addr = self.alloc(len(raw))
        self.write(addr, raw)
        return addr

    def get_utf16(self, addr, limit=8192):
        out = []
        for i in range(limit):
            code = self.read_u16(addr + i * 2)
            if code == 0:
                break
            out.append(chr(code))
        return "".join(out)

    # ============================================================== convenience
    @property
    def screen(self):
        """Every chunk the guest wrote to ConOut, concatenated, control
        characters included.

        This is the transcript, not the picture: it keeps ``\\r\\n`` as written
        and ignores where the cursor was. Assertions about what a program said
        belong here, because that is the byte sequence it asked for.

        For a program that draws by position -- a game board, a table -- use
        :attr:`display`, which renders the 80x25 grid.
        """
        return "".join(self.output)

    @property
    def display(self):
        """The console grid as text, one line per row, trailing blanks trimmed.

        This is the picture. It answers "what would someone looking at the
        screen see", which is a different question from "what did the guest
        write" -- ``screen`` answers the second, and for a program that moves
        the cursor they diverge.
        """
        rows = ["".join(row).rstrip() for row in self.console]
        while rows and not rows[-1]:
            rows.pop()
        return "\n".join(rows) if rows else ""

    @property
    def screen_lines(self):
        """The grid as-is: all 25 rows, each exactly ``columns`` wide.

        Use this when position matters -- a game board, a table -- because
        ``display`` trims and therefore hides the difference between a blank
        cell and no cell at all.
        """
        return ["".join(row) for row in self.console]

    def note(self, text):
        self.notes.append(text)
        if self.verbose:
            print("[emu] " + text)

    def called(self, name):
        return any(name == n for n, _ in self.trace)

    def statuses_of(self, name):
        return [s for n, s in self.trace if n == name]

    def trace_summary(self):
        """Grouped call trace: one line per distinct firmware function."""
        groups = {}
        for name, status in self.trace:
            groups.setdefault(name, []).append(status)
        lines = []
        for name in sorted(groups):
            codes = groups[name]
            joined = ",".join(C.status_name(s) for s in codes)
            lines.append("  %-40s x%-3d [%s]" % (name, len(codes), joined))
        return "\n".join(lines)

    def report(self):
        """Everything the emulator observed, as text."""
        lines = ["=" * 78,
                 "image     : %s" % self.efi_path,
                 "base      : 0x%x  entry: 0x%x" % (self.load_base, self.entry),
                 "sections  : %s" % ", ".join(s.name for s in self.pe.sections),
                 "fault     : %s" % (self.fault or "none"),
                 "exit code : %s" % ("0x%x" % self.exit_code
                                     if self.exit_code is not None else "n/a"),
                 "LoadImage : %s" % ("yes" if self.loadimage_calls else "no"),
                 "StartImage: %s" % ("yes" if self.startimage_called else "no"),
                 "", "--- firmware calls ---"]
        lines.append(self.trace_summary() or "  (none)")
        if self.notes:
            lines += ["", "--- notes ---"] + ["  " + n for n in self.notes]
        lines += ["", "--- screen ---"]
        for line in self.screen.splitlines() or [""]:
            lines.append("  | " + line)
        if self.loadimage_devpath:
            lines += ["", "--- device path passed to LoadImage ---"]
            lines.append(devpath.describe(self.loadimage_devpath))
        lines += ["", "--- volumes ---"]
        for volume in self.volumes:
            lines.append(volume.tree())
        return "\n".join(lines)

    # ============================================================== shim page
    def _build_shim_page(self):
        base = self.layout.shim_base
        for i in range(SHIM_SLOTS):
            self.write(base + i * SHIM_STRIDE, b"\xC3" + b"\x00" * 15)
        # ``ret`` at the halt address, so a stray return home is harmless.
        self.write(self.layout.data_base, b"\xC3")

    def _shim(self, name, handler):
        addr = self.layout.shim_base + len(self._shim_handlers) * SHIM_STRIDE
        if addr + SHIM_STRIDE > self.layout.shim_base + self.layout.shim_size:
            raise RuntimeError("shim page full (%d slots); raise SHIM_SIZE"
                               % SHIM_SLOTS)
        self._shim_handlers[addr] = (name, handler)
        return addr

    def _table(self, slots, size=0x200, consts=None):
        """Build a table of pointers. ``slots`` maps byte offset -> shim addr."""
        table = self.alloc(size)
        for offset, value in slots.items():
            self.write_u64(table + offset, value)
        for offset, value in (consts or {}).items():
            self.write_u64(table + offset, value)
        return table

    def _new_handle(self, obj, kind):
        handle = self._next_handle
        self._next_handle += 0x10
        self.handles[handle] = (kind, obj)
        return handle

    # ============================================================== tables
    def _build_console(self):
        reset = self._shim("ConOut.Reset", lambda uc: C.EFI_SUCCESS)
        output = self._shim("ConOut.OutputString", self.h_output_string)
        test = self._shim("ConOut.TestString", lambda uc: C.EFI_SUCCESS)
        query = self._shim("ConOut.QueryMode", self.h_conout_query_mode)
        setattr_mode = self._shim("ConOut.SetMode", self.h_conout_set_mode)
        setattr_attr = self._shim("ConOut.SetAttribute", lambda uc: C.EFI_SUCCESS)
        clear = self._shim("ConOut.ClearScreen", self.h_conout_clear)
        # SetCursorPosition is its own slot, not an alias of SetMode. Sharing
        # the SetMode address made the trace report a SetMode call whenever a
        # guest moved the cursor, which hid the very thing the trace is for.
        set_cursor = self._shim("ConOut.SetCursorPosition",
                                self.h_conout_set_cursor)

        # Nine function pointers occupy 0x00..0x40. EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL
        # then has a tenth member, ``Mode``, a pointer to
        # EFI_SIMPLE_TEXT_OUTPUT_MODE at 0x48. It is data, not a method, which is
        # why it is easy to miss -- and its absence is not harmless: a guest that
        # reads ConOut->Mode->Mode to learn the current mode dereferences 0 and
        # dies, exactly the way examples/sysinfo.asm did before this was added.
        # EFI_SIMPLE_TEXT_OUTPUT_MODE is INT32 fields, not pointers, so it is
        # filled with write_u32 rather than through _table. The trailing 3 bytes
        # of padding are left zero.
        mode = self.alloc(0x18)
        self.write_u32(mode + 0x00, 1)      # MaxMode
        self.write_u32(mode + 0x04, 1)      # Mode
        self.write_u32(mode + 0x08, 0x07)   # Attribute: light grey on black
        self.write_u32(mode + 0x0C, 0)      # CursorColumn
        self.write_u32(mode + 0x10, 0)      # CursorRow
        self.write_u32(mode + 0x14, 1)      # CursorVisible
        self.conout_mode = mode

        self.conout = self._table({
            0x00: reset,
            0x08: output,
            0x10: test,
            0x18: query,
            0x20: setattr_mode,
            0x28: setattr_attr,
            0x30: clear,
            0x38: set_cursor,
            0x40: self._shim("ConOut.EnableCursor", lambda uc: C.EFI_SUCCESS),
            0x48: self.conout_mode,      # Mode (a pointer, not a method)
        }, size=0x50)

        self.conin = self._table({
            0x00: self._shim("ConIn.Reset", lambda uc: C.EFI_SUCCESS),
            0x08: self._shim("ConIn.ReadKeyStroke", self.h_read_key),
        }, size=0x10)

    def _build_boot_services(self):
        shim = self._shim
        # HeaderSize is the size of the whole struct: last method (SetMem at
        # 0x168) plus 8. This said 0x1A0, which is 48 bytes more than the
        # struct the specification defines, and a guest that walks the table
        # using HeaderSize would read past the end into the next allocation.
        size = api.table_size("boot")
        bs = self.alloc(size)

        self.write_u64(bs + 0x00, BOOT_SERVICES_SIGNATURE)
        self.write_u32(bs + 0x08, 0x00010000)   # Revision
        self.write_u32(bs + 0x0C, size)         # HeaderSize
        self.write_u32(bs + 0x10, 0)            # CRC32
        self.write_u32(bs + 0x14, 0)            # Reserved

        layout = {
            BS_RAISE_TPL: ("BS.RaiseTPL", lambda uc: 0),
            BS_RESTORE_TPL: ("BS.RestoreTPL", lambda uc: None),
            BS_ALLOCATE_PAGES: ("BS.AllocatePages", self.h_allocate_pages),
            BS_FREE_PAGES: ("BS.FreePages", lambda uc: C.EFI_SUCCESS),
            BS_GET_MEMORY_MAP: ("BS.GetMemoryMap", self.h_get_memory_map),
            BS_ALLOCATE_POOL: ("BS.AllocatePool", self.h_allocate_pool),
            BS_FREE_POOL: ("BS.FreePool", lambda uc: C.EFI_SUCCESS),
            BS_CREATE_EVENT: ("BS.CreateEvent", self.h_create_event),
            BS_SET_TIMER: ("BS.SetTimer", lambda uc: C.EFI_SUCCESS),
            BS_WAIT_FOR_EVENT: ("BS.WaitForEvent", self.h_wait_for_event),
            BS_SIGNAL_EVENT: ("BS.SignalEvent", lambda uc: C.EFI_SUCCESS),
            BS_CLOSE_EVENT: ("BS.CloseEvent", lambda uc: C.EFI_SUCCESS),
            BS_CHECK_EVENT: ("BS.CheckEvent", self.h_check_event),
            BS_INSTALL_PROTOCOL_INTERFACE:
                ("BS.InstallProtocolInterface", self.h_install_protocol),
            BS_REINSTALL_PROTOCOL_INTERFACE:
                ("BS.ReinstallProtocolInterface", lambda uc: C.EFI_SUCCESS),
            BS_UNINSTALL_PROTOCOL_INTERFACE:
                ("BS.UninstallProtocolInterface", lambda uc: C.EFI_SUCCESS),
            BS_HANDLE_PROTOCOL: ("BS.HandleProtocol", self.h_handle_protocol),
            BS_REGISTER_PROTOCOL_NOTIFY:
                ("BS.RegisterProtocolNotify", lambda uc: C.EFI_SUCCESS),
            BS_LOCATE_HANDLE: ("BS.LocateHandle", self.h_locate_handle),
            BS_LOCATE_DEVICE_PATH:
                ("BS.LocateDevicePath", lambda uc: C.EFI_NOT_FOUND),
            BS_INSTALL_CONFIGURATION_TABLE:
                ("BS.InstallConfigurationTable", lambda uc: C.EFI_SUCCESS),
            BS_LOAD_IMAGE: ("BS.LoadImage", self.h_load_image),
            BS_START_IMAGE: ("BS.StartImage", self.h_start_image),
            BS_EXIT: ("BS.Exit", self.h_exit),
            BS_UNLOAD_IMAGE: ("BS.UnloadImage", lambda uc: C.EFI_SUCCESS),
            BS_EXIT_BOOT_SERVICES:
                ("BS.ExitBootServices", self.h_exit_boot_services),
            BS_GET_NEXT_MONOTONIC_COUNT:
                ("BS.GetNextMonotonicCount", lambda uc: 1),
            BS_STALL: ("BS.Stall", lambda uc: C.EFI_SUCCESS),
            BS_SET_WATCHDOG_TIMER:
                ("BS.SetWatchdogTimer", self.h_set_watchdog_timer),
            BS_CONNECT_CONTROLLER:
                ("BS.ConnectController", lambda uc: C.EFI_SUCCESS),
            BS_DISCONNECT_CONTROLLER:
                ("BS.DisconnectController", lambda uc: C.EFI_SUCCESS),
            BS_OPEN_PROTOCOL: ("BS.OpenProtocol", self.h_open_protocol),
            BS_CLOSE_PROTOCOL: ("BS.CloseProtocol", lambda uc: C.EFI_SUCCESS),
            BS_OPEN_PROTOCOL_INFORMATION:
                ("BS.OpenProtocolInformation", lambda uc: C.EFI_NOT_FOUND),
            BS_PROTOCOLS_PER_HANDLE:
                ("BS.ProtocolsPerHandle", self.h_protocols_per_handle),
            BS_LOCATE_HANDLE_BUFFER:
                ("BS.LocateHandleBuffer", self.h_locate_handle_buffer),
            BS_LOCATE_PROTOCOL: ("BS.LocateProtocol", self.h_locate_protocol),
            BS_INSTALL_MULTIPLE_PROTOCOL_INTERFACES:
                ("BS.InstallMultipleProtocolInterfaces", lambda uc: C.EFI_SUCCESS),
            BS_UNINSTALL_MULTIPLE_PROTOCOL_INTERFACES:
                ("BS.UninstallMultipleProtocolInterfaces",
                 lambda uc: C.EFI_SUCCESS),
            BS_CALCULATE_CRC32: ("BS.CalculateCrc32", lambda uc: C.EFI_SUCCESS),
            BS_COPY_MEM: ("BS.CopyMem", self.h_copy_mem),
            BS_SET_MEM: ("BS.SetMem", self.h_set_mem),
            BS_CREATE_EVENT_EX:
                ("BS.CreateEventEx", self.h_create_event_ex),
        }

        for offset, (name, handler) in layout.items():
            self.write_u64(bs + offset, shim(name, handler))

        self._check_table_against_catalogue("boot", layout)
        self.boot_services = bs

    def _check_table_against_catalogue(self, table, layout):
        """Assert the handlers placed cover the catalogue exactly.

        The catalogue is meant to be the single source of truth for what the
        firmware offers. The handlers are written as a dict keyed by the
        ``BS_*``/``RT_*`` constants, which is convenient but means an edit to
        one file and not the other would silently leave a slot empty (a null
        pointer the guest dereferences) or put a method where the catalogue
        says something else.

        This runs at construction time, so the mismatch surfaces in whichever
        test first builds an Emulator, rather than in a guest three layers
        down. tests/test_api_catalog.py checks the same thing from outside;
        this is the check that fires first.
        """
        catalogue = {m.offset: m.name for m in api.methods(table)
                     if m.name != "Reserved"}
        # Reserved is a retired EFI 1.0 slot the spec says must be NULL, so it
        # is deliberately absent from the layout: no handler exists for it.
        implemented = set(layout) - {BS_RESERVED} if table == "boot" else set(layout)

        missing = sorted(set(catalogue) - implemented)
        if missing:
            raise RuntimeError(
                "%s services: catalogue declares methods with no handler: %s"
                % (table, ", ".join("0x%03x %s" % (o, catalogue[o])
                                    for o in missing)))

        extra = sorted(implemented - set(catalogue))
        if extra:
            raise RuntimeError(
                "%s services: handlers at offsets the catalogue does not "
                "declare: %s"
                % (table, ", ".join("0x%03x" % o for o in extra)))

    def _build_runtime_services(self):
        """Build the Runtime Services table.

        An EFI application (as opposed to a driver) reaches this table through
        ``SystemTable->RuntimeServices``, and a bootloader reads its boot
        configuration out of variables before calling ExitBootServices. The
        variable services are therefore modelled for real; the ones that need
        hardware the emulator does not have return ``EFI_UNSUPPORTED`` rather
        than pretending to succeed.
        """
        shim = self._shim
        rs = self.alloc(0x100)

        self.write_u64(rs + 0x00, RUNTIME_SERVICES_SIGNATURE)
        self.write_u32(rs + 0x08, 0x00010000)   # Revision
        # HeaderSize covers the whole struct, the same way BootServices reports
        # 0x1A0 above: last field QueryVariableInfo at 0x80, plus 8.
        self.write_u32(rs + 0x0C, 0x88)
        self.write_u32(rs + 0x10, 0)            # CRC32
        self.write_u32(rs + 0x14, 0)            # Reserved

        layout = {
            RT_GET_TIME: ("RT.GetTime", self.h_rt_get_time),
            RT_SET_TIME: ("RT.SetTime", lambda uc: C.EFI_UNSUPPORTED),
            RT_GET_WAKEUP_TIME:
                ("RT.GetWakeupTime", lambda uc: C.EFI_UNSUPPORTED),
            RT_SET_WAKEUP_TIME:
                ("RT.SetWakeupTime", lambda uc: C.EFI_UNSUPPORTED),
            RT_SET_VIRTUAL_ADDRESS_MAP:
                ("RT.SetVirtualAddressMap", self.h_rt_set_virtual_address_map),
            RT_CONVERT_POINTER: ("RT.ConvertPointer", self.h_rt_convert_pointer),
            RT_GET_VARIABLE: ("RT.GetVariable", self.h_rt_get_variable),
            RT_GET_NEXT_VARIABLE_NAME:
                ("RT.GetNextVariableName", self.h_rt_get_next_variable_name),
            RT_SET_VARIABLE: ("RT.SetVariable", self.h_rt_set_variable),
            RT_GET_NEXT_HIGH_MONOTONIC_COUNT:
                ("RT.GetNextHighMonotonicCount",
                 lambda uc: C.EFI_UNSUPPORTED),
            RT_RESET_SYSTEM: ("RT.ResetSystem", self.h_rt_reset_system),
            RT_UPDATE_CAPSULE:
                ("RT.UpdateCapsule", lambda uc: C.EFI_UNSUPPORTED),
            RT_QUERY_CAPSULE_CAPABILITIES:
                ("RT.QueryCapsuleCapabilities",
                 lambda uc: C.EFI_UNSUPPORTED),
            RT_QUERY_VARIABLE_INFO:
                ("RT.QueryVariableInfo", self.h_rt_query_variable_info),
        }

        for offset, (name, handler) in layout.items():
            self.write_u64(rs + offset, shim(name, handler))

        self._check_table_against_catalogue("runtime", layout)
        self.runtime_services = rs

    def _build_system_table(self):
        st = self.alloc(0x100)
        self.write_u64(st + ST_SIGNATURE, SYSTEM_TABLE_SIGNATURE)
        self.write_u32(st + 0x08, 0x00010000)          # Revision
        self.write_u32(st + 0x0C, 0x100)               # HeaderSize
        self.write_u32(st + 0x10, 0)                   # CRC32
        self.write_u32(st + 0x14, 0)                   # Reserved
        self.write_u64(st + ST_FIRMWARE_VENDOR, 0)     # filled below
        self.write_u32(st + ST_FIRMWARE_REVISION, 0x00010000)
        self.write_u64(st + ST_CONSOLE_IN_HANDLE, 0)
        self.write_u64(st + ST_CON_IN, self.conin)
        self.write_u64(st + ST_CONSOLE_OUT_HANDLE, 0)
        self.write_u64(st + ST_CON_OUT, self.conout)
        self.write_u64(st + ST_STDERR_HANDLE, 0)
        self.write_u64(st + ST_STD_ERR, self.conout)
        self.write_u64(st + ST_RUNTIME_SERVICES, self.runtime_services)
        self.write_u64(st + ST_BOOT_SERVICES, self.boot_services)
        self.write_u64(st + ST_NUMBER_OF_TABLE_ENTRIES, 0)
        self.write_u64(st + ST_CONFIGURATION_TABLE, 0)

        vendor = self.put_utf16("emuefi")
        self.write_u64(st + ST_FIRMWARE_VENDOR, vendor)

        self.system_table = st

    def _build_volume_interfaces(self):
        open_volume = self._shim("SFS.OpenVolume", self.h_open_volume)
        self.volume_iface = {}
        self.volume_devpath = {}
        self.volume_handles = []
        self.volume_by_handle = {}

        for volume in self.volumes:
            iface = self._table(
                {0x08: open_volume},
                size=0x10,
                consts={0x00: C.EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_REVISION},
            )
            self.volume_iface[volume.label] = iface

            raw = devpath.build(
                devpath.harddrive_node(partition_number=1),
                devpath.filepath_node("\\EFI\\BOOT\\BOOTX64.EFI"),
            )
            dp = self.alloc(max(len(raw), 0x40))
            self.write(dp, raw)
            self.volume_devpath[volume.label] = dp

            handle = self._new_handle(volume, kind="volume")
            self.volume_handles.append(handle)
            self.volume_by_handle[handle] = volume

    def _map_image(self):
        self.load_base = self.pe.map_into(self.uc, self.layout.img_base)
        self.entry = self.load_base + self.pe.entry
        # Apply the base relocation table now that the image is in memory at a
        # known address. A guest linked at 0x140000000 and loaded there needs a
        # zero delta, but an image moved into the harness's own window does
        # not: without this, every absolute pointer in its data still refers to
        # the address it was linked for.
        self.relocations_applied = self.pe.apply_relocations(
            self.uc, self.load_base)

        # EFI_LOADED_IMAGE_PROTOCOL, laid out per UEFI 2.10 table 9-1.
        #
        # This used to be wrong from 0x30 onward: LoadOptionsSize/LoadOptions
        # were displaced by ImageCodeType/ImageDataType/ImageBase/ImageSize, so
        # a guest reading LoadOptions -- which is how a bootloader receives the
        # "Boot0001" style argument it was started with -- read a pointer into
        # the image instead. Nothing caught it because no test read the struct.
        li = self.alloc(api.struct_for("EFI_LOADED_IMAGE_PROTOCOL").size)
        self.write_u32(li + 0x00, C.EFI_LOADED_IMAGE_PROTOCOL_REVISION)
        self.write_u64(li + 0x08, 0)                      # ParentHandle
        self.write_u64(li + 0x10, self.system_table)
        # DeviceHandle: the handle the image was loaded from. A bootloader's
        # first act is HandleProtocol(LoadedImage->DeviceHandle, DevicePath);
        # leaving this NULL makes that call fail and hands the guest a NULL
        # FilePath to parse. The first volume's handle is the honest answer --
        # that is where this application was "loaded from".
        self.write_u64(li + 0x18,
                       self.volume_handles[0] if self.volume_handles else 0)
        # FilePath: where on the device this image came from, as a device path
        # ending in a FilePath node. Same class of defect as DeviceHandle:
        # Windows' boot manager dereferences it directly and faults on address
        # zero within 400 instructions, which is how this was found.
        self.write_u64(li + 0x20, self._image_file_path())
        self.write_u64(li + 0x28, 0)                      # Reserved
        self.write_u32(li + 0x30, 0)                      # LoadOptionsSize
        self.write_u64(li + 0x38, 0)                      # LoadOptions
        self.write_u64(li + 0x40, self.load_base)         # ImageBase
        self.write_u64(li + 0x48, self.pe.size_of_image)  # ImageSize
        self.write_u32(li + 0x50, C.EfiLoaderCode)        # ImageCodeType
        self.write_u32(li + 0x54, C.EfiLoaderData)        # ImageDataType
        self.write_u64(li + 0x58, 0)                      # Unload

        self.loaded_image = li
        self.app_handle = self._new_handle(li, kind="app")
        if self.boot_app:
            self._make_boot_app_handle()

    def _make_boot_app_handle(self):
        """Hand the guest an ImageHandle whose first bytes it can read.

        A Windows boot application dereferences ``RCX`` on entry and compares
        the first eight bytes against "BOOT APP". The handle this class
        otherwise returns is an opaque integer, which is what the UEFI
        specification says a handle is -- and what such an image then reads as
        a pointer to nothing.

        The block is registered as a handle too, so ``HandleProtocol`` on it
        still resolves to the loaded-image interface.
        """
        block = self.alloc(0x100)
        self.write(block, BOOT_APP_SIGNATURE)
        self.write_u64(block + 0x08, self.loaded_image)
        self.handles[block] = ("app", self.loaded_image)
        self.app_handle = block

    def _image_file_path(self):
        """The device path describing where this image was loaded from.

        A hard-drive node for the volume plus a FilePath node for the image
        itself, which is what firmware produces for an application started off
        a FAT partition. The name comes from the image's own source when it is
        a path, so a guest that re-opens its sibling files asks for a path that
        matches what the harness actually put on the volume.
        """
        name = "\\EFI\\BOOT\\BOOTX64.EFI"
        if self.efi_path and self.efi_path != "<bytes>":
            stem = os.path.basename(self.efi_path.replace("\\", "/"))
            if stem:
                name = "\\EFI\\BOOT\\" + stem.upper()
        raw = devpath.build(
            devpath.harddrive_node(partition_number=1),
            devpath.filepath_node(name),
        )
        address = self.alloc(max(len(raw), 0x40))
        self.write(address, raw)
        return address

    def _build_gop(self):
        # EFI_GRAPHICS_OUTPUT_MODE_INFORMATION, per UEFI 2.10 table 12-7:
        #   Version 0x00, HorizontalResolution 0x04, VerticalResolution 0x08,
        #   PixelFormat 0x0C, PixelInformation 0x10 (four UINT32 masks),
        #   PixelsPerScanLine 0x20.  Total 0x24.
        #
        # This was wrong in two ways: PixelFormat was left 0 while the BGR
        # format constant was written at 0x18 (which is BlueMask), and
        # PixelsPerScanLine was written at 0x14 (GreenMask). A guest reading
        # PixelFormat got "RGB" when the emulator meant "BGR", so every pixel
        # it wrote came out with red and blue swapped -- and a guest reading
        # PixelsPerScanLine got the width of the screen in the mask field.
        info = self.alloc(0x40)
        self.write_u32(info + 0x00, 0)                           # Version
        self.write_u32(info + 0x04, self.gop.width)              # Horizontal
        self.write_u32(info + 0x08, self.gop.height)             # Vertical
        self.write_u32(info + 0x0C,
                       C.PixelBlueGreenRedReserved8BitPerColor)  # PixelFormat
        # PixelInformation: only meaningful when PixelFormat == PixelBitMask,
        # which this is not, so the masks stay zero.
        self.write_u32(info + 0x10, 0)                           # RedMask
        self.write_u32(info + 0x14, 0)                           # GreenMask
        self.write_u32(info + 0x18, 0)                           # BlueMask
        self.write_u32(info + 0x1C, 0)                           # ReservedMask
        self.write_u32(info + 0x20, self.gop.width)              # PixelsPerScanLine

        mode = self.alloc(0x20)
        self.write_u32(mode + 0x00, self.gop.supported_modes)   # MaxMode
        self.write_u32(mode + 0x04, self.gop.mode)              # Mode
        self.write_u64(mode + 0x08, info)                       # Info
        self.write_u64(mode + 0x10, max(self.gop.width * self.gop.height * 4, 0x1000))
        self.write_u64(mode + 0x18, 0)                          # FrameBuffer

        gop = self.alloc(0x40)
        self.write_u32(gop + 0x00, C.EFI_GRAPHICS_OUTPUT_PROTOCOL_REVISION)
        self.write_u64(gop + 0x08, self._shim("GOP.QueryMode", self.h_gop_query_mode))
        self.write_u64(gop + 0x10, self._shim("GOP.SetMode", self.h_gop_set_mode))
        self.write_u64(gop + 0x18, self._shim("GOP.Blt", self.h_gop_blt))
        self.write_u64(gop + 0x20, mode)

        self.gop_protocol = gop
        self.gop_mode = mode
        self.gop_info = info

    def _build_snp(self):
        shim = self._shim

        mode = self.alloc(0x50)
        self.write_u32(mode + 0x00, 0)                   # State
        self.write_u32(mode + 0x04, self.snp.mtu)        # HwAddressSize etc.
        self.write(mode + 0x08, self.snp.mac + b"\x00" * (32 - len(self.snp.mac)))
        self.write_u32(mode + 0x50 - 0x20, 0)

        snp = self.alloc(0x80)
        self.write_u64(snp + 0x00, C.EFI_SIMPLE_NETWORK_PROTOCOL_REVISION)
        self.write_u64(snp + 0x08, shim("SNP.Start", self.h_snp_start))
        self.write_u64(snp + 0x10, shim("SNP.Stop", self.h_snp_stop))
        self.write_u64(snp + 0x18, shim("SNP.Initialize", self.h_snp_initialize))
        self.write_u64(snp + 0x20, shim("SNP.Reset", self.h_snp_reset))
        self.write_u64(snp + 0x28, shim("SNP.Shutdown", lambda uc: C.EFI_SUCCESS))
        self.write_u64(snp + 0x30, shim("SNP.ReceiveFilters", self.h_snp_receive_filters))
        self.write_u64(snp + 0x38, shim("SNP.StationAddress", self.h_snp_station_address))
        self.write_u64(snp + 0x40, shim("SNP.Statistics", self.h_snp_statistics))
        self.write_u64(snp + 0x48, shim("SNP.MCastIpToMac", self.h_snp_mcast))
        self.write_u64(snp + 0x50, shim("SNP.NvData", lambda uc: C.EFI_UNSUPPORTED))
        self.write_u64(snp + 0x58, shim("SNP.GetStatus", self.h_snp_get_status))
        self.write_u64(snp + 0x60, shim("SNP.Transmit", self.h_snp_transmit))
        self.write_u64(snp + 0x68, shim("SNP.Receive", self.h_snp_receive))
        self.write_u64(snp + 0x70, 0)                    # WaitForPacket
        self.write_u64(snp + 0x78, mode)                 # Mode

        self.snp_protocol = snp
        self.snp_mode = mode

    # ============================================================== the hook
    def _on_instruction(self, uc, address, size, user_data):
        """Count executed instructions and enforce the budget.

        Unicorn's own timeout returns silently on this platform, so a runaway
        guest would leave ``fault`` empty. Counting here turns that into an
        explicit ``instruction budget exhausted`` fault.
        """
        self.instructions += 1
        if self.instructions > self.max_instructions:
            if self.fault is None:
                self.fault = ("instruction budget exhausted after %d "
                              "instructions at 0x%x"
                              % (self.max_instructions, address))
            uc.emu_stop()

    def _on_code(self, uc, address, size, user_data):
        entry = self._shim_handlers.get(address)
        if entry is None:
            return
        name, handler = entry
        self.hooks_called += 1
        # After ExitBootServices the firmware's boot services are gone. A guest
        # that calls one anyway is misusing the interface; answering
        # EFI_UNSUPPORTED -- without running the handler -- makes that visible
        # in the trace rather than letting it look like a normal call.
        if not self.boot_services_live and not name.startswith("RT."):
            self.note("%s called after ExitBootServices" % name)
            self.trace.append((name, C.EFI_UNSUPPORTED))
            uc.reg_write(UC_X86_REG_RAX, C.EFI_UNSUPPORTED)
            return
        try:
            status = handler(uc)
        except Exception as exc:                      # noqa: BLE001
            self.fault = "%s raised %s: %s" % (name, type(exc).__name__, exc)
            self.trace.append((name, -1))
            uc.emu_stop()
            return

        if status is None:
            status = C.EFI_SUCCESS
        self.trace.append((name, status))
        uc.reg_write(UC_X86_REG_RAX, status & 0xFFFFFFFFFFFFFFFF)

        if self.exited:
            uc.emu_stop()

    def _on_unmapped(self, uc, access, address, size, value, user_data):
        if self.fault is None:
            self.fault = "unmapped access at 0x%x (size %d, access %d)" % (
                address, size, access)
        return False

    def _on_write(self, uc, access, address, size, value, user_data):
        img_base, img_size = self.layout.img_base, self.layout.img_size
        if img_base <= address < img_base + img_size and len(self.mem_writes) < 128:
            self.mem_writes.append((address, size, value))
        return True

    # ============================================================== run
    def run(self, timeout=60_000_000, count=None):
        """Execute the entry point. Returns ``self`` so calls can chain."""
        uc = self.uc
        initial_rsp = self.layout.stack_base + self.layout.stack_size - 0x1000
        halt = self.layout.data_base
        uc.reg_write(UC_X86_REG_RSP, initial_rsp)
        uc.reg_write(UC_X86_REG_RBP, initial_rsp)
        # MS ABI: RCX = ImageHandle, RDX = SystemTable.
        uc.reg_write(UC_X86_REG_RCX, self.app_handle)
        uc.reg_write(UC_X86_REG_RDX, self.system_table)
        uc.reg_write(UC_X86_REG_RAX, 0)
        self.write_u64(initial_rsp, halt)

        try:
            uc.emu_start(self.entry, halt, timeout=timeout,
                         count=count or 0)
        except Exception as exc:                      # noqa: BLE001
            if self.fault is None:
                self.fault = "%s: %s" % (type(exc).__name__, exc)
        self.returned = (uc.reg_read(UC_X86_REG_RIP) == halt)
        if self.returned:
            self.return_value = uc.reg_read(UC_X86_REG_RAX)
        if not self.returned and self.fault is None and not self.exited:
            self.fault = ("execution left the program without reaching the "
                          "halt address (rip=0x%x)"
                          % uc.reg_read(UC_X86_REG_RIP))
        return self

    # ============================================================== argument read
    _ARG_REGS = (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9)

    def _call_rt(self, handler, *args):
        """Call a runtime handler from a test without assembling a guest.

        The table-shape and end-to-end tests deliberately drive the real
        function-pointer path. This helper exists for the per-service cases --
        buffer sizes, append semantics, error codes -- where wrapping each one
        in hand-written assembly only adds noise. It reads arguments through
        the same ``_arg`` path as a guest call, so a handler that indexes its
        arguments wrongly still fails here.
        """
        # Use the instance's own Unicorn context: the handlers read and write
        # through self.read/self.write, so a second Unicorn instance would
        # share no memory with them and every pointer argument would read as
        # zero. Registers are saved and restored so the helper is invisible.
        uc = self.uc
        regs = [UC_X86_REG_RSP] + list(self._ARG_REGS)
        saved = {reg: uc.reg_read(reg) for reg in regs}

        sp = self.alloc(0x100)
        uc.reg_write(UC_X86_REG_RSP, sp)
        for index, value in enumerate(args):
            if index < 4:
                uc.reg_write(self._ARG_REGS[index], value)
            else:
                self.write_u64(sp + 0x28 + (index - 4) * 8, value)

        try:
            return handler(uc)
        finally:
            for reg, value in saved.items():
                uc.reg_write(reg, value)

    def _arg(self, uc, index, signed=False):
        """Read argument ``index`` (1-based) per the MS x64 calling convention.

        Argument 1 is ``This`` for protocol methods.
        """
        if index <= 4:
            value = uc.reg_read(self._ARG_REGS[index - 1])
        else:
            rsp = uc.reg_read(UC_X86_REG_RSP)
            value = self.read_u64(rsp + 0x28 + (index - 5) * 8)
        if signed and value >> 63:
            value -= 1 << 64
        return value

    # ============================================================== console
    def h_output_string(self, uc):
        text = self.get_utf16(self._arg(uc, 2))
        self.output.append(text)
        self._draw(text)
        return C.EFI_SUCCESS

    def _draw(self, text):
        """Write ``text`` into the console grid at the cursor.

        The control characters a text console actually acts on are handled;
        everything else is placed as-is. A character off the edge is dropped
        rather than wrapping, because wrapping is a per-mode policy the spec
        leaves to the firmware and guessing it here would make ``screen`` lie
        about a layout the guest did not intend.
        """
        for ch in text:
            if ch == "\r":
                self.cursor_col = 0
                continue
            if ch == "\n":
                self.cursor_row += 1
                if self.cursor_row >= self.rows:
                    self._scroll()
                continue
            if ch == "\b":
                if self.cursor_col > 0:
                    self.cursor_col -= 1
                continue
            if self.cursor_col < self.columns and self.cursor_row < self.rows:
                self.console[self.cursor_row][self.cursor_col] = ch
            self.cursor_col += 1

    def _scroll(self):
        """Scroll up one line, as a terminal does when the cursor leaves the last row."""
        self.console.pop(0)
        self.console.append([" "] * self.columns)
        self.cursor_row = self.rows - 1

    def h_conout_clear(self, uc):
        self.console = [[" "] * self.columns for _ in range(self.rows)]
        self.cursor_col = 0
        self.cursor_row = 0
        return C.EFI_SUCCESS

    def h_conout_set_cursor(self, uc):
        col = self._arg(uc, 2)
        row = self._arg(uc, 3)
        # A position outside the screen is a caller bug, and the spec says so:
        # return EFI_UNSUPPORTED rather than clamping, so it is visible.
        if col >= self.columns or row >= self.rows:
            return C.EFI_UNSUPPORTED
        self.cursor_col = int(col)
        self.cursor_row = int(row)
        return C.EFI_SUCCESS

    def h_conout_set_mode(self, uc):
        mode = self._arg(uc, 2)
        if mode > 1:
            return C.EFI_UNSUPPORTED
        # Keep the Mode struct in step: a guest that calls SetMode and then
        # reads ConOut->Mode->Mode must see what it just asked for.
        self.write_u32(self.conout_mode + 0x04, int(mode))
        self.cursor_col = 0
        self.cursor_row = 0
        return C.EFI_SUCCESS

    def h_conout_query_mode(self, uc):
        mode = self._arg(uc, 2)
        cols_p = self._arg(uc, 3)
        rows_p = self._arg(uc, 4)
        # Modes 0 and 1 both exist on a real text console and both are 80x25:
        # 0 is the dumb terminal and 1 is the same geometry with the firmware
        # driving the cursor. Reporting only body 0 made QueryMode(1) fail,
        # which is exactly what ConOut->Mode->Mode returns -- so a guest that
        # asks about the current mode got EFI_UNSUPPORTED for it.
        if mode > 1:
            return C.EFI_UNSUPPORTED
        if cols_p:
            self.write_u64(cols_p, self.columns)
        if rows_p:
            self.write_u64(rows_p, self.rows)
        return C.EFI_SUCCESS

    def h_read_key(self, uc):
        if not self.keys:
            return C.EFI_NOT_READY
        status, char, scan = self.keys.pop(0)
        if C.is_error(status):
            return status
        key_addr = self._arg(uc, 2)
        self.write_u16(key_addr + 0x00, scan)
        self.write_u16(key_addr + 0x02, char)
        return C.EFI_SUCCESS

    # ============================================================== boot services
    def h_allocate_pool(self, uc):
        pool_type = self._arg(uc, 1)
        size = self._arg(uc, 2)
        out = self._arg(uc, 3)
        addr = self.alloc(max(size, 8))
        self.write_u64(out, addr)
        self.note("AllocatePool(type=%d, size=0x%x) -> 0x%x" % (pool_type, size, addr))
        return C.EFI_SUCCESS

    def h_allocate_pages(self, uc):
        """AllocatePages(Type, MemoryType, Pages, Memory*).

        ``Type`` is not decoration. AllocateAddress means "give me this exact
        address or fail", and AllocateMaxAddress means "at or below the address
        I passed in". Ignoring both and always bump-allocating is the failure
        mode that matters, because the caller cannot tell: it asked for a fixed
        address, got a success status, and the pointer it supplies later points
        somewhere its bootloader has already written.
        """
        alloc_type = self._arg(uc, 1)
        mem_type = self._arg(uc, 2)
        pages = max(self._arg(uc, 3), 1)
        out = self._arg(uc, 4)
        size = pages * 0x1000

        if alloc_type == C.AllocateAddress:
            wanted = self.read_u64(out)
            if wanted == 0 or wanted % 0x1000:
                return C.EFI_INVALID_PARAMETER
            if self._mapped(wanted, size):
                return C.EFI_NOT_FOUND      # already handed out
            self._map_fixed(wanted, size, mem_type)
            addr = wanted
            self._fixed_allocs[wanted] = size
        elif alloc_type == C.AllocateMaxAddress:
            limit = self.read_u64(out)
            addr = self._alloc_below(limit, size, mem_type)
            if addr is None:
                return C.EFI_OUT_OF_RESOURCES
        elif alloc_type == C.AllocateAnyPages:
            addr = self.alloc_pages(size)
        else:
            return C.EFI_INVALID_PARAMETER

        self.write_u64(out, addr)
        self.note("AllocatePages(type=%d, mem_type=%d, pages=%d) -> 0x%x"
                  % (alloc_type, mem_type, pages, addr))
        return C.EFI_SUCCESS

    def _mapped(self, address, size):
        """True when ``[address, address+size)`` overlaps any mapped region.

        Overlap, not containment. Unicorn refuses to map a range that touches
        an existing one even partly, so a containment test answers "free" about
        a range whose first page is already in use -- and then ``mem_map``
        raises out of an allocation the guest was told would succeed.
        """
        end = address + size
        for begin, high, _prot in self.uc.mem_regions():
            if address <= high and begin <= end:
                return True
        return False

    def _map_fixed(self, address, size, mem_type):
        """Map pages a guest asked for by address, and tell the map about it.

        Unicorn refuses to map over an existing region, and a guest is allowed
        to ask for an address that partly overlaps one. The whole range must be
        clear before this is called -- ``_mapped`` is the check -- but the
        page-rounding at the edges can still produce a partial overlap, so a
        failure here is reported rather than crashing the constructor.
        """
        try:
            self.uc.mem_map(address, size)
        except Exception as exc:                       # noqa: BLE001
            raise RuntimeError(
                "cannot map 0x%x bytes at 0x%x: the range overlaps an existing "
                "region (%s)" % (size, address, exc)) from exc
        self._allocated_regions.append((mem_type, address, size // 0x1000))

    def _alloc_below(self, limit, size, mem_type):
        """Find free space at or below ``limit``.

        Searched downward from the limit rather than upward from the fake heap,
        because the caller asked for an address *under* a ceiling and typically
        passes something far below where the heap happens to be. Walking up
        from the heap would answer a request for "below 0x40200000" with an
        address the caller never agreed to.
        """
        floor = 0x10000
        candidate = (limit - size) & ~0xFFF
        while candidate >= floor:
            if not self._mapped(candidate, size):
                self._map_fixed(candidate, size, mem_type)
                return candidate
            candidate -= 0x1000
        return None

    def h_get_memory_map(self, uc):
        """GetMemoryMap: describe the regions this emulator really maps.

        This used to answer with a single descriptor claiming that everything
        from 0 to 4 GiB is conventional memory. That is a lie a guest acts on:
        it takes the map at face value, puts its pool and page allocations
        anywhere in that range, and then faults on the first write to an
        address this process never mapped. A bootloader does exactly this, so
        the map has to describe reality.

        What reality is: a handful of fixed regions, listed in
        ``_memory_regions``. Everything else is EfiReservedMemoryType with the
        "no access" attribute, which is what the specification reserves that
        type for.
        """
        size_p = self._arg(uc, 1)
        map_p = self._arg(uc, 2)
        key_p = self._arg(uc, 3)
        desc_size_p = self._arg(uc, 4)
        desc_ver_p = self._arg(uc, 5)

        descriptors = self._memory_descriptors()
        desc_size = _DESCRIPTOR_SIZE
        needed = (len(descriptors) + 1) * desc_size
        if self.read_u64(size_p) < needed:
            self.write_u64(size_p, needed)
            return C.EFI_BUFFER_TOO_SMALL

        offset = 0
        for kind, start, pages, attributes in descriptors:
            self.write_u32(map_p + offset + 0x00, kind)
            self.write_u32(map_p + offset + 0x04, 0)
            self.write_u64(map_p + offset + 0x08, start)
            self.write_u64(map_p + offset + 0x10, 0)        # VirtualStart
            self.write_u64(map_p + offset + 0x18, pages)
            self.write_u64(map_p + offset + 0x20, attributes)
            offset += desc_size

        # The last entry is always EfiMaxMemoryType, all zeroes.
        self.write_u32(map_p + offset + 0x00, C.EfiMaxMemoryType)
        for rest in range(4, desc_size):
            self.write_u8(map_p + offset + rest, 0)

        self.write_u64(size_p, needed)
        self.write_u64(key_p, self.map_key)
        self.write_u64(desc_size_p, desc_size)
        self.write_u32(desc_ver_p, 1)
        return C.EFI_SUCCESS

    def _memory_descriptors(self):
        """The memory map, derived from the regions Unicorn actually maps.

        Derived, not declared: if a future change moves the heap or grows the
        shim page, the map follows automatically instead of drifting the way
        the old single-descriptor answer did.
        """
        region_types = {
            self.layout.img_base: C.EfiLoaderCode,
            self.layout.stack_base: C.EfiBootServicesData,
            self.layout.heap_base: C.EfiBootServicesData,
            self.layout.shim_base: C.EfiBootServicesCode,
            self.layout.data_base: C.EfiBootServicesData,
        }
        out = []
        for begin, end, _prot in sorted(self.uc.mem_regions()):
            kind = region_types.get(begin, C.EfiBootServicesData)
            pages = (end - begin + 1) // 0x1000
            out.append((kind, begin, pages,
                        C.EFI_MEMORY_WB | C.EFI_MEMORY_UC))
        for kind, begin, pages in self._allocated_regions:
            out.append((kind, begin, pages, C.EFI_MEMORY_WB))
        return out

    def h_create_event(self, uc):
        out = self._arg(uc, 5)
        event = self.alloc(0x20)
        self.write_u64(out, event)
        return C.EFI_SUCCESS

    def h_create_event_ex(self, uc):
        """CreateEventEx(Type, NotifyTpl, NotifyFn, NotifyCtx, EventGroup, Event*).

        Six arguments, so the out pointer is the first stack argument at
        ``[rsp+0x28]``. Getting the arity wrong here writes the event pointer
        into the caller's EventGroup and leaves its own out pointer untouched;
        a guest notices only when it later waits on uninitialised memory.
        """
        out = self._arg(uc, 6)
        event = self.alloc(0x20)
        if out:
            self.write_u64(out, event)
        self.note("CreateEventEx -> event 0x%x" % event)
        return C.EFI_SUCCESS

    def h_check_event(self, uc):
        out = self._arg(uc, 2)
        if out:
            self.write_u64(out, 0x8000000000000000)   # NOT_SIGNALED
        return C.EFI_SUCCESS

    def h_wait_for_event(self, uc):
        index_p = self._arg(uc, 4)
        if index_p:
            self.write_u64(index_p, 0)
        return C.EFI_SUCCESS

    def h_set_watchdog_timer(self, uc):
        timeout = self._arg(uc, 1)
        code = self._arg(uc, 2)
        self.note("SetWatchdogTimer(timeout=%d, code=0x%x)" % (timeout, code))
        return C.EFI_SUCCESS

    def h_copy_mem(self, uc):
        dest = self._arg(uc, 1)
        src = self._arg(uc, 2)
        size = self._arg(uc, 3)
        self.write(dest, self.read(src, size))
        return C.EFI_SUCCESS

    def h_set_mem(self, uc):
        dest = self._arg(uc, 1)
        size = self._arg(uc, 2)
        value = self._arg(uc, 3)
        self.write(dest, bytes([value & 0xFF]) * size)
        return C.EFI_SUCCESS

    # ============================================================== protocols
    def _guid_at(self, addr):
        return self.read(addr, 16) if addr else b""

    def _interface_for(self, handle, guid):
        kind, obj = self.handles.get(handle, (None, None))
        if kind == "volume":
            if guid == C.GUID_SIMPLE_FILE_SYSTEM:
                return self.volume_iface[obj.label]
            if guid == C.GUID_DEVICE_PATH:
                return self.volume_devpath[obj.label]
        elif kind == "app":
            if guid == C.GUID_LOADED_IMAGE:
                return self.loaded_image
            if guid == C.GUID_DEVICE_PATH:
                return self.volume_devpath[self.volumes[0].label]
            if guid == C.GUID_GRAPHICS_OUTPUT:
                return self.gop_protocol
            if guid == C.GUID_SIMPLE_NETWORK:
                return self.snp_protocol
            if guid in self.extra_protocols:
                return self.extra_protocols[guid]
        elif kind == "custom":
            installed_guid, iface = obj
            if guid == installed_guid:
                return iface
        return None

    def h_handle_protocol(self, uc):
        handle = self._arg(uc, 1)
        guid = self._guid_at(self._arg(uc, 2))
        out = self._arg(uc, 3)
        iface = self._interface_for(handle, guid)
        if iface is None:
            self.note("HandleProtocol: handle 0x%x has no %s"
                      % (handle, _guid_name(guid)))
            return C.EFI_NOT_FOUND
        self.write_u64(out, iface)
        return C.EFI_SUCCESS

    def h_open_protocol(self, uc):
        handle = self._arg(uc, 1)
        guid = self._guid_at(self._arg(uc, 2))
        out = self._arg(uc, 3)
        agent = self._arg(uc, 4)
        controller = self._arg(uc, 5)
        attributes = self._arg(uc, 6)
        iface = self._interface_for(handle, guid)
        if iface is None:
            return C.EFI_NOT_FOUND
        if out:
            self.write_u64(out, iface)
        self.note("OpenProtocol(%s, agent=0x%x, ctrl=0x%x, attr=0x%x)"
                  % (_guid_name(guid), agent, controller, attributes))
        return C.EFI_SUCCESS

    def h_locate_protocol(self, uc):
        guid = self._guid_at(self._arg(uc, 1))
        out = self._arg(uc, 3)
        for handle in [self.app_handle] + self.volume_handles:
            iface = self._interface_for(handle, guid)
            if iface is not None:
                self.write_u64(out, iface)
                return C.EFI_SUCCESS
        return C.EFI_NOT_FOUND

    def h_protocols_per_handle(self, uc):
        handle = self._arg(uc, 1)
        buf_p = self._arg(uc, 2)
        count_p = self._arg(uc, 3)

        guids = []
        if handle == self.app_handle:
            guids = [C.GUID_LOADED_IMAGE, C.GUID_DEVICE_PATH,
                     C.GUID_GRAPHICS_OUTPUT, C.GUID_SIMPLE_NETWORK]
        elif handle in self.volume_by_handle:
            guids = [C.GUID_SIMPLE_FILE_SYSTEM, C.GUID_DEVICE_PATH]
        if not guids:
            return C.EFI_NOT_FOUND

        buf = self.alloc(16 * len(guids))
        for i, guid in enumerate(guids):
            self.write(buf + i * 16, guid)
        self.write_u64(buf_p, buf)
        self.write_u64(count_p, len(guids))
        return C.EFI_SUCCESS

    def h_install_protocol(self, uc):
        handle_p = self._arg(uc, 1)
        guid = self._guid_at(self._arg(uc, 2))
        iface = self._arg(uc, 4)
        if not handle_p:
            return C.EFI_INVALID_PARAMETER
        if self.read_u64(handle_p) == 0:
            self.write_u64(handle_p, self._new_handle((guid, iface), "custom"))
        self.note("InstallProtocolInterface(%s, iface=0x%x)"
                  % (_guid_name(guid), iface))
        return C.EFI_SUCCESS

    def _locate(self, search_type, guid, count_out, buffer_out, want_array):
        if search_type == C.BY_PROTOCOL:
            matches = [h for h in sorted(self.handles)
                       if self._interface_for(h, guid) is not None]
        elif search_type == C.ALL_HANDLES:
            matches = sorted(self.handles)
        else:
            matches = []

        if not matches:
            self.note("Locate: nothing exposes %s" % _guid_name(guid))
            return C.EFI_NOT_FOUND

        if want_array:
            buf = self.alloc(8 * len(matches))
            for i, handle in enumerate(matches):
                self.write_u64(buf + i * 8, handle)
            self.write_u64(buffer_out, buf)
        else:
            self.write_u64(buffer_out, matches[0])
        self.write_u64(count_out, len(matches))
        return C.EFI_SUCCESS

    def h_locate_handle_buffer(self, uc):
        return self._locate(self._arg(uc, 1), self._guid_at(self._arg(uc, 2)),
                            self._arg(uc, 4), self._arg(uc, 5), True)

    def h_locate_handle(self, uc):
        return self._locate(self._arg(uc, 1), self._guid_at(self._arg(uc, 2)),
                            self._arg(uc, 4), self._arg(uc, 5), False)

    # ============================================================== filesystem
    def h_open_volume(self, uc):
        iface = self._arg(uc, 1)
        out = self._arg(uc, 2)
        label = None
        for name, ptr in self.volume_iface.items():
            if ptr == iface:
                label = name
                break
        if label is None:
            return C.EFI_INVALID_PARAMETER
        volume = next(v for v in self.volumes if v.label == label)
        instance = self._make_file_instance(FileHandle(volume, None, "", 0, "root"))
        self.write_u64(out, instance)
        return C.EFI_SUCCESS

    def _build_file_protocol_table(self):
        shim = self._shim
        self.file_protocol_table = self._table(
            {
                0x08: shim("File.Open", self.h_file_open),
                0x10: shim("File.Close", self.h_file_close),
                0x18: shim("File.Delete", self.h_file_delete),
                0x20: shim("File.Read", self.h_file_read),
                0x28: shim("File.Write", self.h_file_write),
                0x30: shim("File.GetPosition", self.h_file_get_position),
                0x38: shim("File.SetPosition", self.h_file_set_position),
                0x40: shim("File.GetInfo", self.h_file_get_info),
                0x48: shim("File.SetInfo", self.h_file_set_info),
                0x50: shim("File.Flush", lambda uc: C.EFI_SUCCESS),
            },
            size=0x60,
            consts={0x00: C.EFI_FILE_PROTOCOL_REVISION},
        )

    def _make_file_instance(self, handle):
        if not hasattr(self, "file_protocol_table"):
            self._build_file_protocol_table()
        instance = self.alloc(0x60)
        self.write(instance, self.read(self.file_protocol_table, 0x60))
        self.file_instances[instance] = handle
        handle.instance = instance
        return instance

    def _this_file(self, uc):
        return self.file_instances.get(self._arg(uc, 1))

    def h_file_open(self, uc):
        this = self._arg(uc, 1)
        out = self._arg(uc, 2)
        name_p = self._arg(uc, 3)
        mode = self._arg(uc, 4)
        attributes = self._arg(uc, 5)
        parent = self.file_instances.get(this)
        if parent is None:
            return C.EFI_INVALID_PARAMETER

        path = self.get_utf16(name_p)
        self.note("Open(%r, mode=0x%x, attr=0x%x)" % (path, mode, attributes))

        volume = parent.volume
        node = volume.get(path)
        if node is None:
            if not (mode & C.EFI_FILE_MODE_CREATE):
                return C.EFI_NOT_FOUND
            if volume.read_only:
                return C.EFI_WRITE_PROTECTED
            node = volume.mkfile(path)

        handle = FileHandle(volume, node, volume.norm(path), mode)
        self.write_u64(out, self._make_file_instance(handle))
        return C.EFI_SUCCESS

    def h_file_close(self, uc):
        this = self._arg(uc, 1)
        handle = self.file_instances.pop(this, None)
        if handle is None:
            return C.EFI_INVALID_PARAMETER
        handle.closed = True
        return C.EFI_SUCCESS

    def h_file_delete(self, uc):
        handle = self._this_file(uc)
        if handle is None:
            return C.EFI_INVALID_PARAMETER
        if handle.node is None:
            return C.EFI_WRITE_PROTECTED
        if handle.volume.read_only:
            return C.EFI_WRITE_PROTECTED
        handle.node.deleted = True
        self.note("Delete(%r)" % handle.key)
        return C.EFI_SUCCESS

    def h_file_read(self, uc):
        handle = self._this_file(uc)
        size_p = self._arg(uc, 2)
        buf = self._arg(uc, 3)
        if handle is None:
            return C.EFI_INVALID_PARAMETER

        wanted = self.read_u64(size_p)
        data = bytes(handle.node.content) if handle.node else b""
        chunk = data[handle.pos:handle.pos + wanted]
        if chunk:
            self.write(buf, chunk)
        handle.pos += len(chunk)
        self.write_u64(size_p, len(chunk))
        return C.EFI_SUCCESS

    def h_file_write(self, uc):
        handle = self._this_file(uc)
        size_p = self._arg(uc, 2)
        buf = self._arg(uc, 3)
        if handle is None:
            return C.EFI_INVALID_PARAMETER
        if handle.volume.read_only:
            return C.EFI_WRITE_PROTECTED
        if handle.node is None:
            return C.EFI_DEVICE_ERROR

        size = self.read_u64(size_p)
        chunk = self.read(buf, size)
        handle.node.content += chunk
        handle.node.size = len(handle.node.content)
        handle.pos = len(handle.node.content)
        handle.volume.writes += 1
        self.write_u64(size_p, size)
        return C.EFI_SUCCESS

    def h_file_get_position(self, uc):
        handle = self._this_file(uc)
        if handle is None:
            return C.EFI_INVALID_PARAMETER
        self.write_u64(self._arg(uc, 2), handle.pos)
        return C.EFI_SUCCESS

    def h_file_set_position(self, uc):
        handle = self._this_file(uc)
        if handle is None:
            return C.EFI_INVALID_PARAMETER
        handle.pos = self._arg(uc, 2)
        return C.EFI_SUCCESS

    def h_file_get_info(self, uc):
        handle = self._this_file(uc)
        guid = self._guid_at(self._arg(uc, 2))
        size_p = self._arg(uc, 3)
        buf = self._arg(uc, 4)
        if handle is None:
            return C.EFI_INVALID_PARAMETER
        if guid != C.GUID_FILE_INFO:
            return C.EFI_UNSUPPORTED

        node = handle.node
        if node is None:
            name, size, attrs = "", 0, C.EFI_FILE_DIRECTORY
        else:
            name, size, attrs = node.name, node.size, node.attributes
        name_raw = name.encode("utf-16-le") + b"\x00\x00"
        needed = FILE_INFO_FIXED + len(name_raw)

        if self.read_u64(size_p) < needed:
            self.write_u64(size_p, needed)
            return C.EFI_BUFFER_TOO_SMALL

        self.write_u64(buf + 0x00, needed)         # Size of this structure
        self.write_u64(buf + 0x08, size)           # FileSize
        self.write_u64(buf + 0x10, size)           # PhysicalSize
        self.write(buf + 0x18, b"\x00" * 48)       # Create/Access/Modify times
        self.write_u64(buf + 0x48, attrs)          # Attribute
        self.write(buf + FILE_INFO_FIXED, name_raw)

        self.write_u64(size_p, needed)
        return C.EFI_SUCCESS

    def h_file_set_info(self, uc):
        handle = self._this_file(uc)
        guid = self._guid_at(self._arg(uc, 2))
        size = self._arg(uc, 3)
        buf = self._arg(uc, 4)
        if handle is None:
            return C.EFI_INVALID_PARAMETER
        if handle.volume.read_only:
            return C.EFI_WRITE_PROTECTED
        if guid != C.GUID_FILE_INFO:
            return C.EFI_UNSUPPORTED
        if size < FILE_INFO_FIXED:
            return C.EFI_BAD_BUFFER_SIZE

        new_file_size = self.read_u64(buf + 0x08)
        new_attrs = self.read_u64(buf + 0x48)
        new_name = self.get_utf16(buf + FILE_INFO_FIXED)

        node = handle.node
        if node is None:
            return C.EFI_ACCESS_DENIED

        if new_name and new_name != node.name:
            self.note("SetInfo rename %r -> %r" % (node.name, new_name))
            node = handle.volume.rename(handle.key, new_name)
            handle.key = handle.volume.norm(new_name)

        if new_file_size != node.size:
            self.note("SetInfo resize %d -> %d" % (node.size, new_file_size))
            content = bytes(node.content)
            if new_file_size > len(content):
                content += b"\x00" * (new_file_size - len(content))
            else:
                content = content[:new_file_size]
            node.content = bytearray(content)
            node.size = new_file_size

        if new_attrs:
            node.attr = new_attrs
        return C.EFI_SUCCESS

    # ============================================================== runtime services
    def _var_key(self, uc, name_index, guid_index):
        """Read (Name, VendorGuid) arguments into a storage key."""
        name_p = self._arg(uc, name_index)
        guid_p = self._arg(uc, guid_index)
        name = self.get_utf16(name_p)
        guid = self.read(guid_p, 16)
        return (guid, name), name_p, guid_p

    def h_rt_get_variable(self, uc):
        key, name_p, guid_p = self._var_key(uc, 1, 2)
        attrs_p = self._arg(uc, 3)
        size_p = self._arg(uc, 4)
        data_p = self._arg(uc, 5)

        guid, name = key
        entry = self.variables.get(key)
        self.note("GetVariable(%r, guid=%s) -> %s"
                  % (name, C.guid_str(guid),
                     "missing" if entry is None else "%d B" % len(entry[1])))

        # A variable only exists if it is not boot-services-only while we are
        # already past ExitBootServices. Before that point everything is
        # readable, which is where a bootloader actually reads.
        if entry is None or (not self.boot_services_live and not
                             (entry[0] & C.EFI_VARIABLE_RUNTIME_ACCESS)):
            return C.EFI_NOT_FOUND

        attrs, data = entry
        self.variable_reads += 1

        if size_p == 0:
            return C.EFI_INVALID_PARAMETER

        available = self.read_u64(size_p)
        needed = len(data)

        # Data == NULL is the "how big is it?" probe. Spec 8.2.1: it is only
        # valid while DataSize is too small -- then the call reports
        # EFI_BUFFER_TOO_SMALL and writes the required size. If DataSize is
        # already big enough and Data is still NULL, that is a caller bug and
        # the answer is EFI_INVALID_PARAMETER, not the data.
        if data_p == 0:
            self.write_u64(size_p, needed)
            if attrs_p:
                self.write_u32(attrs_p, attrs)
            if available < needed:
                return C.EFI_BUFFER_TOO_SMALL
            return C.EFI_INVALID_PARAMETER

        if available < needed:
            # Report the required size so a retry can allocate correctly, and
            # write nothing: a partial write here is how drivers read garbage.
            self.write_u64(size_p, needed)
            self.note("GetVariable(%r): buffer %d < needed %d"
                      % (name, available, needed))
            return C.EFI_BUFFER_TOO_SMALL

        self.write(data_p, data)
        self.write_u64(size_p, needed)
        if attrs_p:
            self.write_u32(attrs_p, attrs)
        return C.EFI_SUCCESS

    def h_rt_set_variable(self, uc):
        key, name_p, guid_p = self._var_key(uc, 1, 2)
        attrs = self._arg(uc, 3) & 0xFFFFFFFF
        size = self._arg(uc, 4)
        data_p = self._arg(uc, 5)

        guid, name = key

        if not name:
            return C.EFI_INVALID_PARAMETER

        # Deleting: DataSize 0 without APPEND_WRITE. Spec 8.2.3.
        if size == 0 and not (attrs & C.EFI_VARIABLE_APPEND_WRITE):
            existed = self.variables.pop(key, None) is not None
            self.variable_writes += 1
            self.note("SetVariable(%r) deleted=%s" % (name, existed))
            return C.EFI_SUCCESS

        if data_p == 0:
            return C.EFI_INVALID_PARAMETER

        # Runtime access requires bootservice access too; a variable with
        # runtime-only access is unreadable at boot and the spec rejects it.
        if ((attrs & C.EFI_VARIABLE_RUNTIME_ACCESS)
                and not (attrs & C.EFI_VARIABLE_BOOTSERVICE_ACCESS)):
            self.note("SetVariable(%r): runtime without bootservice access"
                      % name)
            return C.EFI_INVALID_PARAMETER

        payload = self.read(data_p, size)

        if attrs & C.EFI_VARIABLE_APPEND_WRITE:
            old = self.variables.get(key)
            if old is not None:
                payload = old[1] + payload
                attrs = old[0]

        self.variables[key] = (attrs, payload)
        self.variable_writes += 1
        self.note("SetVariable(%r, %d B, attrs=0x%x)"
                  % (name, len(payload), attrs))
        return C.EFI_SUCCESS

    def h_rt_get_next_variable_name(self, uc):
        size_p = self._arg(uc, 1)
        name_p = self._arg(uc, 2)
        guid_p = self._arg(uc, 3)

        available = self.read_u64(size_p)
        current = self.get_utf16(name_p)
        current_guid = self.read(guid_p, 16)

        keys = sorted(self.variables, key=lambda k: (k[1], k[0]))
        if not current:
            nxt = keys[0] if keys else None
        else:
            # Find the entry the caller is on, then step past it. Matching on
            # both name and guid, because one name can exist in two namespaces.
            idx = None
            for i, k in enumerate(keys):
                if k[1] == current and k[0] == current_guid:
                    idx = i
                    break
            if idx is None:
                # The caller's variable was deleted mid-enumeration.
                self.write_u64(size_p, len(current.encode("utf-16-le")) + 2)
                return C.EFI_INVALID_PARAMETER
            nxt = keys[idx + 1] if idx + 1 < len(keys) else None

        if nxt is None:
            return C.EFI_NOT_FOUND

        guid, name = nxt
        raw = name.encode("utf-16-le") + b"\x00\x00"
        needed = len(raw)
        if available < needed:
            self.write_u64(size_p, needed)
            return C.EFI_BUFFER_TOO_SMALL

        self.write(name_p, raw)
        self.write(guid_p, guid)
        self.write_u64(size_p, needed)
        return C.EFI_SUCCESS

    def h_rt_query_variable_info(self, uc):
        attrs = self._arg(uc, 1) & 0xFFFFFFFF
        storage_p = self._arg(uc, 2)
        remaining_p = self._arg(uc, 3)
        max_p = self._arg(uc, 4)

        if not (attrs & C.EFI_VARIABLE_ACCESS_MASK):
            return C.EFI_INVALID_PARAMETER

        used = sum(len(v[1]) + len(k[1].encode("utf-16-le")) + 2
                   for k, v in self.variables.items())
        total = 64 * 1024
        largest = max([len(v[1]) for v in self.variables.values()] or [0])

        for p, value in ((storage_p, total), (remaining_p, max(total - used, 0)),
                         (max_p, largest)):
            if p:
                self.write_u64(p, value)
        return C.EFI_SUCCESS

    def h_rt_get_time(self, uc):
        time_p = self._arg(uc, 1)
        caps_p = self._arg(uc, 2)
        if time_p == 0:
            return C.EFI_INVALID_PARAMETER

        # Fixed, not wall-clock: a test that asserts on the clock is a test
        # that fails at midnight. 2026-01-01T00:00:00.
        # EFI_TIME layout: Year u16, Month u8, Day u8, Hour u8, Minute u8,
        # Second u8, Pad1 u8, Nanosecond u32, TimeZone i16, Daylight u8, Pad2 u8.
        self.write_u16(time_p + 0x00, 2026)
        self.write(time_p + 0x02, bytes([1, 1, 0, 0, 0]))
        self.write(time_p + 0x07, b"\x00")            # Pad1
        self.write_u32(time_p + 0x08, 0)              # Nanosecond
        self.write_u16(time_p + 0x0C, 0)              # TimeZone: unspecified
        self.write(time_p + 0x0E, b"\x00\x00")        # Daylight, Pad2
        if caps_p:
            self.write_u32(caps_p, 0x00000006)  # RESOLUTION | ACCURACY
        return C.EFI_SUCCESS

    def h_rt_set_virtual_address_map(self, uc):
        size = self._arg(uc, 1)
        self.virtual_mode = True
        self.note("SetVirtualAddressMap(%d B)" % size)
        return C.EFI_SUCCESS

    def h_rt_convert_pointer(self, uc):
        addr_p = self._arg(uc, 2)
        if addr_p == 0:
            return C.EFI_INVALID_PARAMETER
        # Identity mapping: the emulator never moves memory, so the physical
        # address is already the virtual one. Leaving the value untouched is
        # the correct answer, not a shortcut.
        return C.EFI_SUCCESS

    def h_rt_reset_system(self, uc):
        reset_type = self._arg(uc, 1)
        self.exited = True
        self.exit_code = reset_type
        self.note("ResetSystem(type=%d)" % reset_type)
        uc.emu_stop()
        return C.EFI_SUCCESS

    # ============================================================== images
    def h_load_image(self, uc):
        boot_policy = self._arg(uc, 1)
        parent = self._arg(uc, 2)
        devpath_p = self._arg(uc, 3)
        source = self._arg(uc, 4)
        out = self._arg(uc, 6)

        record = {"boot_policy": boot_policy, "parent": parent,
                  "device_path": None, "source_buffer": source}
        if devpath_p:
            self.loadimage_devpath = self.read(devpath_p, 0x100)
            record["device_path"] = self.loadimage_devpath
            self.note("LoadImage(%r)" % devpath.filepath_of(self.loadimage_devpath))
        else:
            self.note("LoadImage(boot_policy=%d, source_buffer=0x%x)"
                      % (boot_policy, source))
        self.loadimage_calls.append(record)

        if C.is_error(self.load_status):
            return self.load_status

        handle = self._new_handle(None, kind="loaded")
        record["image_handle"] = handle
        if out:
            self.write_u64(out, handle)
        return self.load_status

    def h_start_image(self, uc):
        handle = self._arg(uc, 1)
        exit_size_p = self._arg(uc, 2)
        exit_data_p = self._arg(uc, 3)
        self.startimage_called = True
        self.startimage_handle = handle
        if C.is_error(self.start_status):
            return self.start_status
        if exit_size_p:
            self.write_u64(exit_size_p, 0)
        if exit_data_p:
            self.write_u64(exit_data_p, 0)
        return C.EFI_SUCCESS

    def h_exit(self, uc):
        # BS.Exit(ImageHandle, ExitStatus, ExitDataSize, ExitData). The status
        # is argument 2; argument 1 is the image handle, and reading it as the
        # exit status reported a handle number as the program's result.
        self.exit_code = self._arg(uc, 2)
        self.exited = True
        return C.EFI_SUCCESS

    def h_exit_boot_services(self, uc):
        image = self._arg(uc, 1)
        mapkey = self._arg(uc, 2)
        self.note("ExitBootServices(image=0x%x, mapkey=0x%x)" % (image, mapkey))
        # Spec 7.4: MapKey must be the value from the most recent
        # GetMemoryMap. A stale key means the map changed under the caller --
        # a real bootloader retries GetMemoryMap and tries again.
        if mapkey != self.map_key:
            self.note("ExitBootServices rejected: stale MapKey 0x%x, "
                      "GetMemoryMap returned 0x%x" % (mapkey, self.map_key))
            return C.EFI_INVALID_PARAMETER
        # ExitBootServices ends the boot-services phase, not the program: the
        # guest keeps running and is expected to use Runtime Services only.
        # Stopping the run here made everything after the transition
        # unreachable -- including the boot-services-only variable rule.
        self.boot_services_live = False
        return C.EFI_SUCCESS

    # ============================================================== graphics
    def h_gop_query_mode(self, uc):
        mode_number = self._arg(uc, 2)
        size_p = self._arg(uc, 3)
        info_p = self._arg(uc, 4)
        if mode_number >= self.gop.supported_modes:
            return C.EFI_UNSUPPORTED
        needed = 0x40
        if self.read_u64(size_p) < needed:
            self.write_u64(size_p, needed)
            return C.EFI_BUFFER_TOO_SMALL
        out = self.read_u64(info_p)
        self.write(out, self.read(self.gop_info, needed))
        self.write_u64(size_p, needed)
        return C.EFI_SUCCESS

    def h_gop_set_mode(self, uc):
        mode_number = self._arg(uc, 2)
        if mode_number >= self.gop.supported_modes:
            return C.EFI_UNSUPPORTED
        self.gop.mode = mode_number
        self.gop.mode_sets.append(mode_number)
        self.write_u32(self.gop_mode + 0x04, mode_number)
        self.note("GOP.SetMode(%d) -> %dx%d"
                  % (mode_number, self.gop.width, self.gop.height))
        return C.EFI_SUCCESS

    def h_gop_blt(self, uc):
        self.gop.blts.append(self._arg(uc, 2))
        return C.EFI_SUCCESS

    # ============================================================== network
    def h_snp_start(self, uc):
        self.snp.started = True
        return C.EFI_SUCCESS

    def h_snp_stop(self, uc):
        self.snp.started = False
        return C.EFI_SUCCESS

    def h_snp_initialize(self, uc):
        extra_rx = self._arg(uc, 2)
        extra_tx = self._arg(uc, 3)
        self.snp.initialized = True
        self.note("SNP.Initialize(rx=%d, tx=%d)" % (extra_rx, extra_tx))
        return C.EFI_SUCCESS

    def h_snp_reset(self, uc):
        self.snp.started = False
        self.snp.receive_filters = 0
        return C.EFI_SUCCESS

    def h_snp_receive_filters(self, uc):
        enable = self._arg(uc, 2)
        disable = self._arg(uc, 3)
        self.snp.receive_filters = (self.snp.receive_filters & ~disable) | enable
        self.note("SNP.ReceiveFilters(enable=0x%x, disable=0x%x)" % (enable, disable))
        return C.EFI_SUCCESS

    def h_snp_station_address(self, uc):
        reset = self._arg(uc, 2)
        addr = self._arg(uc, 3)
        if reset:
            return C.EFI_SUCCESS
        if not addr:
            return C.EFI_INVALID_PARAMETER
        self.write(addr, self.snp.mac + b"\x00" * (32 - len(self.snp.mac)))
        return C.EFI_SUCCESS

    def h_snp_statistics(self, uc):
        reset = self._arg(uc, 2)
        table = self._arg(uc, 3)
        if not reset and table:
            self.write_u64(table + 0x00, self.snp.stats["rx_ok"])
            self.write_u64(table + 0x08, self.snp.stats["tx_ok"])
            self.write_u64(table + 0x10, self.snp.stats["rx_err"])
            self.write_u64(table + 0x18, self.snp.stats["tx_err"])
        if reset:
            for key in self.snp.stats:
                self.snp.stats[key] = 0
        return C.EFI_SUCCESS

    def h_snp_mcast(self, uc):
        ipv6 = self._arg(uc, 2)
        ip = self._arg(uc, 3)
        mac_out = self._arg(uc, 4)
        if ipv6:
            return C.EFI_UNSUPPORTED
        if ip and mac_out:
            raw = self.read(ip, 4)
            self.write(mac_out, b"\x01\x00\x5e" +
                       bytes([raw[1] & 0x7F, raw[2], raw[3]]))
        return C.EFI_SUCCESS

    def h_snp_get_status(self, uc):
        interrupt_p = self._arg(uc, 2)
        txbuf_p = self._arg(uc, 3)
        if interrupt_p:
            self.write_u32(interrupt_p, 0)
        if txbuf_p:
            self.write_u32(txbuf_p, 0)
        return C.EFI_SUCCESS

    def h_snp_transmit(self, uc):
        header_size = self._arg(uc, 2)
        buffer_size = self._arg(uc, 3)
        buffer = self._arg(uc, 4)
        src = self._arg(uc, 5)
        dest = self._arg(uc, 6)
        protocol = self._arg(uc, 7)

        if not self.snp.started:
            return C.EFI_NOT_STARTED
        if buffer_size and not buffer:
            return C.EFI_INVALID_PARAMETER

        if buffer:
            self.snp.tx_frames.append(self.read(buffer + header_size, buffer_size))
        self.snp.stats["tx_ok"] += 1
        self.note("SNP.Transmit(len=%d, proto=0x%x, src=%s, dst=%s)"
                  % (buffer_size, protocol,
                     _mac(self.read(src, 6)) if src else "-",
                     _mac(self.read(dest, 6)) if dest else "-"))
        return C.EFI_SUCCESS

    def h_snp_receive(self, uc):
        header_size_p = self._arg(uc, 2)
        buffer_size_p = self._arg(uc, 3)
        buffer = self._arg(uc, 4)
        src_p = self._arg(uc, 5)
        dest_p = self._arg(uc, 6)
        protocol_p = self._arg(uc, 7)

        if not self.snp.started:
            return C.EFI_NOT_STARTED
        if not self.snp.rx_queue:
            if header_size_p:
                self.write_u64(header_size_p, 0)
            if buffer_size_p:
                self.write_u64(buffer_size_p, 0)
            return C.EFI_NOT_READY

        frame = self.snp.rx_queue.pop(0)
        capacity = self.read_u64(buffer_size_p) if buffer_size_p else len(frame)
        if len(frame) > capacity:
            self.write_u64(buffer_size_p, len(frame))
            return C.EFI_BUFFER_TOO_SMALL

        self.write(buffer, frame)
        if header_size_p:
            self.write_u64(header_size_p, 0)
        if buffer_size_p:
            self.write_u64(buffer_size_p, len(frame))
        # SrcAddr and DestAddr are out-parameters: a driver that filters on the
        # sender's MAC reads them, so leaving them unwritten hands back whatever
        # was in the caller's buffer. The frame layout is
        # dest[0:6], src[6:12], ethertype[12:14].
        if src_p and len(frame) >= 12:
            self.write(src_p, frame[6:12])
        if dest_p and len(frame) >= 6:
            self.write(dest_p, frame[0:6])
        if protocol_p:
            self.write_u16(protocol_p, 0x0800 if len(frame) > 14 else 0)
        self.snp.stats["rx_ok"] += 1
        return C.EFI_SUCCESS


# ---------------------------------------------------------------- module helpers
def _load_pe(image):
    if isinstance(image, (bytes, bytearray)):
        return PEImage(bytes(image), source="<bytes>")
    with open(image, "rb") as handle:
        return PEImage(handle.read(), source=str(image))


def _mac(raw):
    return ":".join("%02x" % b for b in raw)


_GUID_NAMES = {
    C.GUID_SIMPLE_FILE_SYSTEM: "SimpleFileSystem",
    C.GUID_DEVICE_PATH: "DevicePath",
    C.GUID_FILE_INFO: "FileInfo",
    C.GUID_LOADED_IMAGE: "LoadedImage",
    C.GUID_GRAPHICS_OUTPUT: "GraphicsOutput",
    C.GUID_SIMPLE_NETWORK: "SimpleNetwork",
    C.GUID_SIMPLE_TEXT_OUTPUT: "SimpleTextOutput",
}


def _guid_name(guid):
    return _GUID_NAMES.get(guid, guid.hex() if guid else "<null>")


def run(image, volumes=None, **kwargs):
    """One-shot convenience: build, run, return the emulator."""
    return Emulator(image, volumes=volumes, **kwargs).run()
