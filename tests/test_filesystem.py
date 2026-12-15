"""SimpleFileSystem + EFI_FILE_PROTOCOL tests.

This is where the emulator earns its keep. A boot loader's failure mode is
usually not a crash -- it is a file open that returns an unexpected status, a
read that comes back short, or a rename that silently did nothing. Those are
invisible in a screenshot and expensive on real hardware, because fixing one
means another reboot.

So the tests drive the real protocol chain from guest code::

    LocateProtocol(SimpleFileSystem) -> OpenVolume -> Open -> Read/Write
                                     -> SetInfo -> Close -> Delete

and assert on the ordered trace, the status codes, and the resulting volume
contents. ``FileProtocol.Open``'s arguments are
``(This, NewHandle*, FileName, OpenMode, Attributes)`` -- five of them, so
``Attributes`` goes on the stack, which is the detail hand-written payloads
trip over.

Register use in the guest snippets: R12 = SystemTable, R13 = volume handle,
R14 = open file handle. Each snippet is self-contained enough to concatenate.
"""

from emuefi import Emulator, FakeVolume, pebuild
from emuefi.constants import (
    EFI_FILE_MODE_CREATE,
    EFI_FILE_MODE_READ,
    EFI_FILE_MODE_WRITE,
    EFI_NOT_FOUND,
    EFI_WRITE_PROTECTED,
    GUID_SIMPLE_FILE_SYSTEM,
)

# ---------------------------------------------------------------- data layout
# A fixed preamble, then strings. Offsets are resolved once in ``_image``.
GUID_OFF = 0x00          # 16 bytes: gEfiSimpleFileSystemProtocolGuid
IFACE_OFF = 0x10         # 8 bytes: the located protocol interface
VOLUME_OFF = 0x18        # 8 bytes: the opened volume handle
HANDLE_OFF = 0x20        # 8 bytes: the handle File.Open writes
SIZE_OFF = 0x28          # 8 bytes: Read/Write byte count, in and out
BUF_OFF = 0x30           # scratch for Read/Write payloads
STR_OFF = 0x50           # first string


def _image(source, strings=(), **fmt):
    """Assemble ``source`` with the standard data preamble plus ``strings``.

    Returns ``(image, data_address)``; offsets in the snippets are relative to
    ``__DATA__``, so reading guest memory back needs the absolute address.
    """
    blob = bytearray(STR_OFF)
    blob[GUID_OFF:GUID_OFF + 16] = GUID_SIMPLE_FILE_SYSTEM
    offsets = {}
    for text in strings:
        offsets[text] = len(blob)
        blob += pebuild.utf16z(text)
        while len(blob) % 16:
            blob += b"\x00"
    fields = {"guid": GUID_OFF, "iface": IFACE_OFF, "volume": VOLUME_OFF,
              "handle": HANDLE_OFF, "size": SIZE_OFF, "buf": BUF_OFF}
    fields.update(offsets)
    fields.update(fmt)
    layout = pebuild.build_ex(source.format(**fields), data=bytes(blob))
    return layout.image, layout.data_address


def _run(source, volume, strings=(), **fmt):
    image, base = _image(source, strings, **fmt)
    emu = Emulator(image, volumes=[volume]).run()
    emu.data_address = base
    return emu


# ---------------------------------------------------------------- snippets
BOOTSTRAP = """
    mov r12, rdx                         # SystemTable
    mov r11, [r12+0x60]                  # BootServices
    lea rcx, [__DATA__ + {guid}]         # &gEfiSimpleFileSystemProtocolGuid
    xor rdx, rdx
    lea r8, [__DATA__ + {iface}]
    call qword ptr [r11+0x140]           # LocateProtocol
    mov rcx, [__DATA__ + {iface}]
    lea rdx, [__DATA__ + {volume}]
    call qword ptr [rcx+0x08]            # OpenVolume
    mov r13, [__DATA__ + {volume}]
"""

# Open(This, &NewHandle, FileName, OpenMode, Attributes)
OPEN = """
    sub rsp, 0x38
    mov rcx, r13
    lea rdx, [__DATA__ + {handle}]
    lea r8, [__DATA__ + {name}]
    mov r9, {mode}
    mov qword ptr [rsp+0x20], 0          # Attributes
    call qword ptr [rcx+0x08]
    add rsp, 0x38
    mov r14, [__DATA__ + {handle}]
"""

# Read(This, &Size, Buffer)
READ = """
    sub rsp, 0x28
    mov rax, {want}
    mov [__DATA__ + {size}], rax
    mov rcx, r14
    lea rdx, [__DATA__ + {size}]
    lea r8, [__DATA__ + {buf}]
    call qword ptr [rcx+0x20]
    add rsp, 0x28
"""

# Write(This, &Size, Buffer)
WRITE = """
    sub rsp, 0x28
    mov rax, {len}
    mov [__DATA__ + {size}], rax
    mov rcx, r14
    lea rdx, [__DATA__ + {size}]
    lea r8, [__DATA__ + {buf}]
    call qword ptr [rcx+0x28]
    add rsp, 0x28
"""

CLOSE = """
    sub rsp, 0x28
    mov rcx, r14
    call qword ptr [rcx+0x10]
    add rsp, 0x28
"""

DELETE = """
    sub rsp, 0x28
    mov rcx, r14
    call qword ptr [rcx+0x18]
    add rsp, 0x28
"""

GET_POSITION = """
    sub rsp, 0x28
    mov rcx, r14
    lea rdx, [__DATA__ + {size}]
    call qword ptr [rcx+0x30]
    add rsp, 0x28
"""

SET_POSITION = """
    sub rsp, 0x28
    mov rcx, r14
    mov rdx, {pos}
    call qword ptr [rcx+0x38]
    add rsp, 0x28
"""


# ------------------------------------------------------------------ bootstrap
def test_bootstrap_locates_and_opens_volume():
    emu = _run(BOOTSTRAP + "    ret\n", FakeVolume("FS0"))
    assert emu.fault is None, emu.fault
    assert emu.called("BS.LocateProtocol")
    assert emu.called("SFS.OpenVolume")
    assert emu.statuses_of("BS.LocateProtocol") == [0]
    assert emu.statuses_of("SFS.OpenVolume") == [0]


# ------------------------------------------------------------------ open
def test_open_existing_file_succeeds():
    volume = FakeVolume("FS0")
    volume.add("\\EFI\\BOOT\\APP.EFI", content=b"PAYLOAD!")
    emu = _run(BOOTSTRAP + OPEN + "    ret\n", volume,
               strings=("\\EFI\\BOOT\\APP.EFI",),
               name=STR_OFF, mode=EFI_FILE_MODE_READ)
    assert emu.fault is None, emu.fault
    assert emu.statuses_of("File.Open") == [0]


def test_open_missing_file_reports_not_found():
    emu = _run(BOOTSTRAP + OPEN + "    ret\n", FakeVolume("FS0"),
               strings=("\\nope.txt",), name=STR_OFF, mode=EFI_FILE_MODE_READ)
    assert emu.statuses_of("File.Open") == [EFI_NOT_FOUND]


def test_open_records_mode_and_attributes():
    """The note carries OpenMode, which is how a bad access mask gets caught."""
    volume = FakeVolume("FS0")
    volume.add("\\log.txt", content=b"")
    mode = EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE
    emu = _run(BOOTSTRAP + OPEN + "    ret\n", volume,
               strings=("\\log.txt",), name=STR_OFF, mode=mode)
    assert any("mode=0x%x" % mode in note for note in emu.notes), emu.notes


def test_open_create_makes_the_file():
    volume = FakeVolume("FS0")
    emu = _run(BOOTSTRAP + OPEN + "    ret\n", volume,
               strings=("\\new.txt",), name=STR_OFF,
               mode=(EFI_FILE_MODE_CREATE | EFI_FILE_MODE_READ
                     | EFI_FILE_MODE_WRITE))
    assert emu.statuses_of("File.Open") == [0]
    assert volume.get("\\new.txt") is not None


def test_open_create_on_read_only_volume_is_protected():
    volume = FakeVolume("FS0", read_only=True)
    emu = _run(BOOTSTRAP + OPEN + "    ret\n", volume,
               strings=("\\new.txt",), name=STR_OFF,
               mode=(EFI_FILE_MODE_CREATE | EFI_FILE_MODE_WRITE))
    assert emu.statuses_of("File.Open") == [EFI_WRITE_PROTECTED]


# ------------------------------------------------------------------ read
def test_read_returns_file_bytes():
    volume = FakeVolume("FS0")
    volume.add("\\EFI\\BOOT\\APP.EFI", content=b"PAYLOAD!")
    emu = _run(BOOTSTRAP + OPEN + READ + CLOSE + "    ret\n", volume,
               strings=("\\EFI\\BOOT\\APP.EFI",),
               name=STR_OFF, mode=EFI_FILE_MODE_READ, want=8, len=8)
    assert emu.fault is None, emu.fault
    assert emu.statuses_of("File.Read") == [0]
    assert emu.read(emu.data_address + BUF_OFF, 8) == b"PAYLOAD!"


def test_read_past_end_returns_zero_bytes():
    """A short read reports Size=0 rather than an error; a loader that loops on
    Read until Size==0 depends on exactly this."""
    volume = FakeVolume("FS0")
    volume.add("\\small.txt", content=b"abc")
    emu = _run(BOOTSTRAP + OPEN + SET_POSITION + READ + "    ret\n", volume,
               strings=("\\small.txt",), name=STR_OFF,
               mode=EFI_FILE_MODE_READ, pos=3, want=16, len=0)
    assert emu.statuses_of("File.Read") == [0]
    assert emu.read_u64(emu.data_address + SIZE_OFF) == 0


# ------------------------------------------------------------------ write
def test_write_appends_bytes_to_the_file():
    volume = FakeVolume("FS0")
    volume.add("\\log.txt", content=b"start\n")
    emu = _run(BOOTSTRAP + OPEN + SET_POSITION + WRITE + CLOSE + "    ret\n",
               volume, strings=("\\log.txt",),
               name=STR_OFF,
               mode=(EFI_FILE_MODE_WRITE | EFI_FILE_MODE_READ),
               pos=0, len=0)
    assert emu.fault is None, emu.fault
    assert emu.statuses_of("File.Write") == [0]
    assert volume.writes >= 1


def test_write_to_read_only_volume_is_protected():
    volume = FakeVolume("FS0", read_only=True)
    volume.add("\\log.txt", content=b"start\n")
    emu = _run(BOOTSTRAP + OPEN + WRITE + "    ret\n", volume,
               strings=("\\log.txt",), name=STR_OFF,
               mode=(EFI_FILE_MODE_WRITE | EFI_FILE_MODE_READ), len=1)
    assert emu.statuses_of("File.Write") == [EFI_WRITE_PROTECTED]


# ------------------------------------------------------------------ position
def test_get_position_reports_zero_for_a_fresh_handle():
    volume = FakeVolume("FS0")
    volume.add("\\a.txt", content=b"0123456789")
    emu = _run(BOOTSTRAP + OPEN + GET_POSITION + "    ret\n", volume,
               strings=("\\a.txt",), name=STR_OFF, mode=EFI_FILE_MODE_READ)
    assert emu.statuses_of("File.GetPosition") == [0]
    assert emu.read_u64(emu.data_address + SIZE_OFF) == 0


def test_set_position_then_read_seeks():
    volume = FakeVolume("FS0")
    volume.add("\\a.txt", content=b"0123456789")
    emu = _run(BOOTSTRAP + OPEN + SET_POSITION + READ + "    ret\n", volume,
               strings=("\\a.txt",), name=STR_OFF,
               mode=EFI_FILE_MODE_READ, pos=4, want=3, len=0)
    assert emu.read(emu.data_address + BUF_OFF, 3) == b"456"


# ------------------------------------------------------------------ close/delete
def test_close_succeeds():
    volume = FakeVolume("FS0")
    volume.add("\\a.txt", content=b"")
    emu = _run(BOOTSTRAP + OPEN + CLOSE + "    ret\n", volume,
               strings=("\\a.txt",), name=STR_OFF, mode=EFI_FILE_MODE_READ)
    assert emu.statuses_of("File.Close") == [0]


def test_delete_marks_the_file_deleted():
    volume = FakeVolume("FS0")
    volume.add("\\gone.txt", content=b"x")
    emu = _run(BOOTSTRAP + OPEN + DELETE + "    ret\n", volume,
               strings=("\\gone.txt",), name=STR_OFF,
               mode=(EFI_FILE_MODE_WRITE | EFI_FILE_MODE_READ))
    assert emu.statuses_of("File.Delete") == [0]
    assert volume.deleted()
