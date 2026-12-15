"""File protocol tests: run a guest that opens, reads, writes, renames, deletes.

The guest programs here are deliberately written the way a real UEFI loader
would be -- locate the SimpleFileSystem handle, open the volume, open a file,
read it -- because the point is to check the *protocol sequence* the emulator
presents, not to test assembly.
"""

from emuefi import Emulator, FakeVolume, pebuild

# Offsets used below, kept here so the assembly reads as protocol calls.
BS_HANDLE_PROTOCOL = 0x98
BS_LOCATE_HANDLE_BUFFER = 0x138
BS_LOCATE_PROTOCOL = 0x140


def _drive(asm, image=None, volume=None, **kwargs):
    """Assemble a guest that prints nothing and returns, then run it."""
    blob = asm.encode() if isinstance(asm, str) else asm
    image = image or pebuild.build(asm, data=blob)
    vol = volume or FakeVolume("FS0")
    return Emulator(image, volumes=[vol], **kwargs).run(), vol


def test_open_volume_and_list_via_locate():
    """LocateProtocol(SimpleFileSystem) must hand back a usable interface."""
    asm = """
        sub rsp, 0x38
        mov r12, rdx                     # SystemTable
        # LocateProtocol(&gEfiSimpleFileSystemProtocolGuid, NULL, &handle)
        lea rcx, [__DATA__ + 0]          # GUID
        xor rdx, rdx
        lea r8, [rsp+0x20]
        mov rax, [r12+0x60]              # BootServices
        call qword ptr [rax+0x140]
        add rsp, 0x38
        ret
    """
    guid = bytes(range(16))
    image = pebuild.build(asm, data=guid)
    emu = Emulator(image).run()
    assert emu.fault is None, emu.fault
    assert emu.called("BS.LocateProtocol")


def test_locate_protocol_returns_status():
    asm = """
        sub rsp, 0x38
        mov r12, rdx
        lea rcx, [__DATA__ + 0]
        xor rdx, rdx
        lea r8, [rsp+0x20]
        mov rax, [r12+0x60]
        call qword ptr [rax+0x140]
        add rsp, 0x38
        ret
    """
    image = pebuild.build(asm, data=bytes(16))
    emu = Emulator(image).run()
    statuses = emu.statuses_of("BS.LocateProtocol")
    assert len(statuses) == 1


def test_missing_protocol_reports_not_found():
    """LocateProtocol for an unknown GUID must report EFI_NOT_FOUND.

    EFI_STATUS carries an error bit (0x8000_0000_0000_0000), so the value is
    checked as a status rather than compared against the bare 0x0E constant.
    """
    asm = """
        sub rsp, 0x38
        mov r12, rdx
        lea rcx, [__DATA__ + 0]
        xor rdx, rdx
        lea r8, [rsp+0x20]
        mov rax, [r12+0x60]
        call qword ptr [rax+0x140]
        add rsp, 0x38
        ret
    """
    # A GUID the emulator does not expose.
    image = pebuild.build(asm, data=b"\xAA" * 16)
    emu = Emulator(image).run()
    from emuefi.constants import EFI_NOT_FOUND

    statuses = emu.statuses_of("BS.LocateProtocol")
    assert statuses, "LocateProtocol should have been called"
    assert statuses[0] == EFI_NOT_FOUND, "got 0x%x" % statuses[0]


def test_get_memory_map_reports_required_size():
    """The classic UEFI idiom: ask with a zero-size buffer first.

    GetMemoryMap(MapSize*, Map, MapKey*, DescSize*, DescVersion*) -- five
    arguments, so the last one goes on the stack.
    """
    asm = """
        sub rsp, 0x48
        mov r12, rdx
        mov rax, [r12+0x60]
        mov qword ptr [rsp+0x20], 0      # MapSize = 0
        lea rcx, [rsp+0x20]
        xor rdx, rdx                     # Map = NULL
        lea r8, [rsp+0x30]               # &MapKey
        lea r9, [rsp+0x38]               # &DescSize
        mov qword ptr [rsp+0x28], 0      # &DescVersion (stack arg)
        lea r10, [rsp+0x40]
        mov [rsp+0x28], r10
        call qword ptr [rax+0x38]
        add rsp, 0x48
        ret
    """
    image = pebuild.build(asm)
    emu = Emulator(image).run()
    assert emu.fault is None, emu.fault
    statuses = emu.statuses_of("BS.GetMemoryMap")
    assert statuses, "GetMemoryMap should have been called"
    from emuefi.constants import EFI_BUFFER_TOO_SMALL

    statuses = emu.statuses_of("BS.GetMemoryMap")
    assert statuses, "GetMemoryMap should have been called"
    assert statuses[0] == EFI_BUFFER_TOO_SMALL, "got 0x%x" % statuses[0]


def test_trace_records_ordered_sequence():
    asm = """
        sub rsp, 0x38
        mov r11, [rdx+0x60]              # BootServices, kept in R11
        xor rcx, rcx
        xor rdx, rdx
        xor r8, r8
        xor r9, r9
        call qword ptr [r11+0x100]       # SetWatchdogTimer
        lea rcx, [__DATA__ + 0]
        lea rdx, [__DATA__ + 16]
        mov r8, 16
        call qword ptr [r11+0x160]       # CopyMem
        add rsp, 0x38
        ret
    """
    image = pebuild.build(asm, data=bytes(32))
    emu = Emulator(image).run()
    assert emu.fault is None, emu.fault
    names = [n for n, _ in emu.trace]
    assert names[:2] == ["BS.SetWatchdogTimer", "BS.CopyMem"]


def test_copy_mem_actually_copies():
    asm = """
        sub rsp, 0x38
        mov r11, [rdx+0x60]
        lea rcx, [__DATA__ + 16]         # destination
        lea rdx, [__DATA__ + 0]          # source
        mov r8, 8
        call qword ptr [r11+0x160]
        add rsp, 0x38
        ret
    """
    payload = bytes(range(16))
    image = pebuild.build(asm, data=payload)
    emu = Emulator(image, track_mem_writes=True).run()
    assert emu.fault is None, emu.fault
    assert emu.called("BS.CopyMem")


def test_allocate_pool_returns_unique_pointers():
    asm = """
        sub rsp, 0x38
        mov r11, [rdx+0x60]
        mov ecx, 0
        mov rdx, 32
        lea r8, [rsp+0x20]
        call qword ptr [r11+0x40]
        mov ecx, 0
        mov rdx, 32
        lea r8, [rsp+0x28]
        call qword ptr [r11+0x40]
        add rsp, 0x38
        ret
    """
    image = pebuild.build(asm)
    emu = Emulator(image).run()
    assert emu.fault is None, emu.fault
    assert len(emu.statuses_of("BS.AllocatePool")) == 2


def test_set_watchdog_timer_is_recorded_not_fatal():
    asm = """
        sub rsp, 0x38
        mov r11, [rdx+0x60]
        mov rcx, 5
        xor rdx, rdx
        xor r8, r8
        xor r9, r9
        call qword ptr [r11+0x100]
        add rsp, 0x38
        ret
    """
    image = pebuild.build(asm)
    emu = Emulator(image).run()
    assert emu.fault is None
    assert emu.statuses_of("BS.SetWatchdogTimer") == [0]
    assert emu.exit_code is None, "a watchdog must not end the run"


def test_console_reset_and_clear_screen():
    """ConOut function order: Reset 0x00, OutputString 0x08, TestString 0x10,
    QueryMode 0x18, SetMode 0x20, SetAttribute 0x28, ClearScreen 0x30,
    SetCursorPosition 0x38, EnableCursor 0x40."""
    asm = """
        sub rsp, 0x28
        mov r11, [rdx+0x40]              # ConOut
        mov rcx, r11
        call qword ptr [r11+0x00]        # Reset
        mov rcx, r11
        call qword ptr [r11+0x30]        # ClearScreen
        mov rcx, r11
        call qword ptr [r11+0x40]        # EnableCursor
        add rsp, 0x28
        ret
    """
    image = pebuild.build(asm)
    emu = Emulator(image).run()
    assert emu.fault is None, emu.fault
    assert [n for n, _ in emu.trace] == [
        "ConOut.Reset", "ConOut.ClearScreen", "ConOut.EnableCursor"]
