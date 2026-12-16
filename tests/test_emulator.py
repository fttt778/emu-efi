"""End-to-end tests: assemble a guest EFI app, run it, assert on what firmware saw.

These tests justify the project. Each assembles a real EFI application, runs it
under emulation, and asserts on the firmware side effects -- the ordered
protocol calls, their status codes, and the resulting volume state. That is the
evidence you want when a loader misbehaves on hardware and you need to know
which call went wrong.

Assembler dialect notes, since they bite immediately:
  * keystone follows LLVM MC: '#' and '//' comment, ';' does not.
  * __DATA__ is replaced by pebuild with the data blob's absolute address.
  * asm is flat-text; there are no labels across data, so offsets are passed in
    from Python via .format().
"""

from emuefi import Emulator, FakeVolume, pebuild
from emuefi.constants import EFI_INVALID_PARAMETER, EFI_SUCCESS, EFI_UNSUPPORTED

# OutputString's pointer sits at 0x08 in ConOut. RDX holds SystemTable at entry
# but each print overwrites it with the string address, so the tests stash
# SystemTable in R12 (callee-saved, and the shim only touches RAX) first.
PRINT = """
    sub rsp, 0x28
    mov r10, [r12+0x40]
    lea rdx, [__DATA__ + {off}]
    mov rcx, r10
    call qword ptr [r10+0x08]
    add rsp, 0x28
"""

SAVE_ST = """
    mov r12, rdx
"""

BS_EXIT = """
    mov rax, [rdx+0x60]
    mov ecx, 0x1000
    mov edx, {code}
    call qword ptr [rax+0xd8]
"""


def _strings(*texts):
    parts, offsets, offset = [], [], 0
    for text in texts:
        chunk = pebuild.utf16z(text)
        offsets.append(offset)
        parts.append(chunk)
        offset += len(chunk)
    return b"".join(parts), offsets


def run_hello(text="hello\r\n"):
    blob, offsets = _strings(text)
    image = pebuild.build(SAVE_ST + PRINT.format(off=offsets[0]) + "    ret\n",
                          data=blob)
    return Emulator(image).run()


# ------------------------------------------------------------------ console
def test_minimal_program_prints():
    emu = run_hello("hi\r\n")
    assert emu.fault is None, emu.fault
    assert emu.screen == "hi\r\n"
    assert emu.called("ConOut.OutputString")


def test_two_prints_keep_order():
    blob, offsets = _strings("first", "second")
    image = pebuild.build(
        SAVE_ST + PRINT.format(off=offsets[0]) + PRINT.format(off=offsets[1])
        + "    ret\n",
        data=blob)
    emu = Emulator(image).run()
    assert emu.fault is None, emu.fault
    assert emu.screen == "firstsecond"
    assert emu.statuses_of("ConOut.OutputString") == [0, 0]


def test_output_unicode_roundtrip():
    emu = run_hello("你好 UEFI\r\n")
    assert emu.screen == "你好 UEFI\r\n"


# ------------------------------------------------------------------ exit
def test_exit_records_status_code():
    image = pebuild.build(BS_EXIT.format(code=7) + "\n    ret\n")
    emu = Emulator(image).run()
    assert emu.fault is None, emu.fault
    assert emu.exit_code == 7
    assert emu.called("BS.Exit")


def test_exit_zero():
    image = pebuild.build(BS_EXIT.format(code=0) + "\n    ret\n")
    emu = Emulator(image).run()
    assert emu.exit_code == 0


def test_plain_ret_is_not_an_exit():
    emu = run_hello("x")
    assert emu.exit_code is None
    assert emu.return_value == 0


def test_return_value_is_what_rax_held_at_the_halt_address():
    """A `ret` from efi_main returns EFI_STATUS in RAX.

    ``exit_code`` is BS.Exit's second argument and is None when BS.Exit was
    never called. Reading the return value from it made every C program look
    like it had exited with "no status"; ``return_value`` is the RAX at halt.
    """
    emu = Emulator(pebuild.build("    mov rax, 3\n    ret\n")).run()
    assert emu.returned
    assert emu.exit_code is None
    assert emu.return_value == 3


def test_bs_exit_reads_the_status_argument_not_the_handle():
    """BS.Exit(ImageHandle, ExitStatus, ExitDataSize, ExitData): arg 2 is the
    status. Reading arg 1 reported the image handle as the program's result."""
    image = pebuild.build(BS_EXIT.format(code=7) + "\n    ret\n")
    emu = Emulator(image).run()
    assert emu.exit_code == 7, "got 0x%x" % emu.exit_code


# -------------------------------------------------------- ExitBootServices
def _exit_boot_services_guest(mapkey_asm):
    """GetMemoryMap into a real buffer, then ExitBootServices with mapkey_asm."""
    return pebuild.build("""
        sub rsp, 0x58
        mov r12, rdx
        # AllocatePool(0, 0x2000, &buf)
        mov rax, [r12+0x60]
        xor ecx, ecx
        mov edx, 0x2000
        lea r8, [rsp+0x20]
        call qword ptr [rax+0x40]
        mov rax, [r12+0x60]
        mov qword ptr [rsp+0x30], 0x2000
        mov rcx, [rsp+0x20]
        mov [rsp+0x28], rcx              # Map
        lea rcx, [rsp+0x30]              # &MapSize
        mov rdx, [rsp+0x28]
        lea r8, [rsp+0x38]               # &MapKey
        lea r9, [rsp+0x40]               # &DescSize
        lea r10, [rsp+0x48]              # &DescVersion
        mov [rsp+0x50], r10
        call qword ptr [rax+0x38]
        mov rax, [r12+0x60]
        mov rcx, 0x1000
        %s
        call qword ptr [rax+0xe8]
        add rsp, 0x58
        ret
    """ % mapkey_asm)


def test_exit_boot_services_rejects_a_stale_map_key():
    """Spec 7.4: MapKey must be the value from the most recent GetMemoryMap."""
    emu = Emulator(_exit_boot_services_guest("mov rdx, 0xDEAD")).run()
    assert emu.fault is None, emu.fault
    assert emu.statuses_of("BS.ExitBootServices")[-1] == \
        EFI_INVALID_PARAMETER
    assert emu.boot_services_live is True
    assert emu.exited is False


def test_exit_boot_services_with_the_map_key_continues_running():
    """ExitBootServices ends boot services, not the program.

    It used to set ``exited`` and stop emulation at the next hook, which made
    everything after the transition unreachable -- including the rule that
    boot-services-only variables disappear.
    """
    emu = Emulator(_exit_boot_services_guest("mov rdx, [rsp+0x38]")).run()
    assert emu.fault is None, emu.fault
    assert emu.statuses_of("BS.ExitBootServices")[-1] == EFI_SUCCESS
    assert emu.boot_services_live is False
    assert emu.exited is False
    assert emu.returned


def test_boot_services_are_refused_after_exit_boot_services():
    """A BS call after ExitBootServices answers EFI_UNSUPPORTED, visibly."""
    asm = """
        sub rsp, 0x38
        mov r12, rdx
        mov rax, [r12+0x60]
        xor ecx, ecx
        mov edx, 0x20
        lea r8, [rsp+0x20]
        call qword ptr [rax+0x40]
        add rsp, 0x38
        ret
    """
    emu = Emulator(pebuild.build(asm))
    emu.boot_services_live = False
    emu.run()
    assert emu.fault is None, emu.fault
    assert emu.statuses_of("BS.AllocatePool") == [EFI_UNSUPPORTED]
    assert any("after ExitBootServices" in note for note in emu.notes)


def test_runtime_services_still_work_after_exit_boot_services():
    asm = """
        sub rsp, 0x38
        mov r12, rdx
        mov rax, [r12+0x58]
        lea rcx, [rsp+0x20]
        xor rdx, rdx
        call qword ptr [rax+0x18]
        add rsp, 0x38
        ret
    """
    emu = Emulator(pebuild.build(asm))
    emu.boot_services_live = False
    emu.run()
    assert emu.fault is None, emu.fault
    assert emu.statuses_of("RT.GetTime") == [EFI_SUCCESS]


# ------------------------------------------------------------------ faults
def test_wild_jump_terminates():
    """A jump to an unmapped address must end the run, not spin."""
    image = pebuild.build("""
        mov rax, 0xdeadbeef
        jmp rax
    """)
    emu = Emulator(image).run()
    assert emu.fault is not None
    assert "unmapped" in emu.fault


def test_tight_loop_stops_at_timeout():
    image = pebuild.build("""
    spin:
        jmp spin
    """)
    emu = Emulator(image).run(timeout=2_000_000)
    assert emu.fault is not None, "a runaway loop must be reported as a fault"


# ------------------------------------------------------------------ observability
def test_trace_summary_groups_calls():
    emu = run_hello("x")
    assert "OutputString" in emu.trace_summary()


def test_report_includes_screen_and_fault():
    text = run_hello("abc").report()
    assert "fault" in text.lower()
    assert "abc" in text


def test_called_and_statuses_are_consistent():
    emu = run_hello("x")
    assert emu.called("ConOut.OutputString")
    assert not emu.called("BS.Exit")
    assert emu.statuses_of("BS.Exit") == []


# ------------------------------------------------------------------ volumes
def test_default_volume_exists():
    emu = run_hello("x")
    assert emu.volumes and emu.volumes[0].label == "FS0"


def test_supplied_volume_is_used():
    vol = FakeVolume("FS1")
    vol.add("\\EFI\\BOOT\\APP.EFI", content=b"MZ")
    image = pebuild.build("    ret\n")
    emu = Emulator(image, volumes=[vol]).run()
    assert emu.volumes[0] is vol
