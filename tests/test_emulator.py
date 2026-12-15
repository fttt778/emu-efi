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
    mov ecx, {code}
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
