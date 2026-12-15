"""The bug this tool exists to catch.

A program that means to print a message but calls the wrong slot in the
protocol table: 0x10 (TestString) instead of 0x08 (OutputString).

Both slots exist, both return EFI_SUCCESS, nothing crashes. The only
difference is that one of them doesn't print. On real hardware you would
discover this by rebooting, watching a black screen, and having no idea
whether the problem was your call, your string, or the firmware.

Run: python examples/wrong_slot.py
"""

import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from emuefi import Emulator, FakeVolume, pebuild

# ConOut layout: 0x00 Reset, 0x08 OutputString, 0x10 TestString, ...
# The author typed 0x10 and never noticed, because the call succeeds.
BUGGY = """
    sub rsp, 0x28
    mov rax, [rdx+0x40]
    lea rdx, [__DATA__]
    mov rcx, rax
    call qword ptr [rax+0x10]
    add rsp, 0x28
    xor rcx, rcx
    ret
"""

FIXED = BUGGY.replace("[rax+0x10]", "[rax+0x08]")

data = pebuild.utf16z("Loading kernel...\r\n")

for label, source in (("as written  [rax+0x10]", BUGGY),
                      ("corrected   [rax+0x08]", FIXED)):
    emu = Emulator(pebuild.build(source, data=data),
                   volumes=[FakeVolume("FS0")]).run()
    print("--- %s ---" % label)
    print("  screen     : %r" % emu.screen)
    print("  status     : %s" % [s for _, s in emu.trace])
    print("  calls      : %s" % [n for n, _ in emu.trace])
    print("  fault      : %s" % emu.fault)
    print()

print("Both runs report EFI_SUCCESS (0). Only the trace says which slot was")
print("called, and that is the difference between a black screen and a boot.")
