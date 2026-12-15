# hello.asm -- smallest possible EFI application: print one line and exit.
#
# At entry: RCX = ImageHandle, RDX = SystemTable  (Microsoft x64 ABI)
#
# SystemTable->ConOut is at offset 0x40, and OutputString is the second
# function pointer in EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL (offset 0x08).
#
# __DATA__ is a label that emuefi.pebuild appends after this code, at the first
# byte of the data blob. It must stay a label: an '.equ __DATA__, 0xNNNN' would
# assemble to a RIP-relative reference inside a memory operand and read the
# wrong address. See docs/architecture.md.
#
# Comment syntax: keystone follows LLVM MC, so '#' and '//' start a comment
# and ';' does not. That is the one place where this dialect differs from
# MASM/NASM, where ';' is the norm.

    sub rsp, 0x28               # shadow space for the call
    mov rax, rdx                # SystemTable
    mov rax, [rax+0x40]         # -> ConOut
    lea rdx, [__DATA__]         # string to print
    mov rcx, rax                # arg 1: This
    call qword ptr [rax+0x08]   # ConOut->OutputString
    add rsp, 0x28
    xor rcx, rcx                # EFI_SUCCESS
    ret
