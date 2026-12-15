# getvar.asm -- read a UEFI variable and print it, the way a bootloader does.
#
# At entry: RCX = ImageHandle, RDX = SystemTable
#
# This is the first thing a real bootloader does: read BootOrder (or Boot0000)
# out of NVRAM before deciding what to start. The path is
#
#   SystemTable->RuntimeServices      offset 0x58
#   RuntimeServices->GetVariable      offset 0x48
#
# GetVariable is a five-argument call, so argument 5 goes on the stack at
# [rsp+0x20] -- on top of the 0x20 bytes of shadow space that every call needs.
#
# The buffer is deliberately 64 bytes. If the variable is larger, GetVariable
# returns EFI_BUFFER_TOO_SMALL and writes the required size, and this program
# reports that instead of printing garbage. That is the two-call pattern real
# firmware interfaces are built around.
#
# Comment syntax: keystone follows LLVM MC, so '#' and '//' start a comment.

    sub rsp, 0x48               # 0x20 shadow + 0x28 for the 5th argument
    mov r12, rdx                # SystemTable

    # GetVariable(&name, &guid, &attrs, &size, buffer)
    mov rax, [r12+0x58]         # -> RuntimeServices
    lea rcx, [__DATA__+0]       # VariableName (UTF-16, NUL-terminated)
    lea rdx, [__DATA__+32]      # VendorGuid
    lea r8,  [__DATA__+48]      # Attributes out
    lea r9,  [__DATA__+52]      # DataSize, patched in by the driver
    lea r10, [__DATA__+128]     # Data buffer
    mov [rsp+0x20], r10         # arg 5 rides on the stack
    call qword ptr [rax+0x48]
    mov r13, rax                # keep the status

    # Print whatever came back, so a failure is readable rather than silent.
    mov rax, [r12+0x40]         # ConOut
    lea rdx, [__DATA__+64]      # "value: "
    mov rcx, rax
    call qword ptr [rax+0x08]

    test r13, r13               # high bit set means error
    js .failed

    mov rax, [r12+0x40]
    lea rdx, [__DATA__+128]     # the variable contents
    mov rcx, rax
    call qword ptr [rax+0x08]
    jmp .done

.failed:
    mov rax, [r12+0x40]
    lea rdx, [__DATA__+96]      # "<not found or too small>\r\n"
    mov rcx, rax
    call qword ptr [rax+0x08]

.done:
    add rsp, 0x48
    xor rcx, rcx                # EFI_SUCCESS
    ret
