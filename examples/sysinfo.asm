# sysinfo.asm -- print firmware and console facts, read live from the firmware.
#
# At entry: RCX = ImageHandle, RDX = SystemTable  (Microsoft x64 ABI)
#
# What it prints, and where each value comes from:
#
#   firmware vendor    SystemTable->FirmwareVendor   0x18, a CHAR16*
#   firmware revision  SystemTable->FirmwareRevision 0x20, a UINT32
#   console mode       ConOut->Mode->Mode            a pointer to a struct
#   console geometry   ConOut->QueryMode             returns columns and rows
#   wall clock         RuntimeServices->GetTime      fills an EFI_TIME
#
# These are the first things a bootloader reads, and there is no easier way to
# see whether a machine reports them sanely: every number below is produced by
# the firmware at run time, with no OS underneath.
#
# Conventions this file relies on (all in docs/architecture.md)
#   SystemTable->ConOut             0x40
#   SystemTable->RuntimeServices    0x58
#   ConOut->OutputString            0x08   This, CHAR16*
#   ConOut->QueryMode               0x18   This, Mode, UINTN* cols, UINTN* rows
#   ConOut->Mode                    0x48   -> EFI_SIMPLE_TEXT_OUTPUT_MODE
#   RT->GetTime                     0x18   EFI_TIME*, caps (may be NULL)
#
# Register discipline: r12 = SystemTable for the whole program, r13 = ConOut,
# r14/r15 carry a value across a print call. Every call gets 0x20 bytes of
# shadow space, and stack arguments start at [rsp+0x20] as the ABI requires.
#
# Locals, relative to rsp after the prologue:
#   [rsp+0x30] columns
#   [rsp+0x38] rows
#   [rsp+0x40] EFI_TIME
#   [rsp+0x58] scratch for number formatting

    sub rsp, 0x78
    mov r12, rdx                # SystemTable
    mov r13, [r12+0x40]         # ConOut

    # ------------------------------------------------------------- heading
    lea rdx, [__DATA__+48]      # "UEFI system information\r\n"
    call print
    lea rdx, [__DATA__+112]     # "------------------------\r\n"
    call print

    # -------------------------------------------------------------- vendor
    lea rdx, [__DATA__+176]     # "vendor   : "
    call print
    mov rdx, [r12+0x18]         # FirmwareVendor (CHAR16*)
    test rdx, rdx
    jnz .vendor_ok
    lea rdx, [__DATA__+464]     # "<null>"
.vendor_ok:
    call print
    lea rdx, [__DATA__+208]     # "\r\n"
    call print

    # ------------------------------------------------------------ revision
    lea rdx, [__DATA__+224]     # "revision : "
    call print
    mov eax, [r12+0x20]
    mov r15d, eax
    shr eax, 16                 # major
    mov r14d, eax
    mov eax, r15d
    and eax, 0xFFFF             # minor
    mov r15d, eax
    mov eax, r14d
    call print_uint
    lea rdx, [__DATA__+256]     # "."
    call print
    mov eax, r15d
    call print_uint
    lea rdx, [__DATA__+208]
    call print

    # --------------------------------------------------------- console mode
    lea rdx, [__DATA__+272]     # "mode     : "
    call print
    mov rax, [r13+0x48]         # -> EFI_SIMPLE_TEXT_OUTPUT_MODE
    mov eax, [rax+0x04]         # Mode
    mov r14d, eax               # keep it for QueryMode
    call print_uint
    lea rdx, [__DATA__+208]
    call print

    # ------------------------------------------------------ console geometry
    lea rdx, [__DATA__+304]     # "console  : "
    call print
    mov rcx, r13                # This
    mov edx, r14d               # Mode
    lea r8, [rsp+0x30]          # &columns
    lea r9, [rsp+0x38]          # &rows
    call qword ptr [r13+0x18]   # ConOut->QueryMode
    test rax, rax
    js .geom_failed

    mov eax, [rsp+0x30]         # columns (UINTN, but 32 bits is plenty)
    call print_uint
    lea rdx, [__DATA__+336]     # " x "
    call print
    mov eax, [rsp+0x38]         # rows
    call print_uint
    lea rdx, [__DATA__+208]
    call print
    jmp .geom_done
.geom_failed:
    lea rdx, [__DATA__+480]     # "<QueryMode failed>"
    call print
    lea rdx, [__DATA__+208]
    call print
.geom_done:

    # ---------------------------------------------------------------- clock
    lea rdx, [__DATA__+352]     # "\r\nclock    : "
    call print

    mov rax, [r12+0x58]         # RuntimeServices
    lea rcx, [rsp+0x40]         # &EFI_TIME
    xor rdx, rdx                # capabilities = NULL
    call qword ptr [rax+0x18]   # RT->GetTime
    test rax, rax
    js .clock_failed

    movzx eax, word ptr [rsp+0x40]   # Year
    call print_uint
    lea rdx, [__DATA__+416]          # "-"
    call print
    movzx eax, byte ptr [rsp+0x42]   # Month
    call print_2digit
    lea rdx, [__DATA__+416]
    call print
    movzx eax, byte ptr [rsp+0x43]   # Day
    call print_2digit

    lea rdx, [__DATA__+384]          # " "
    call print
    movzx eax, byte ptr [rsp+0x44]   # Hour
    call print_2digit
    lea rdx, [__DATA__+400]          # ":"
    call print
    movzx eax, byte ptr [rsp+0x45]   # Minute
    call print_2digit
    lea rdx, [__DATA__+400]
    call print
    movzx eax, byte ptr [rsp+0x46]   # Second
    call print_2digit
    jmp .clock_done

.clock_failed:
    lea rdx, [__DATA__+528]          # "<GetTime failed>"
    call print
.clock_done:
    lea rdx, [__DATA__+208]          # "\r\n"
    call print

    lea rdx, [__DATA__+432]     # "\r\ndone.\r\n"
    call print

    add rsp, 0x78
    xor rcx, rcx                # EFI_SUCCESS
    ret

# ---------------------------------------------------------------------------
# print -- OutputString(ConOut, rdx). Clobbers the caller-saved registers that
# the firmware call may clobber; r12-r15 survive, which is why state lives there.
# ---------------------------------------------------------------------------
print:
    sub rsp, 0x28
    mov rcx, r13
    call qword ptr [r13+0x08]
    add rsp, 0x28
    ret


# ---------------------------------------------------------------------------
# print_uint -- eax = value, printed in decimal with no padding.
#
# Two passes, deliberately: produce the digits least-significant first into a
# byte buffer, then copy them backwards into a UTF-16 buffer. The earlier
# single-pass version stepped two bytes per digit but stored one, so every
# other character came out as a stray NUL -- "revision : 1-0" instead of "1.0".
#
# The UTF-16 buffer is written at [rsp+0x20] and must not overlap the byte
# buffer, so the bytes go at [rsp+0x30]. Ten digits is the most a UINT32 needs.
#
# Preserves rdi and rsi.
# ---------------------------------------------------------------------------
print_uint:
    sub rsp, 0x48
    lea r8, [rsp+0x30]          # byte buffer, least significant digit first
    mov ecx, 10                 # divisor
    xor r9d, r9d                # digit count
    test eax, eax
    jnz .pu_digits
    mov byte ptr [r8], 0x30     # "0"
    mov r9d, 1
    jmp .pu_widen
.pu_digits:
    xor edx, edx
    div ecx                     # eax = quotient, edx = remainder
    add dl, 0x30
    mov [r8], dl
    inc r8
    inc r9d
    test eax, eax
    jnz .pu_digits

.pu_widen:
    lea r8, [rsp+0x30]          # byte buffer base
    lea r8, [r8+r9-1]           # its last digit
    lea r10, [rsp+0x20]         # UTF-16 output base
    xor r11d, r11d              # output index
.pu_copy:
    movzx eax, byte ptr [r8]
    mov [r10+r11*2], ax
    dec r8
    inc r11d
    dec r9d
    jnz .pu_copy
    mov word ptr [r10+r11*2], 0

    mov rdx, r10
    call print
    add rsp, 0x48
    ret

# ---------------------------------------------------------------------------
# print_2digit -- eax = value 0..99, always two characters.
# ---------------------------------------------------------------------------
print_2digit:
    sub rsp, 0x38
    mov ecx, 10
    xor edx, edx
    div ecx                     # eax = tens, edx = ones
    add al, 0x30
    add dl, 0x30
    movzx eax, al
    movzx edx, dl
    mov word ptr [rsp+0x20], ax
    mov word ptr [rsp+0x22], dx
    mov word ptr [rsp+0x24], 0
    lea rdx, [rsp+0x20]
    call print
    add rsp, 0x38
    ret
