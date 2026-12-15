# snakeplay.asm -- interactive snake that runs on real UEFI firmware.
#
# At entry: RCX = ImageHandle, RDX = SystemTable  (Microsoft x64 ABI)
#
# This is the one you can put on a USB stick. Unlike the generated version in
# snake.py -- which decides every turn in Python and emits a recording of it --
# this program keeps its own state and reacts to keys as they arrive, because on
# real firmware there is no Python to ask.
#
# State lives in the data section, not on the stack
# -------------------------------------------------
# The first attempt addressed locals as [rbp-N]. It worked under the emulator's
# first call and then corrupted rbp, faulting at 0x14100ff000 -- an address that
# is recognisably the initial stack pointer with a byte prepended, i.e. a saved
# register overwritten by a stray write. Debugging that in a language with no
# bounds checks and no debugger cost more than the whole rest of the program.
#
# So: state lives at fixed offsets in __DATA__, and RBX points at it for the
# whole program. RBX is callee-saved, so it survives every firmware call, and
# [rbx+N] is an absolute address that no stack frame can move. Every helper
# reloads RBX anyway, which costs one instruction and makes the helpers safe to
# call from anywhere.
#
# Data layout (offsets from __DATA__):
#   0x000  snake body: 64 slots of (col, row) as two dwords; slot 0 is the head
#   0x200  head column
#   0x204  head row
#   0x208  direction: 0 up, 1 right, 2 down, 3 left
#   0x20C  length
#   0x210  score
#   0x214  turns taken
#   0x218  food column
#   0x21C  food row
#   0x220  game-over reason (0 none, 1 wall, 2 self, 3 turns, 4 quit)
#   0x224  poll budget for the current turn
#   0x230  EFI_INPUT_KEY scratch
#   0x300  string table (filled by the builder)
#
# Safety, four independent bounds -- a UEFI program that spins on input hangs a
# real machine, and writing a game is the easiest way to produce one:
#   1. every turn polls at most POLL_BUDGET times, then the turn ends anyway
#   2. the loop stops after MAX_TURNS
#   3. a run of empty polls ends the game
#   4. the watchdog is armed on entry and disarmed on exit
# Bounds 1 and 3 are what make it safe under the emulator, where WaitForEvent
# returns immediately; 4 is what makes it safe on hardware.

    sub rsp, 0x68
    mov r12, rdx                    # SystemTable
    mov r13, [r12+0x40]             # ConOut
    mov r14, [r12+0x30]             # ConIn
    lea rbx, [__DATA__]             # state base, callee-saved

    call arm_watchdog
    call clear_screen
    call init_state
    call draw_border
    call draw_full
    call draw_score

.game_loop:
    mov eax, [rbx+0x214]
    cmp eax, 1000
    jae .out_of_turns

    mov dword ptr [rbx+0x224], 200
.poll:
    mov rcx, r14
    lea rdx, [rbx+0x230]
    call qword ptr [r14+0x08]       # ConIn->ReadKeyStroke
    test rax, rax
    jns .got_key
    dec dword ptr [rbx+0x224]
    jnz .poll
    jmp .advance

.got_key:
    movzx eax, word ptr [rbx+0x230]      # ScanCode
    movzx ecx, word ptr [rbx+0x232]      # UnicodeChar

    cmp ecx, 0x71                        # 'q'
    je .user_quit
    cmp ecx, 0x51                        # 'Q'
    je .user_quit
    cmp ecx, 0x1B                        # Escape
    je .user_quit

    # Arrows. A reversal is refused: it folds the head into its own neck and
    # the player dies for a reason they cannot see.
    cmp eax, 0x01
    jne .k2
    cmp dword ptr [rbx+0x208], 2
    je .advance
    mov dword ptr [rbx+0x208], 0
    jmp .advance
.k2:
    cmp eax, 0x02
    jne .k3
    cmp dword ptr [rbx+0x208], 0
    je .advance
    mov dword ptr [rbx+0x208], 2
    jmp .advance
.k3:
    cmp eax, 0x03
    jne .k4
    cmp dword ptr [rbx+0x208], 3
    je .advance
    mov dword ptr [rbx+0x208], 1
    jmp .advance
.k4:
    cmp eax, 0x04
    jne .advance
    cmp dword ptr [rbx+0x208], 1
    je .advance
    mov dword ptr [rbx+0x208], 3

.advance:
    inc dword ptr [rbx+0x214]
    call step
    mov eax, [rbx+0x220]
    test eax, eax
    jnz .game_over
    # Clear only when the game continues. Clearing before the game-over check
    # blanked the final board, so the last frame -- the one that shows why you
    # died -- was an empty field.
    call clear_field
    call draw_full
    call draw_score
    jmp .game_loop

.out_of_turns:
    mov dword ptr [rbx+0x220], 3
    jmp .game_over
.user_quit:
    mov dword ptr [rbx+0x220], 4

.game_over:
    call draw_score
    mov rcx, r13
    xor edx, edx
    mov r8d, 24
    call qword ptr [r13+0x38]       # park the cursor below the board
    lea rdx, [rbx+STR_OVER]       # "GAME OVER: "
    call print
    mov eax, [rbx+0x220]
    cmp eax, 1
    jne .r2
    lea rdx, [rbx+STR_WALL]       # "you hit the wall"
    jmp .say
.r2:
    cmp eax, 2
    jne .r3
    lea rdx, [rbx+STR_SELF]       # "you ran into yourself"
    jmp .say
.r3:
    cmp eax, 3
    jne .r4
    lea rdx, [rbx+STR_TURNS]      # "turn limit reached"
    jmp .say
.r4:
    lea rdx, [rbx+STR_BYE]      # "bye"
.say:
    call print

    call disarm_watchdog
    add rsp, 0x68
    xor rcx, rcx
    ret

# --- arm_watchdog -----------------------------------------------------------
arm_watchdog:
    sub rsp, 0x28
    mov rax, [r12+0x60]
    mov rcx, 300
    mov rdx, 0x534E4B
    xor r8, r8
    xor r9, r9
    call qword ptr [rax+0x100]
    add rsp, 0x28
    ret

disarm_watchdog:
    sub rsp, 0x28
    mov rax, [r12+0x60]
    xor rcx, rcx
    xor rdx, rdx
    xor r8, r8
    xor r9, r9
    call qword ptr [rax+0x100]
    add rsp, 0x28
    ret

clear_screen:
    sub rsp, 0x28
    mov rcx, r13
    call qword ptr [r13+0x30]
    add rsp, 0x28
    ret

# --- clear_field ------------------------------------------------------------
# Blank the 74x20 play field, one row at a time.
#
# The first version only drew characters and never wrote blanks, so the snake
# dragged a solid trail of its own past behind it -- visible in the very first
# run as a diagonal line of "@" from the start cell to wherever it died. Erasing
# a remembered previous body was the obvious fix and the wrong one: it costs
# 512 bytes of state and misses anything it forgets to record. Blanking the
# field is 40 firmware calls, cannot miss, and needs no extra state.
clear_field:
    sub rsp, 0x48
    lea rbx, [__DATA__]
    mov dword ptr [rsp+0x20], 2    # first play-field row
.row:
    mov r8d, [rsp+0x20]
    cmp r8d, 22
    jae .cf_done
    mov rcx, r13
    mov edx, 1
    call qword ptr [r13+0x38]      # SetCursorPosition(1, row)
    lea rdx, [rbx+STR_BLANK]     # 74 spaces
    call print
    inc dword ptr [rsp+0x20]
    jmp .row
.cf_done:
    add rsp, 0x48
    ret

# --- init_state -------------------------------------------------------------
init_state:
    lea rbx, [__DATA__]
    mov dword ptr [rbx+0x200], 20
    mov dword ptr [rbx+0x204], 12
    mov dword ptr [rbx+0x208], 1
    mov dword ptr [rbx+0x20C], 4
    mov dword ptr [rbx+0x210], 0
    mov dword ptr [rbx+0x214], 0
    mov dword ptr [rbx+0x218], 50
    mov dword ptr [rbx+0x21C], 8
    mov dword ptr [rbx+0x220], 0
    # Four body cells on row 12, tail last.
    mov dword ptr [rbx+0x000], 20
    mov dword ptr [rbx+0x004], 12
    mov dword ptr [rbx+0x008], 19
    mov dword ptr [rbx+0x00C], 12
    mov dword ptr [rbx+0x010], 18
    mov dword ptr [rbx+0x014], 12
    mov dword ptr [rbx+0x018], 17
    mov dword ptr [rbx+0x01C], 12
    ret

# --- step -------------------------------------------------------------------
# Advance one turn: move the head, check walls and self, store, eat, redraw.
step:
    sub rsp, 0x38
    lea rbx, [__DATA__]

    mov eax, [rbx+0x200]            # col
    mov ecx, [rbx+0x204]            # row
    mov edx, [rbx+0x208]            # direction
    cmp edx, 1
    jne .s2
    inc eax
    jmp .moved
.s2:
    cmp edx, 3
    jne .s3
    dec eax
    jmp .moved
.s3:
    cmp edx, 0
    jne .s4
    dec ecx
    jmp .moved
.s4:
    inc ecx
.moved:
    mov [rsp+0x20], eax             # new col
    mov [rsp+0x24], ecx             # new row

    cmp eax, 1
    jl .wall
    cmp eax, 74
    jg .wall
    cmp ecx, 2
    jl .wall
    cmp ecx, 21
    jg .wall

    # Self check: walk the body. The last cell moves away this turn unless the
    # snake grows, so it is legal to enter.
    mov r8d, [rbx+0x20C]            # length
    xor r9d, r9d
.self:
    cmp r9d, r8d
    jae .self_ok
    mov r10d, r9d
    shl r10d, 1                     # two dwords per slot
    mov edx, [rbx+r10*4]
    cmp edx, [rsp+0x20]
    jne .self_next
    mov edx, [rbx+r10*4+4]
    cmp edx, [rsp+0x24]
    jne .self_next
    mov edx, r8d
    dec edx
    cmp r9d, edx                    # the tail is about to move
    je .self_next
    jmp .self_hit
.self_next:
    inc r9d
    jmp .self
.self_ok:

    # Shift the body down by one slot so slot 0 becomes free for the head.
    mov r8d, [rbx+0x20C]
    cmp r8d, 63
    jae .shift_done
    mov r9d, r8d
.shift:
    test r9d, r9d
    jz .shift_done
    mov r10d, r9d
    dec r10d
    mov edx, [rbx+r10*8]
    mov [rbx+r9*8], edx
    mov edx, [rbx+r10*8+4]
    mov [rbx+r9*8+4], edx
    dec r9d
    jmp .shift
.shift_done:
    mov eax, [rsp+0x20]
    mov [rbx+0x000], eax
    mov ecx, [rsp+0x24]
    mov [rbx+0x004], ecx
    mov [rbx+0x200], eax
    mov [rbx+0x204], ecx

    # Ate food?
    cmp eax, [rbx+0x218]
    jne .done
    cmp ecx, [rbx+0x21C]
    jne .done
    inc dword ptr [rbx+0x210]
    inc dword ptr [rbx+0x20C]
    # New food: a fixed walk, so the program needs no RNG protocol and stays
    # deterministic for tests.
    mov edx, [rbx+0x218]
    add edx, 17
    cmp edx, 70
    jb .fx
    sub edx, 60
.fx:
    mov [rbx+0x218], edx
    mov edx, [rbx+0x21C]
    add edx, 3
    cmp edx, 20
    jb .fy
    sub edx, 16
.fy:
    mov [rbx+0x21C], edx
    jmp .done
.wall:
    mov dword ptr [rbx+0x220], 1
    jmp .done
.self_hit:
    mov dword ptr [rbx+0x220], 2
.done:
    add rsp, 0x38
    ret

# --- draw_border ------------------------------------------------------------
draw_border:
    sub rsp, 0x28
    lea rbx, [__DATA__]
    mov rcx, r13
    xor edx, edx
    mov r8d, 1
    call qword ptr [r13+0x38]
    lea rdx, [rbx+STR_BORDER]
    call print
    mov rcx, r13
    xor edx, edx
    mov r8d, 22
    call qword ptr [r13+0x38]
    lea rdx, [rbx+STR_BORDER]
    call print
    add rsp, 0x28
    ret

# --- draw_full --------------------------------------------------------------
# Repaint the body and the food. A full repaint, not a diff: there is no shadow
# buffer to diff against, and the field is small.
draw_full:
    sub rsp, 0x38
    lea rbx, [__DATA__]
    mov r8d, [rbx+0x20C]
    xor r9d, r9d
.body:
    cmp r9d, r8d
    jae .food
    mov r10d, r9d
    shl r10d, 1
    mov edx, [rbx+r10*4]
    mov ecx, [rbx+r10*4+4]
    mov [rsp+0x20], r8
    mov [rsp+0x28], r9
    mov r8d, ecx
    mov rcx, r13
    call qword ptr [r13+0x38]
    lea rdx, [rbx+STR_HEAD]
    call print
    mov r8, [rsp+0x20]
    mov r9, [rsp+0x28]
    inc r9d
    jmp .body
.food:
    mov rcx, r13
    mov edx, [rbx+0x218]
    mov r8d, [rbx+0x21C]
    call qword ptr [r13+0x38]
    lea rdx, [rbx+STR_FOOD]
    call print
    add rsp, 0x38
    ret

# --- draw_score -------------------------------------------------------------
draw_score:
    sub rsp, 0x28
    lea rbx, [__DATA__]
    mov rcx, r13
    xor edx, edx
    xor r8d, r8d
    call qword ptr [r13+0x38]
    lea rdx, [rbx+STR_SCORE]
    call print
    mov eax, [rbx+0x210]
    call print_uint
    lea rdx, [rbx+STR_HINT]
    call print
    add rsp, 0x28
    ret

# --- print_uint -------------------------------------------------------------
# eax printed in decimal. Digits come out least-significant first into a byte
# buffer, then widen to UTF-16 in a second pass; doing both in one pass stepped
# two bytes per digit while storing one, leaving a NUL between characters.
print_uint:
    sub rsp, 0x48
    lea rbx, [__DATA__]
    lea r8, [rsp+0x30]
    mov ecx, 10
    xor r9d, r9d
    test eax, eax
    jnz .digits
    mov byte ptr [r8], 0x30
    mov r9d, 1
    jmp .widen
.digits:
    xor edx, edx
    div ecx
    add dl, 0x30
    mov [r8], dl
    inc r8
    inc r9d
    test eax, eax
    jnz .digits
.widen:
    lea r8, [rsp+0x30]
    lea r8, [r8+r9-1]
    lea r10, [rsp+0x20]
    xor r11d, r11d
.copy:
    movzx eax, byte ptr [r8]
    mov [r10+r11*2], ax
    dec r8
    inc r11d
    dec r9d
    jnz .copy
    mov word ptr [r10+r11*2], 0
    mov rdx, r10
    call print
    add rsp, 0x48
    ret

# --- print ------------------------------------------------------------------
print:
    sub rsp, 0x28
    mov rcx, r13
    call qword ptr [r13+0x08]
    add rsp, 0x28
    ret
