# Using this toolkit as an agent

Written for an agent that has been handed this repository and a task like
"write a UEFI application that reads a file off the boot volume and prints
it". Read this first; it is shorter than discovering the same facts by
failing.

Everything here is verifiable from the repository itself. If this file and the
code disagree, the code is right and this file is a bug — but the facts below
were each checked against a passing test.

---

## 1. What this can and cannot do

**Can:**

* Assemble x86-64 into a UEFI application (`pebuild`), no C compiler needed.
* Run that application against a virtual firmware (`Emulator`) and inspect every
  firmware call it made, with arguments' offsets and status codes.
* Describe the firmware interface as data (`api`), from one catalogue that the
  emulator is built from and the tests check.
* Disassemble and name the firmware calls in existing code (`disasm`).
* Generate a C header matching the modelled surface (`cheader`).
* Run a real firmware binary far enough to see what it asks for, if you pass
  `--firmware` to `run` or `honour_image_base=True` to `Emulator`. Real images
  are linked at `0x10000000` and up, so they need the layout placed where they
  asked to be.
* Check the catalogue against the EDK2 headers (`tests/speccheck.py`), which
  computes layouts from the C declarations instead of trusting `api.py`.
* Build a UEFI application from C: `uefi build app.c app.efi --cc` compiles
  against the generated header with a real compiler and links a PE32+ subsystem
  10 image. `emuefi.cbuild` documents the flags and why each is required.

**Cannot:**

* Compile C without a compiler. There is no compiler bundled: `--cc` needs one
  on PATH, in `EMUEFI_CC`, or installed by `tools/fetch_cc.py`. If none is
  available, say so; do not silently produce Python that pretends to be C.
* Model hardware. No real disk, no real network wire, no USB, no PCI
  enumeration beyond what a device path node names.
* Model Secure Boot, TPM, or capsule updates. Those runtime services return
  `EFI_UNSUPPORTED` by design.
* Boot a real OS. A real binary runs until it wants something this harness does
  not model -- a BCD store, a block device, a protocol that is not here -- and
  stops there. That is the intended stopping point, not a bug to chase.

The emulator executes *your* code against *fake* firmware. It is for testing
protocol sequences, not for validating a boot chain end to end.

---

## 2. The three ways in

```bash
# 1. Command line. --json on any command for machine parsing.
python -m emuefi api tables
python -m emuefi api runtime
python -m emuefi api struct EFI_TIME
python -m emuefi disasm 4889d0488b4040ff5008c3
python -m emuefi inspect some.efi
python -m emuefi run examples/hello.asm
python -m emuefi run C:/Windows/Boot/EFI/bootmgfw.efi --firmware
python -m emuefi build app.c app.efi --cc
python -m emuefi header > uefi.h

# 2. Python API. Same objects the CLI uses.
python -c "from emuefi import Emulator, FakeVolume, pebuild; ..."

# 3. Installed entry point, if pip install ran.
uefi api boot
```

`python -m emuefi` works from a bare checkout with no install. Prefer it: it
cannot pick up a stale installed version.

---

## 3. The loop that actually works

Writing UEFI code against unknown offsets fails in ways that look like logic
bugs. Do not guess an offset. Look it up, write the code, run it, read the
trace.

```bash
# Step 1: what is at the offset I think I need?
python -m emuefi api runtime
#   0x048  EFI_STATUS GetVariable(CHAR16* VariableName, EFI_GUID* VendorGuid,
#                                 UINT32* Attributes, UINTN* DataSize, VOID* Data)

# Step 2: write the assembly with that offset.
# Step 3: run it. The trace names every call and its status.
python -m emuefi run my.asm

# Step 4: if the trace shows the wrong call, you used the wrong offset --
#         go back to step 1. Do not add a "retry" loop; fix the offset.
```

The trace is the point of the whole thing. `run` prints
`("BS.LocateProtocol", EFI_SUCCESS)` per call. A wrong offset shows up as the
neighbouring method's name, immediately.

---

## 4. The facts that cost the most time to rediscover

Each of these is a place where the obvious assumption is wrong.

### Calling convention

Microsoft x64, not System V. Arguments go in `rcx, rdx, r8, r9`, then on the
stack. **There is no `rdi`/`rsi` for arguments.** Extra arguments start at
`[rsp+0x28]`, not `[rsp+0x20]` — the 8-byte gap is the return-address slot that
`call` already pushed, and the first stack argument sits after 32 bytes of
shadow space.

Every call needs `sub rsp, 0x20` of shadow space even with no stack arguments.

### `This` is argument 1

Every protocol method takes the interface pointer as `rcx`. Forgetting it shifts
every other argument by one, which usually returns `EFI_INVALID_PARAMETER` and
occasionally *succeeds* with the wrong argument treated as `This`. When a
protocol call misbehaves, count arguments first.

### The two table offsets that matter most

```
SystemTable->BootServices     0x60
SystemTable->RuntimeServices  0x58
SystemTable->ConOut           0x40
```

`BootServices` is **0x60**, after `RuntimeServices` at 0x58. Writing 0x58 when
you meant Boot Services gives you a Runtime Services table, whose method at the
offset you then use is a different function that may well return success.

### Offsets are from the table start, header included

`GetVariable` is at Boot/Runtime **+0x48**, not +0x48 relative to the first
method. The 24-byte header is part of the table. This is the single most common
off-by-24-bytes mistake.

### Which arguments are pointers to pointers

`out` parameters in `api` are the ones you must point at writable memory:

* `AllocatePool(PoolType, Size, VOID** Buffer)` — the pointer goes *at* the
  address you pass.
* `GetVariable(..., UINTN* DataSize, VOID* Data)` — `DataSize` is in/out.
  Pass `Data == NULL` with a deliberately-too-small `DataSize` to ask the size;
  you get `EFI_BUFFER_TOO_SMALL` and the real size written back. Pass `NULL`
  with a large enough size and you get `EFI_INVALID_PARAMETER`, not the data.
* `LocateProtocol(Guid, Registration, VOID** Interface)` — `Registration` is
  `NULL` for a plain lookup.

### Strings are UTF-16LE with a 2-byte NUL

Not UTF-8, not ASCII. `CHAR16*`. A `char*` string literal passed to
`OutputString` prints one garbage character and then stops.

### `EFI_STATUS` is `UINT64` where bit 63 means error

`EFI_SUCCESS` is `0`. Anything with bit 63 set is an error. Test with
`EFI_ERROR(status)` (i.e. `(INT64)status < 0`), never `status != 0` alone —
that happens to work for the codes you will meet, but it is not what the spec
says and it breaks on the warning codes.

### `exit` vs `ret`

`ret` returns from your entry point to the caller; that is the normal way to
finish. `BS.Exit` does not return. Either is fine; do not fall off the end of
the function.

---

## 5. Assembler dialect

`keystone` follows LLVM MC. Differences from MASM/NASM that will bite:

| Want | Works | Does not |
|---|---|---|
| comment | `#` or `//` | `;` (that is a statement separator) |
| data | `.byte 0x41` | `db 0x41` |
| repeat | write it out | `times 4 db 0` |
| symbol arithmetic | `.equ` for constants | `.equ` used as a memory operand base |

The `.equ` trap specifically: `mov r11, [__DATA__]` with `__DATA__` defined by
`.equ` assembles to a RIP-relative reference to nowhere. `pebuild.build()`
appends `__DATA__` as a **label** after your source instead, which resolves
absolutely. Use `[__DATA__ + n]` and let the builder place it.

---

## 6. Reading a trace

`emu.trace` is `[(name, status)]` in call order. `emu.report()` prints it
grouped with status names decoded, plus the screen and the volumes.

Three diagnoses and what they look like:

| Symptom | Meaning |
|---|---|
| `EFI_INVALID_PARAMETER` on a protocol call | Argument count or a NULL `out` pointer. Count from `This`. |
| `EFI_NOT_FOUND` from `HandleProtocol` | Wrong GUID. Check `api protocols`, not memory. |
| A call you did not make appears in the trace | Wrong offset. You called the neighbour. |

A run that ends with `fault is None` and no `EFI_SUCCESS` on the call you care
about did not do what you think. Read the statuses, do not assume success.

---

## 7. Before you claim it works

* `emu.fault is None` — otherwise the guest died mid-instruction.
* The specific call you depend on is in `emu.trace` with `EFI_SUCCESS`.
* The output you expect is in `emu.screen` (or the file you wrote is in the
  volume), checked by content, not by "no exception was raised".
* If you changed `emuefi/api.py`, `pytest tests/test_api_catalog.py` passes —
  that suite is what keeps the catalogue honest, and it will fail loudly if an
  offset and the emulator disagree.

Run the whole suite before reporting success:

```bash
python -m pytest
```

442 tests, about 10 seconds. If it is not green, the task is not done.
