# What real firmware binaries taught this project

Every test in this repository used to feed the emulator assembly written for
the emulator. That is a closed loop: when the fake firmware and the test share
a wrong assumption, both agree and neither is checked. Four protocol GUIDs and
the whole tail of `EFI_LOADED_IMAGE_PROTOCOL` were wrong for months without a
single test failing, because nothing outside the project ever dereferenced
them.

This document records what happened when that loop was opened: when real EFI
binaries -- Microsoft's boot manager, memory diagnostic and OS loader, taken
off a normal Windows installation -- were pointed at the fake firmware.

None of these defects could have been found by reading the code, and none of
them were found by the 330 tests that existed before. They were found by a
program that was built against the specification and did not care what this
project believed.

---

## The method

Two independent checks, both usable offline:

1. **The headers as an oracle.** The EDK2 firmware interface headers are
   vendored under `tests/spec/`. `tests/speccheck.py` reads the C declarations
   and computes struct layouts the way a compiler does, so the catalogue in
   `emuefi/api.py` is compared against a derivation that does not share its
   constants. `tests/test_spec.py` validates that engine against offsets
   transcribed by hand from the specification text -- a third derivation, so
   neither side of the comparison is self-confirming.

2. **The binaries as a judge.** `tests/test_real_images.py` runs every EFI
   binary it finds on the host. It does not assert that they boot; it asserts
   that the firmware interface is not what stops them.

The second is the one that found things the first could not, because a header
says what a field *is* and only a program says what a field *must do*.

---

## What was wrong

### The image could only be loaded at one address

`IMG_BASE = 0x00100000` was a constant, and the constructor mapped every image
there. `pebuild` links its output at `0x100000`, so everything this project
built worked, and nothing else could:

```
bootmgfw.efi   ImageBase 0x10000000   1.9 MB
bootmgr.efi    ImageBase 0x140000000  2.0 MB
winload.efi    ImageBase 0x180000000  2.3 MB
```

The first is not in the reserved 1 MiB window, and the other two are not even
in the same gigabyte. An image uses absolute addresses derived from its
linker's base; loading it elsewhere and hoping is not a thing that can work.

Fixed by making the layout a parameter rather than a module constant:
`honour_image_base=True` places the image where it asked to be and moves the
harness's stack, heap, shim page and data block to `0x7000_0000_0000` and up.
The default is unchanged, so nothing that relied on the compact layout moved.

### Relocations were not applied

`pe.py` said, in its docstring, "No imports are resolved, no relocations are
applied -- an EFI application is linked at its ImageBase with no IAT, so
mapping sections at their virtual addresses is enough."

That is true only while the image stays at its linked base, which was the only
thing the old fixed layout allowed. `bootmgr.efi` carries **1856 `DIR64`
fixups** and jumps through an unrelocated pointer 88 instructions in. Any
loader that moves an image must apply them, and a loader that never moves one
never notices it cannot.

Fixed by parsing the base relocation directory and applying `DIR64` and
`HIGHLOW` fixups against the load delta. Unknown fixup types are counted and
skipped rather than guessed at, because a wrong guess corrupts a byte and the
symptom appears somewhere else entirely.

### `GetMemoryMap` described memory that did not exist

The handler answered with one descriptor:

```
EfiConventionalMemory   phys 0x0   pages 0x100000   -> 4 GiB, usable
EfiMaxMemoryType        (terminator)
```

Four gigabytes of usable RAM. This process had mapped five small regions
totalling about 17 MiB. A guest that trusts a memory map allocates into it, and
the first write to an address in the gap faults inside the guest for no reason
the guest can see.

Fixed by deriving the map from `uc.mem_regions()` -- the regions that really
exist -- and by recording pages handed out through `AllocatePages` so they
appear too. Derived rather than declared, so it cannot drift again.

The same handler reported `DescriptorSize = 48`. It is **40**: `Type` is a
`UINT32` followed by a `UINT64`, and the compiler inserts the four bytes of
padding itself, so `EFI_MEMORY_DESCRIPTOR` has five members and no `Pad`. The
catalogue had a `Pad` member the header does not declare, which is exactly the
kind of invention a self-checked table produces.

### `AllocatePages` ignored the allocation type

`AllocatePages(Type, ...)` is where `Type` decides everything:

| Type | Meaning | What the handler did |
|---|---|---|
| `AllocateAnyPages` | anywhere | bump-allocated from the heap — correct |
| `AllocateMaxAddress` | at or below the value in `*Memory` | bump-allocated at the heap top, which is above the limit |
| `AllocateAddress` | exactly here, or fail | bump-allocated somewhere else, and returned success |

The third is the damaging one. A caller that asks for a fixed address and gets
`EFI_SUCCESS` has no way to tell it did not get it, and goes on using the
address it asked for. Windows' boot manager does exactly this at
`0x102000`.

Fixed by implementing all three, with `AllocateAddress` rejecting unaligned
addresses (`EFI_INVALID_PARAMETER`) and already-mapped pages
(`EFI_NOT_FOUND`), and `AllocateMaxAddress` searching downward from the limit.

### `LoadedImage.DeviceHandle` was NULL

`bootmgfw.efi`'s entry point does this within its first hundred instructions:

```
mov rax, [rdx+0x60]        ; SystemTable->BootServices
lea rdx, [rip-0x2e5fc]     ; &gEfiDevicePathProtocolGuid
mov rax, [rax+0x98]        ; BootServices->HandleProtocol
call rax                   ; HandleProtocol(DeviceHandle, &DevicePath, &out)
```

`RCX` on entry is `ImageHandle`; `DeviceHandle` comes from
`LoadedImage->DeviceHandle`, which the fake firmware wrote as zero. The call
then fails, `FilePath` comes back NULL, and the boot manager faults walking a
device path that does not exist.

Fixed by pointing `DeviceHandle` at the first volume's handle — the honest
answer to "where was this image loaded from".

### `LoadedImage.FilePath` was NULL

The next thing the same image does is read its own path to find the directory
its configuration lives in. That was also zero, and that is the fault the
`bootmgfw` end-to-end test reports: `unmapped access at 0x0` after three
firmware calls, all of which returned `EFI_SUCCESS`.

Fixed by building a real device path — a hard-drive node plus a `FilePath` node
naming the image — and pointing `FilePath` at it.

These two are one defect in two places: **a field the firmware filled in was
NULL, and the guest had no way to check.** That is the general shape worth
watching for, and it is what the end-to-end test now looks for specifically,
distinguishing "a near-NULL it was handed" from "a high address it went
looking for on its own".

### `CreateEventEx` did not exist

Boot Services has 44 methods after the `0x18` header, ending at `CreateEventEx`
in slot `0x170`, for a struct size of `0x178`. The catalogue stopped at
`SetMem`/`0x168` and the header was checked against itself, so the table was
reported as `0x170` — a size that matches nothing. A guest calling
`CreateEventEx` called whatever the next eight bytes happened to contain.

Found by the header oracle, which is the only thing here that knows what a
`EFI_BOOT_SERVICES` is supposed to contain.

### The table did not fit its own claim

`EFI_MEMORY_DESCRIPTOR` showed `DescriptorSize = 48` while writing descriptors
at a 48-byte stride — consistent with itself, and wrong. This is the same
failure mode as the GUIDs: a value checked only against its own use is not
checked at all.

---

## What a real image still cannot do

`bootmgr.efi`, `memtest.efi` and `winload.efi` are `IMAGE_SUBSYSTEM_WINDOWS_
BOOT_APPLICATION` (16), not the specification's EFI application (10). They do
not treat `ImageHandle` as the opaque handle the specification describes: they
dereference it and compare the first eight bytes against `"BOOT APP"`. That is
a private arrangement between Microsoft's firmware and Microsoft's boot code.

`Emulator(boot_app=True)` supplies it. It is opt-in because it is not the
specification, and a harness that quietly pretends it is would teach the wrong
thing.

With the signature in place, `bootmgr.efi` runs past the check and on to its
real work: 317 instructions, then a fault on `[rax+0x34]` where `rax` is a
global that a failed initialisation left at zero. That is the boot manager
looking for a BCD store on a disk this harness did not give it. It is the
correct place for it to stop.

---

## What this cost, and what it bought

| | before | after |
|---|---|---|
| tests | 330 | 395 |
| real EFI binaries exercised | 0 | 7 |
| protocol/GUID defects found by tests | 0 | 0 (they were found by reading) |
| interface defects found by tests | 0 | 7 |

The seven are the ones above. Every one of them was invisible to a green test
suite, and every one of them would have bitten anyone who pointed this harness
at an image it did not build itself.

The lesson is in `docs/architecture.md`, and it has now been earned twice:

> A check that compares a thing to itself is not a check. The catalogue needed
> something outside it — first a person reading the specification, now a
> header parser and a bootloader.
