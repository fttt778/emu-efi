# What a real firmware and a driver survey found

Two outside checks that had not been run before. One boots the project's own
FAT32 images on real EDK2 firmware; the other stops looking at one driver at a
time and measures the whole population on a Windows machine. Both are in the
repository now: `tools/run_ovmf.py`, `tests/test_ovmf.py`, `emuefi drivers
--survey`.

## 1. The FAT32 image, booted by real firmware

`emuefi.fat32` builds a bootable FAT32 image in pure Python, and
`tests/test_fat32.py` checks it with an independent reader. Neither of those
runs the image on a real UEFI firmware. Now one does: QEMU with the EDK2
(OVMF) firmware that ships in the portable QEMU kit (`tools/fetch_qemu.py`),
with the serial console captured to a file.

The image is the same `fat32.build(fat32.bootx64(...))` that `uefi image`
writes. What is asserted is that the application's own `ConOut->OutputString`
reaches the serial console, and that OVMF's BDS log names the boot entry.

What was booted:

| Guest | Built by | Result on OVMF |
|---|---|---|
| `hello.c` | `uefi build --cc` (generated `uefi.h`, real gcc) | `OVMF-MARKER: hello from emuefi C build` |
| `hello.asm` | `pebuild` (keystone, 1 KiB image) | `Hello from UEFI!` |
| `snakeplay.asm` | `pebuild` + `snakeplay.py` | the snake board drawn, `SNAKE score 0 arrows move, q quits` |
| `snakeplay` / `hello` images | `uefi image` (32.7 MB FAT32) | same |

So the whole chain holds on real firmware: the BPB, the cluster chain, the
long-name entries, the `\EFI\BOOT\BOOTX64.EFI` path, the PE32+ subsystem-10
header, and the generated C header's offsets -- none of it is something only
the emulator tolerates.

A boot takes about 1.4 seconds in QEMU, so the test is cheap when QEMU is
present. It is skipped on hosts without the kit (CI included, since the runner
does not fetch the 2.4 GB QEMU); `tools/run_ovmf.py --check` says which state
you are in.

Two practical notes, both learned the hard way:

* OVMF's pflash needs **two** drives: the read-only code image
  (`edk2-x86_64-code.fd`) and a writable copy of the vars template
  (`edk2-i386-vars.fd`). Passing the code file to `-bios` does not work for
  this build.
* QEMU opens its `-drive` paths through the narrow-character API, so a scratch
  directory under a non-ASCII user name fails with "could not open". The tool
  keeps its writable files under `C:/emuefi-ovmf` for the same reason
  `run_linux_tests.py` does.

## 2. The driver survey: 629 unique drivers, 7,004 sections

`uefi drivers` has always looked at one file at a time. `--survey` looks at
the population: every `.sys` under `System32\drivers` and
`DriverStore\FileRepository`, with section-name counts, full-section and
64 KiB-block entropy, and imports.

On this machine:

```
852 driver files found
223 identical duplicates skipped; 629 unique files
629 parsed, 0 unreadable; 7004 sections in total
```

**The duplicates matter.** `System32\drivers` and the DriverStore hold the
same file twice (the installed copy and the staged package); 223 of 852 files
are byte-identical to another. Counting both would inflate every statistic by
a third, so the survey hashes content and counts each once.

### Section names: the "non-standard" list was wrong

The first `KNOWN_SECTIONS` list was written from memory and was missing
several names that the MSVC linker and the WDK emit in hundreds of files:

| Name | Files | What it is |
|---|---|---|
| `GFIDS` | 454 | Control Flow Guard function table (the uppercase spelling of `.gfids`) |
| `.idata` | 451 | import directory written as a section |
| `fothk` | 424 | a 4 KiB section holding one `jmp rel32` into `.text`; in 422 of 424 cases the target is a `memset`-like routine, in 2 (`msquic.sys`, `msquicprev.sys`) an indirect thunk (`jmp [rip+disp]`) |
| `.guids` | 18 | WDK GUID section |
| `PAGECONS` | 18 | WDK read-only paged constants |
| `PAGED` | 10 | WDK paged code without the `PAGE` prefix |

The survey found these by frequency, not by guessing: a name in 454 of 629
files is the opposite of unusual. They are in `KNOWN_SECTIONS` now, so the
per-file report stops calling a stock WDK driver's sections non-standard.

The remaining 153 names are almost all vendor-specific `PAGE...` sections from
Intel's Wi-Fi drivers (`PAGEcsrv`, `PAGEcjaw`, `PAGEdoid`, ...), plus `CODE`,
`ALMOSTRO`, `PAGEWPP` and similar. Those are genuine vendor additions and the
report still lists them.

### Entropy: the old number missed the blob

`section_entropy()` sampled the first 64 KiB of a section. That has two
failure modes, and the survey showed both:

* **The sample is too small to see past the start.** `ACE-ADVT.sys`'s
  `.tvm0` is 7.6 MB; its first block reads 7.89, but the whole section reads
  6.91 -- the start is the compressed part, the rest is not. A start-only
  sample reported 7.89; the full section is under the threshold. (The old
  report called `.tvm0` unusual because of its *size*, not its entropy, so
  nothing was actually wrong in the output -- but the entropy number would
  have been misleading had it been shown.)
* **A small blob inside a big section is diluted.** `nvlddmkm.sys`'s `.rdata`
  (3 MB) reads 4.71 over the whole section, yet one 64 KiB block reads 7.71;
  its `.data` reads 4.93 overall with blocks at 7.44.

So the survey reports two numbers per section: **full** (every byte) and
**max-block** (the worst 64 KiB block), plus how many blocks are high. A
section is listed if either reaches 7.2.

Across 6,103 sections of at least 4 KiB:

```
median 2.83 bits/byte, max 7.99; threshold 7.20
21 sections with a block at or above the threshold
```

They fall into three groups, and the grouping is the point:

| Group | Examples | Reading |
|---|---|---|
| Vendor data blobs | `nvlddmkm.sys` `PAGErGEN` (8.00, 99% of blocks), `.rdata`, `PAGEdBIN`; `usbcir.sys` `PAGEDATA` (7.65); `netr7364.sys` `.rdata` (7.71); `netwlv64.sys` `.rsrc` (7.44) | tables or resources that are compressed or incompressible. No claim beyond that. |
| Anti-cheat payloads | `ACE-ADVT.sys` `.tvm0` (7.95 in 33 of 123 blocks), `ACE-BASE.sys` `.tvm0` (7.42 in 7 of 47) | high-entropy region inside a section that is also unusually named |
| Anti-cheat / licensing code pages | `ClipSp.sys` `PAGEwx1..5` (7.20-7.94), `ibtusb.sys` `.data` (7.32 in 4 of 148 blocks) | executable pages whose bytes are not ordinary compiler output |

None of these is called malicious. "Compressed", "encrypted" and "obfuscated"
are the same measurement; which of them a given section is, and whether that
is legitimate, is not in the entropy. What the survey does show is that the
high-entropy sections are *rare* -- 21 out of 6,103 -- and that they cluster in
a handful of files rather than being spread across the system.

### Imports

93 of 629 drivers import nothing beyond `ntoskrnl.exe` and `hal.dll`. That is
the shape of a driver that resolves its other imports at run time; it is also
what many ordinary drivers do. `DriverInfo.imports` now reads the import
directory (and the parser reads PE32 as well as PE32+, so the two 32-bit
drivers on this machine are no longer "unreadable").

## 3. Three emulator bugs found along the way

Looking at the real-image tests and the C build test closely enough to trust
them turned up three defects in `emulator.py` that had been sitting under
green tests:

1. **`BS.Exit` read the wrong argument.** It recorded `_arg(uc, 1)` -- the
   image handle -- as the exit status. The status is argument 2. The test
   passed because its assembly helper put the status in `RCX`, which happens
   to be the slot the buggy code read. Fixed, with a test that puts a
   distinguishable handle in `RCX`.
2. **A `ret` from `efi_main` had no recorded return value.** `emu.exit_code`
   is `BS.Exit`'s status and stays `None` when the guest returns normally, so
   the C mutation test's `assert emu.exit_code != 0` was passing because
   `None != 0` -- it would have passed even if the mutated program had
   returned success. `emu.return_value` is now the RAX at the halt address,
   and the test asserts on that.
3. **`ExitBootServices` stopped emulation.** It set `self.exited`, and the
   hook stopped the guest at the next firmware call -- so everything after
   the transition was unreachable, including the rule that
   boot-services-only variables disappear (that rule's own test set
   `emu.exited = True` by hand). `ExitBootServices` now checks the MapKey
   from the most recent `GetMemoryMap`, sets `boot_services_live = False`,
   and lets the guest continue; a boot-services call afterwards answers
   `EFI_UNSUPPORTED` and is noted; Runtime Services keep working.

None of these was found by a new test written for the purpose. They were
found by reading what the existing tests actually asserted, which is the same
lesson the numbered documents keep repeating.
