"""``uefi`` -- the command line front end.

Design constraints, in priority order:

1. **Stable output.** A human reads it, but an agent parses it. Column layout
   and wording are stable; ``--json`` exists for anything that wants structure
   rather than text.
2. **No hidden state.** Every command works from files given on the command
   line, so a command in a bug report can be re-run.
3. **Failures explain themselves.** A non-zero exit carries a sentence saying
   what was wrong, on stderr, not a traceback.

Commands
--------
``api``      what the firmware offers: tables, structs, protocols, statuses
``inspect``  what is inside a PE image: sections, entry, subsystem
``disasm``   disassemble bytes and name the UEFI calls they make
``build``    assemble x86-64 source into an EFI application
``run``      execute an application against the virtual firmware
``header``   generate a C header from the catalogue

Written as one module with a dispatch table rather than argparse subparsers,
because each command has a different natural output shape and the shared
parsing is a handful of lines.
"""

import json
import os
import sys

from . import api

USAGE = """\
uefi -- UEFI development toolkit

usage: uefi COMMAND [ARGS]

commands:
  api [WHAT] [NAME]     describe the firmware interface
        api tables                 the services tables and their sizes
        api boot                   Boot Services methods
        api runtime                Runtime Services methods
        api struct NAME            a structure layout
        api protocols              protocol GUIDs
        api status                 EFI_STATUS codes
  inspect IMAGE          describe a PE/COFF EFI application
  disasm BYTES           disassemble hex or an @file, naming UEFI calls
  build SRC.asm OUT.efi  assemble source into an EFI application
        build SRC.c OUT.efi --cc    compile C against the generated header
        --compiler NAME             pick a specific C compiler
  run IMAGE              execute an application against virtual firmware
  header                 print a C header generated from the catalogue
  image EFI OUT.img      wrap an EFI application in a bootable FAT32 disk image
        image EFI OUT.img --label NAME
  drivers [DIR]          describe a system's kernel drivers
        drivers --verbose          every file, not just the interesting ones
        drivers --survey [DIR]     section/entropy statistics over DIR
                                   (default: System32\\drivers + DriverStore)
        drivers --json             machine-readable

options for every command:
  --json                 machine-readable output
  -h, --help             this text
"""


# ---------------------------------------------------------------- helpers
def _out(text=""):
    sys.stdout.write(text + "\n")


def _err(text):
    sys.stderr.write(text + "\n")


def _table_rows(rows, headers):
    """Align columns, because unaligned hex is unreadable."""
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(str(cell)))
    out = ["  ".join(h.ljust(widths[i]) for i, h in enumerate(headers)).rstrip()]
    out.append("  ".join("-" * widths[i] for i in range(len(headers))))
    for row in rows:
        out.append("  ".join(str(c).ljust(widths[i])
                             for i, c in enumerate(row)).rstrip())
    return "\n".join(out)


def _signature_line(params):
    """Render an argument list the way a C prototype would read."""
    if not params:
        return "void"
    parts = []
    for p in params:
        if p.name == "This":
            continue
        if p.name == "...":
            parts.append("...")
        else:
            parts.append("%s %s" % (p.type, p.name))
    return ", ".join(parts) or "void"


# ------------------------------------------------------------ api command
def cmd_api(args):
    want = args[0] if args else "tables"
    name = args[1] if len(args) > 1 else None
    as_json = "--json" in args

    if want == "tables":
        rows = []
        for table in ("boot", "runtime"):
            methods = api.methods(table)
            rows.append([
                table,
                "0x%03x" % methods[0].offset,
                "0x%03x" % methods[-1].offset,
                "%d" % len(methods),
                "0x%03x" % api.table_size(table),
                api.signature_for(table),
            ])
        if as_json:
            return _json([{"table": r[0], "first": r[1], "last": r[2],
                           "count": int(r[3]), "header_size": r[4],
                           "signature": r[5]} for r in rows])
        _out(_table_rows(rows, ["table", "first", "last", "count",
                                "header", "signature"]))
        _out()
        _out("Offsets are from the start of the table, header included.")
        _out("header = last method + 8, which is what HeaderSize must report.")
        return 0

    if want in ("boot", "runtime"):
        table = want
        entries = api.methods(table)
        if as_json:
            return _json([
                {"offset": "0x%03x" % m.offset, "name": m.name,
                 "returns": m.returns,
                 "args": [{"name": p.name, "type": p.type, "inout": p.inout}
                          for p in m.params],
                 "note": m.note}
                for m in entries])
        for m in entries:
            _out("%s  %s %s(%s)" % (
                "0x%03x" % m.offset, m.returns, m.name,
                _signature_line(m.params)))
            if m.note:
                _out("        " + m.note)
        return 0

    if want == "struct":
        if not name:
            _out("structs: " + ", ".join(sorted(api.STRUCTS)))
            return 0
        return _cmd_struct(name, as_json)

    if want == "protocols":
        if as_json:
            return _json([{"name": p.name, "guid": p.guid,
                           "struct": p.struct, "note": p.note}
                          for p in api.PROTOCOLS.values()])
        rows = [[p.name, p.guid] for p in api.PROTOCOLS.values()]
        _out(_table_rows(rows, ["protocol", "guid"]))
        notes = [(p.name, p.note) for p in api.PROTOCOLS.values() if p.note]
        if notes:
            _out()
            for pname, note in notes:
                _out("%s: %s" % (pname, note))
        return 0

    if want == "status":
        if as_json:
            return _json([{"code": "0x%016x" % code, "name": status}
                          for code, status in sorted(api.STATUS_CODES.items())])
        rows = [["0x%016x" % code, status]
                for code, status in sorted(api.STATUS_CODES.items())]
        _out(_table_rows(rows, ["code", "name"]))
        _out()
        _out("An error is any code with bit 63 set; use emuefi.is_error().")
        return 0

    _err("unknown api target: %s" % want)
    _err("try: api tables | boot | runtime | struct NAME | protocols | status")
    return 2


def _cmd_struct(name, as_json):
    struct = api.struct_for(name)
    if struct is None:
        # Allow the short name too.
        for candidate in api.STRUCTS.values():
            if candidate.name.upper().endswith(name.upper()):
                struct = candidate
                break
    if struct is None:
        _err("no such struct: %s" % name)
        _err("known: " + ", ".join(sorted(api.STRUCTS)))
        return 2

    if as_json:
        return _json({
            "name": struct.name,
            "size": "0x%02x" % struct.size if struct.size else None,
            "fields": [{"offset": "0x%02x" % f.offset, "name": f.name,
                        "type": f.type, "note": f.note}
                       for f in struct.fields],
            "note": struct.note,
        })

    _out("%s%s" % (struct.name,
                   "  size 0x%02x" % struct.size if struct.size else
                   "  (variable length)"))
    _out()
    rows = [["0x%02x" % f.offset, f.type, f.name] for f in struct.fields]
    _out(_table_rows(rows, ["offset", "type", "field"]))
    if struct.note:
        _out()
        _out(struct.note)
    for field in struct.fields:
        if field.note:
            _out("  %s: %s" % (field.name, field.note))
    return 0


# -------------------------------------------------------- inspect command
def cmd_inspect(args):
    from . import pe

    paths = [a for a in args if not a.startswith("--")]
    if not paths:
        _err("inspect needs a path to a PE image")
        return 2
    path = paths[0]
    try:
        image = pe.load(path)
    except OSError as exc:
        _err("cannot read %s: %s" % (path, exc))
        return 1
    except ValueError as exc:
        _err("%s is not a PE image: %s" % (path, exc))
        return 1

    data = {
        "path": path,
        "size": os.path.getsize(path),
        "machine": "0x%04x" % image.machine,
        "subsystem": image.subsystem,
        "entry_rva": "0x%x" % image.entry,
        "image_base": "0x%x" % image.image_base,
        "size_of_image": image.size_of_image,
        "sections": [
            {"name": s.name, "vaddr": "0x%x" % s.vaddr,
             "vsize": s.vsize, "raw_off": "0x%x" % s.raw_off,
             "raw_size": s.raw_size,
             "characteristics": "0x%08x" % s.characteristics}
            for s in image.sections
        ],
    }

    if "--json" in args:
        return _json(data)

    _out("%s  %d bytes" % (path, data["size"]))
    _out("  machine      0x%04x%s" % (
        image.machine, "  (x86-64)" if image.machine == 0x8664 else ""))
    _out("  subsystem    %d%s" % (
        image.subsystem,
        "  (EFI application)" if image.subsystem == 10 else
        "  (EFI boot service driver)" if image.subsystem == 11 else
        "  (EFI runtime driver)" if image.subsystem == 12 else ""))
    _out("  entry RVA    0x%x" % image.entry)
    _out("  image base   0x%x" % image.image_base)
    _out("  image size   %d" % image.size_of_image)
    _out()
    rows = [[s.name, "0x%08x" % s.vaddr, s.vsize,
             "0x%08x" % s.raw_off, s.raw_size, "0x%08x" % s.characteristics]
            for s in image.sections]
    _out(_table_rows(rows, ["section", "vaddr", "vsize", "raw", "rawsize", "flags"]))

    if image.subsystem != 10:
        _out()
        _out("note: subsystem %d is not 10 (EFI application). Some firmware "
             "will not StartImage this." % image.subsystem)
    return 0


# --------------------------------------------------------- disasm command
def cmd_disasm(args):
    """Disassemble bytes and, crucially, name the firmware calls in them.

    A UEFI call is almost always ``call qword ptr [reg+0xNN]`` where reg holds
    BootServices or a protocol pointer. On its own that is opaque; with the
    catalogue it becomes ``call BS.LocateProtocol``. This is the command that
    turns a wall of bytes into something reviewable.
    """
    from . import disasm as dis

    rest = [a for a in args if not a.startswith("--")]
    if not rest:
        _err("disasm needs hex bytes, e.g.  uefi disasm '488b4020'")
        _err("or a file of hex:  uefi disasm @dump.hex")
        return 2
    text = rest[0]
    try:
        raw = dis.parse_bytes(text)
    except ValueError as exc:
        _err(str(exc))
        return 2

    base = 0
    for arg in rest[1:]:
        if arg.startswith("--base="):
            base = int(arg.split("=", 1)[1], 0)

    result = dis.annotate(raw, base=base)
    if "--json" in args:
        return _json({
            "bytes": len(raw),
            "instructions": [
                {"address": "0x%x" % i.address, "bytes": i.hex,
                 "text": i.text, "call": i.call}
                for i in result],
        })

    for insn in result:
        line = "0x%08x  %-24s %s" % (insn.address, insn.hex, insn.text)
        _out(line)
        if insn.call:
            _out("%34s-> %s" % ("", insn.call))
    return 0


# ---------------------------------------------------------- build command
# ------------------------------------------------------- build with a compiler
def _build_with_cc(args):
    """``uefi build app.c app.efi --cc`` -- compile C against the header."""
    from . import cbuild

    rest = []
    compiler = None
    index = 0
    while index < len(args):
        item = args[index]
        if item == "--cc":
            index += 1
        elif item == "--compiler" and index + 1 < len(args):
            compiler = args[index + 1]
            index += 2
        elif item.startswith("--"):
            index += 1
        else:
            rest.append(item)
            index += 1

    if len(rest) != 2:
        _err("build --cc needs source and output:  "
             "uefi build app.c app.efi --cc")
        return 2
    source_path, output_path = rest
    try:
        cbuild.build(source_path, output_path, compiler=compiler)
    except cbuild.BuildError as exc:
        _err("%s" % exc)
        return 1

    size = os.path.getsize(output_path)
    if "--json" in args:
        return _json({"output": output_path, "bytes": size,
                      "compiler": cbuild.find_compiler(compiler)})
    _out("wrote %s (%d bytes)" % (output_path, size))
    return 0


def cmd_build(args):
    from . import pebuild

    if "--cc" in args:
        return _build_with_cc(args)

    rest = [a for a in args if not a.startswith("--")]
    if len(rest) != 2:
        _err("build needs source and output:  uefi build in.asm out.efi")
        return 2
    source_path, output_path = rest
    try:
        with open(source_path, encoding="utf-8") as handle:
            source = handle.read()
    except OSError as exc:
        _err("cannot read %s: %s" % (source_path, exc))
        return 1
    try:
        image = pebuild.build(source)
    except pebuild.BuildError as exc:
        _err("%s" % exc)
        return 1
    try:
        parent = os.path.dirname(os.path.abspath(output_path))
        os.makedirs(parent, exist_ok=True)
        with open(output_path, "wb") as handle:
            handle.write(image)
    except OSError as exc:
        _err("cannot write %s: %s" % (output_path, exc))
        return 1
    _out("wrote %s (%d bytes)" % (output_path, len(image)))
    return 0


# ------------------------------------------------------------ run command
def cmd_run(args):
    from . import pebuild
    from .emulator import Emulator

    rest = [a for a in args if not a.startswith("--")]
    if not rest:
        _err("run needs an image path")
        return 2
    path = rest[0]

    # ``--firmware`` opts into the layout a real firmware image needs: placed
    # at the base it was linked for, with the harness's own regions moved out
    # of the way. Without it the default compact layout stays in force, which
    # is what an image built by ``uefi build`` expects.
    firmware = "--firmware" in args

    volumes = []
    if "--volume" in args:
        from .volumes import FakeVolume
        index = args.index("--volume")
        if index + 1 < len(args):
            volumes.append(FakeVolume(args[index + 1]))

    image = path
    if path.endswith(".asm"):
        try:
            with open(path, encoding="utf-8") as handle:
                image = pebuild.build(handle.read())
        except (OSError, pebuild.BuildError) as exc:
            _err("%s" % exc)
            return 1

    try:
        emu = Emulator(image, volumes=volumes, honour_image_base=firmware)
    except (OSError, ValueError) as exc:
        _err("%s" % exc)
        return 1
    emu.run()

    if "--json" in args:
        return _json({
            "fault": emu.fault,
            "screen": emu.screen,
            "exited": emu.exited,
            "exit_code": emu.exit_code,
            "instructions": emu.instructions,
            "trace": [{"call": name, "status": "0x%016x" % status}
                      for name, status in emu.trace],
        })

    _out(emu.report())
    _out()
    if emu.fault:
        _err("FAULT: %s" % emu.fault)
        return 1
    _out("OK: %d instructions, %d firmware calls"
         % (emu.instructions, len(emu.trace)))
    return 0


# --------------------------------------------------------- header command
def cmd_header(args):
    from . import cheader

    text = cheader.generate()
    rest = [a for a in args if not a.startswith("--")]
    if rest:
        path = rest[0]
        parent = os.path.dirname(os.path.abspath(path))
        try:
            os.makedirs(parent, exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(text)
        except OSError as exc:
            _err("cannot write %s: %s" % (path, exc))
            return 1
        _out("wrote %s (%d lines)" % (rest[0], text.count("\n")))
        return 0
    sys.stdout.write(text)
    return 0


# ----------------------------------------------------------- image command
def cmd_image(args):
    """Wrap an EFI application in a bootable FAT32 image.

    This is the step between an .efi file and a stick a machine will actually
    start: the firmware does not look for a file on an arbitrary filesystem, it
    looks for FAT32 with the right BPB and a file at \\EFI\\BOOT\\BOOTX64.EFI.
    """
    from . import fat32

    # --label takes its value as the next argument, so that argument is not a
    # positional. Filtering only on "--" would treat "SNAKE" as the output path.
    rest = []
    skip_next = False
    label = "EMUEFI"
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg == "--label":
            skip_next = True
            continue
        if arg.startswith("--label="):
            label = arg.split("=", 1)[1][:11]
            continue
        if arg.startswith("--"):
            continue
        rest.append(arg)

    # A bare "--label VALUE" form: find it in the raw args.
    if "--label" in args:
        index = args.index("--label")
        if index + 1 < len(args):
            label = args[index + 1][:11]

    if len(rest) != 2:
        _err("image needs an input and an output: uefi image app.efi disk.img")
        return 2
    source_path, output_path = rest

    try:
        with open(source_path, "rb") as handle:
            payload = handle.read()
    except OSError as exc:
        _err("cannot read %s: %s" % (source_path, exc))
        return 1

    if payload[:2] != b"MZ":
        _err("%s does not look like a PE image (no MZ header)" % source_path)
        return 1

    entries = fat32.bootx64(payload)
    image = fat32.build(entries, label=label)

    try:
        parent = os.path.dirname(os.path.abspath(output_path))
        os.makedirs(parent, exist_ok=True)
        with open(output_path, "wb") as handle:
            handle.write(image)
    except OSError as exc:
        _err("cannot write %s: %s" % (output_path, exc))
        return 1

    if "--json" in args:
        return _json({
            "output": output_path,
            "bytes": len(image),
            "label": label,
            "entries": [{"path": e.path, "size": len(e.data)} for e in entries],
        })

    _out("wrote %s (%.1f MB, label %s)" % (output_path, len(image) / 1048576,
                                           label))
    _out()
    _out(fat32.describe(entries))
    _out()
    _out("Write it to a removable disk with:")
    _out("  - Rufus: select the image, choose 'DD image' mode")
    _out("  - or:    dd if=%s of=\\\\.\\PHYSICALDRIVE<n> bs=1M"
         % os.path.basename(output_path))
    return 0


# --------------------------------------------------------- drivers command
def cmd_drivers(args):
    """Describe a system's kernel drivers.

    Reads files and the service database; loads nothing and calls nothing. The
    interesting output is the two lines that matter most about a driver: when it
    loads, and whether its sections look like compiler output.
    """
    from . import drivers

    rest = [a for a in args if not a.startswith("--")]
    directory = rest[0] if rest else None
    as_json = "--json" in args
    verbose = "--verbose" in args or "-v" in args

    if "--survey" in args:
        result = drivers.survey([directory] if directory else None)
        if as_json:
            return _json({
                "files_found": result["files_found"],
                "duplicates": result["duplicates"],
                "files": result["files"],
                "parsed": result["parsed"],
                "errors": result["errors"],
                "sections_total": result["sections_total"],
                "section_names": result["section_names"],
                "nonstandard_sections": result["nonstandard_sections"],
                "sections_measured": result["sections_measured"],
                "entropy_median": result["entropy_median"],
                "entropy_max": result["entropy_max"],
                "high_entropy": result["high_entropy"],
                "imports_nt_only": result["imports_nt_only"],
            })
        _out(drivers.survey_report(result))
        return 0

    found = drivers.scan(directory)
    services = drivers.service_start_types()

    if as_json:
        return _json({
            "drivers": [
                {
                    "name": info.name,
                    "path": info.path,
                    "size": info.size,
                    "subsystem": info.subsystem,
                    "is_windows_driver": info.is_windows_driver,
                    "is_efi": info.is_efi,
                    "sections": [
                        {"name": s.name, "vsize": s.vsize,
                         "raw_size": s.raw_size,
                         "characteristics": "0x%08x" % s.characteristics}
                        for s in info.sections
                    ],
                    "notes": info.notes,
                    "error": info.error,
                }
                for info in found
            ],
            "early_loaders": [
                {"name": info.name,
                 "start": drivers.START_TYPES.get(start, start),
                 "group": group}
                for info, start, group, _image
                in drivers.early_loaders(found, services)
            ],
        })

    if not found:
        _err("no .sys files found in %s" % (directory or "the driver store"))
        return 1

    _out(drivers.report(found, services, verbose=verbose))
    return 0


# ------------------------------------------------------------------ entry
COMMANDS = {
    "api": cmd_api,
    "inspect": cmd_inspect,
    "disasm": cmd_disasm,
    "build": cmd_build,
    "run": cmd_run,
    "header": cmd_header,
    "image": cmd_image,
    "drivers": cmd_drivers,
}


def _json(obj):
    sys.stdout.write(json.dumps(obj, indent=2, ensure_ascii=False) + "\n")
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help", "help"):
        sys.stdout.write(USAGE)
        return 0
    command = argv[0]
    handler = COMMANDS.get(command)
    if handler is None:
        _err("unknown command: %s" % command)
        _err("try: uefi --help")
        return 2
    try:
        return handler(argv[1:])
    except BrokenPipeError:
        return 0
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
