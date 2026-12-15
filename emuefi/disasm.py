"""Disassemble x86-64 and name the UEFI calls it makes.

A UEFI application talks to firmware entirely through function pointers:

    mov  rax, [rdx+0x60]      ; SystemTable->BootServices
    call qword ptr [rax+0x140] ; -> LocateProtocol

Disassembled naively that reads as ``call qword ptr [rax+0x140]``, which says
nothing. The offset is the whole meaning of the instruction, and only the
catalogue knows that 0x140 in Boot Services is LocateProtocol. So this module
keeps a little register model -- just enough to track which pointer is in which
register -- and uses it to annotate every indirect call.

The model is deliberately tiny and honest about its limits:

* It follows ``mov reg, [reg+disp]`` and ``mov reg, imm``.
* It does not follow across branches, so after a ``jmp`` the register state is
  assumed unchanged. That is wrong in general and right in the common case
  where a compiled loader loads the table once and uses it throughout.
* When it cannot tell, it says nothing rather than guessing. A wrong annotation
  is worse than a blank one: it sends the reader to the wrong function with
  full confidence.

This is a reading aid, not a decompiler.
"""

from collections import namedtuple

#: One annotated instruction.
#:
#: ``address`` -- address the instruction was decoded at.
#: ``hex``     -- its bytes.
#: ``text``    -- capstone's rendering.
#: ``call``    -- ``"BS.LocateProtocol"`` style annotation, or ``None``.
Insn = namedtuple("Insn", "address hex text call")

#: What a register currently holds. ``kind`` is ``"boot"``, ``"runtime"``,
#: ``"system"``, ``"conout"``, ``"protocol:<name>"``, ``"stack"`` or ``None``.
Reg = namedtuple("Reg", "kind detail")

#: Registers the model tracks, by their capstone names.
TRACKED = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9",
           "r10", "r11", "r12", "r13", "r14", "r15")

#: Aliases that write to the low half of a tracked register.
#:
#: Writing ``eax`` destroys the tracked value for ``rax`` just as surely as
#: writing ``rax`` does, because the upper bits are zeroed. Missing this makes
#: the model carry a stale pointer into an unrelated call.
ALIASES = {
    "eax": "rax", "ax": "rax", "al": "rax", "ah": "rax",
    "ebx": "rbx", "bx": "rbx", "bl": "rbx", "bh": "rbx",
    "ecx": "rcx", "cx": "rcx", "cl": "rcx", "ch": "rcx",
    "edx": "rdx", "dx": "rdx", "dl": "rdx", "dh": "rdx",
    "esi": "rsi", "si": "rsi", "sil": "rsi",
    "edi": "rdi", "di": "rdi", "dil": "rdi",
    "r8d": "r8", "r8w": "r8", "r8b": "r8",
    "r9d": "r9", "r9w": "r9", "r9b": "r9",
    "r10d": "r10", "r10w": "r10", "r10b": "r10",
    "r11d": "r11", "r11w": "r11", "r11b": "r11",
    "r12d": "r12", "r12w": "r12", "r12b": "r12",
    "r13d": "r13", "r13w": "r13", "r13b": "r13",
    "r14d": "r14", "r14w": "r14", "r14b": "r14",
    "r15d": "r15", "r15w": "r15", "r15b": "r15",
}


def parse_bytes(text):
    """Turn ``"488b4020"`` or ``"48 8b 40 20"`` or ``"@file"`` into bytes."""
    if text.startswith("@"):
        with open(text[1:], encoding="utf-8") as handle:
            text = handle.read()
    cleaned = "".join(c for c in text if c not in " \t\r\n,:")
    cleaned = cleaned.replace("0x", "").replace("0X", "")
    if not cleaned:
        raise ValueError("no hex bytes given")
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError("not valid hex: %s" % exc) from exc


def _disassembler():
    try:
        from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    except ImportError as exc:                     # pragma: no cover
        raise ImportError(
            "capstone is required for disassembly: pip install capstone"
            " (%s)" % exc) from exc
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    return md


def _name_for(kind, offset):
    """Resolve a tracked pointer plus an offset to a callable name."""
    from . import api

    if kind == "boot":
        method = api.method_at("boot", offset)
        return "BS." + method.name if method else None
    if kind == "runtime":
        method = api.method_at("runtime", offset)
        return "RT." + method.name if method else None
    if kind == "conout":
        method = api.method_in_interface("EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL", offset)
        return "ConOut." + method.name if method else None
    if kind == "system":
        # Not a call target itself; reading SystemTable+0x60 is handled in the
        # mov case, so reaching here means something unexpected.
        return None
    if kind and kind.startswith("protocol:"):
        protocol = kind.split(":", 1)[1]
        method = api.method_in_interface(protocol, offset)
        return ("%s.%s" % (protocol, method.name)) if method else None
    return None


def _parse_mem_operand(operand):
    """Extract ``(base_register, displacement)`` from a capstone memory operand."""
    base = operand.mem.base
    if base == 0:
        return None, operand.mem.disp
    name = _reg_name(base)
    return name, operand.mem.disp


def _reg_name(reg_id):
    """Map a capstone register id to its 64-bit name."""
    from capstone import x86_const as X

    for name in TRACKED:
        if getattr(X, "X86_REG_" + name.upper(), None) == reg_id:
            return name
    # Low-half aliases: return the 64-bit name so the model invalidates it.
    for alias, full in ALIASES.items():
        if getattr(X, "X86_REG_" + alias.upper(), None) == reg_id:
            return full
    return None


def _tracked_full(reg_id):
    """Full 64-bit register name this operand id refers to, or ``None``."""
    return _reg_name(reg_id)


def annotate(raw, base=0):
    """Disassemble ``raw`` and annotate every recognisable firmware call.

    Returns a list of :class:`Insn`. ``base`` is the address the bytes are
    assumed to be loaded at, which matters only for the printed addresses.
    """
    md = _disassembler()
    # At entry to an EFI application RCX = ImageHandle and RDX = SystemTable,
    # per the Microsoft x64 ABI the firmware uses. Without seeding this the
    # model cannot resolve the very first ``mov rax, rdx ; mov rax,[rax+0x40]``
    # and every call in a typical program goes unannotated.
    state = {
        "rdx": Reg("system", "SystemTable"),
        "rcx": Reg("loaded_image", "ImageHandle"),
    }
    out = []

    for insn in md.disasm(raw, base):
        text = ("%s %s" % (insn.mnemonic, insn.op_str)
                if insn.op_str else insn.mnemonic)

        call = None
        mnemonic = insn.mnemonic

        # --- call qword ptr [reg+disp] -----------------------------------
        if mnemonic == "call" and insn.operands:
            operand = insn.operands[0]
            if operand.type == 3:                  # X86_OP_MEM
                reg, disp = _parse_mem_operand(operand)
                known = state.get(reg) if reg else None
                if known is not None:
                    call = _name_for(known.kind, disp)
                    if call is None and known.kind == "system":
                        # SystemTable+0x60 -> BootServices: a load, not a call.
                        call = None

        # --- mov reg, [reg+disp] -----------------------------------------
        elif mnemonic == "mov" and len(insn.operands) >= 2:
            dst, src = insn.operands[0], insn.operands[1]

            if dst.type == 1:                      # X86_OP_REG
                dst_name = _tracked_full(dst.reg)
                if dst_name:
                    if src.type == 3:              # memory operand
                        src_reg, disp = _parse_mem_operand(src)
                        state[dst_name] = _resolve_load(
                            state.get(src_reg) if src_reg else None, disp)
                    elif src.type == 1:            # register-to-register copy
                        # ``mov rax, rdx`` is how almost every program starts:
                        # the entry ABI leaves SystemTable in rdx and the first
                        # thing the code does is move it somewhere it can keep.
                        # Ignoring this case makes the whole model useless on
                        # real compiler output.
                        src_name = _tracked_full(src.reg)
                        state[dst_name] = state.get(src_name) if src_name else None
                    elif src.type == 2:            # immediate
                        state[dst_name] = None
                    else:
                        state[dst_name] = None

        # --- anything else that writes a tracked register voids it -------
        else:
            for operand in insn.operands:
                if operand.type == 1:
                    name = _tracked_full(operand.reg)
                    if name:
                        state[name] = None

        out.append(Insn(insn.address, insn.bytes.hex(), text, call))

    return out


def _resolve_load(source, disp):
    """Model ``[reg+disp]`` given what ``reg`` holds.

    This is where SystemTable becomes ConOut/BootServices/RuntimeServices, and
    where a protocol pointer is identified. Returning ``None`` is a valid
    answer: unknown is not the same as wrong.
    """
    from . import api

    if source is None:
        return None
    kind = source.kind

    if kind == "system":
        struct = api.struct_for("EFI_SYSTEM_TABLE")
        by_offset = {f.offset: f.name for f in struct.fields}
        field = by_offset.get(disp)
        if field == "BootServices":
            return Reg("boot", "BootServices")
        if field == "RuntimeServices":
            return Reg("runtime", "RuntimeServices")
        if field in ("ConOut", "StdErr"):
            return Reg("conout", field)
        if field == "ConIn":
            return Reg("conin", field)
        return None

    if kind == "loaded_image":
        struct = api.struct_for("EFI_LOADED_IMAGE_PROTOCOL")
        by_offset = {f.offset: f.name for f in struct.fields}
        if by_offset.get(disp) == "SystemTable":
            return Reg("system", "SystemTable")
        return None

    return None


def describe(raw, base=0):
    """Annotated disassembly as text, for scripts that just want a string."""
    lines = []
    for insn in annotate(raw, base=base):
        lines.append("0x%08x  %-24s %s" % (insn.address, insn.hex, insn.text))
        if insn.call:
            lines.append("%34s-> %s" % ("", insn.call))
    return "\n".join(lines)
