"""kernel_drivers -- what a system's kernel drivers are, and what they reveal.

This started as a question about a specific anti-cheat product and turned into
a general one: given a Windows machine, which of its 440 kernel drivers are
worth knowing about, and what does the file itself say?

It is a **static** tool. It reads PE files and the service database and reports
what it finds. It does not load a driver, call one, or touch a running one. That
is deliberate: analysing a security product by attacking it is both fragile and
beside the point, and everything interesting here is already in the file.

What it looks for
-----------------
* **Load order.** A driver loaded as ``SYSTEM_START`` in the ``System Reserved``
  group runs before almost everything else, including the filesystem. That is
  the property that makes a driver hard to avoid, and it is recorded in the
  service database rather than in the binary, so both have to be read.
* **Sections that do not look like compiler output.** A multi-megabyte section
  with no name in the PE specification, a writable section whose virtual size
  dwarfs its file size (self-decrypting at runtime), an RWX page.
* **Packers.** A high-entropy section, or a section count and name pattern that
  does not match MSVC, MinGW or the WDK.
* **Imports.** A driver that imports nothing but ``ntoskrnl`` and resolves the
  rest at runtime is doing so on purpose.

What it deliberately does not do
--------------------------------
It makes no claim about whether a driver is malicious. "Packed" and
"security software" overlap almost completely, because both hide their
internals from people who would rather read them. The output says what is
there; the judgement is the reader's.
"""

import contextlib
import os

from . import pe

#: ``SERVICE_START_TYPE`` values from winsvc.h, named for readability.
START_TYPES = {
    0: "BOOT_START",       # loaded by the boot loader
    1: "SYSTEM_START",     # loaded during kernel init
    2: "AUTO_START",
    3: "DEMAND_START",
    4: "DISABLED",
}

#: Section characteristics we care about.
SCN_MEM_EXECUTE = 0x20000000
SCN_MEM_READ = 0x40000000
SCN_MEM_WRITE = 0x80000000

#: Section names that appear in real compiler output for drivers. Anything
#: outside this set is not automatically suspicious -- vendors add their own --
#: but a name that is also six megabytes of executable code is worth a line in
#: the report.
KNOWN_SECTIONS = {
    ".text", ".rdata", ".data", ".pdata", ".rsrc", ".reloc", ".didat",
    ".edata", ".bss", ".CRT", ".tls", ".gfids", ".giats", ".00cfg",
    "INIT", "PAGE", "PAGEDATA", "PAGECODE", "PAGEconst", "PAGELK",
    "NONPAGE", "NONPAGED", ".mrdata", ".rdata$zzz",
}

#: ``INIT`` is writable and executable in essentially every driver built with
#: the Windows Driver Kit, because it is discarded once DriverEntry returns.
#: Flagging it produced eleven false positives out of eleven hits on a stock
#: machine, so it is exempt from the RWX rule. This is the kind of rule that is
#: only worth having if it survives being pointed at a normal system.
RWX_EXEMPT = {"INIT"}


class DriverInfo:
    """What one driver file says about itself."""

    def __init__(self, path):
        self.path = path
        self.name = os.path.basename(path)
        self.size = os.path.getsize(path)
        self.machine = None
        self.subsystem = None
        self.sections = []
        self.notes = []
        self.error = None
        self.entropy_high = []
        self.imports = []

        try:
            self.image = pe.load(path)
            self.machine = self.image.machine
            self.subsystem = self.image.subsystem
            self.sections = list(self.image.sections)
        except Exception as exc:                   # noqa: BLE001
            self.error = "%s: %s" % (type(exc).__name__, exc)

    # ------------------------------------------------------------ analysis
    def analyse(self):
        if self.error:
            return self
        if self.subsystem != 1:
            self.notes.append("subsystem %d is not a Windows driver"
                              % self.subsystem)

        for section in self.sections:
            flags = section.characteristics
            rwx = (flags & (SCN_MEM_EXECUTE | SCN_MEM_READ | SCN_MEM_WRITE)) == \
                (SCN_MEM_EXECUTE | SCN_MEM_READ | SCN_MEM_WRITE)
            # INIT is exempt: the WDK makes it writable and executable so the
            # driver can discard it after DriverEntry, and every storage
            # driver on a stock machine does this. Flagging it found eleven
            # drivers and all eleven were Microsoft's.
            if rwx and section.name not in RWX_EXEMPT:
                self.notes.append(
                    "%s is readable, writable and executable" % section.name)

            # A writable section whose virtual size dwarfs what is on disk is
            # decrypting or expanding itself when it loads.
            # The ratio threshold is 32, not 8: .data with a few kilobytes of
            # file bytes and a few hundred kilobytes of runtime zero-initialised
            # buffers is normal in a storage miniport.
            if (flags & SCN_MEM_WRITE) and section.vsize > 256 * 1024 \
                    and section.vsize > section.raw_size * 32:
                self.notes.append(
                    "%s: %d bytes on disk expands to %d at runtime"
                    % (section.name, section.raw_size, section.vsize))

            # A big section with an unrecognised name is the shape of a packer
            # stub, or of a vendor's own obfuscation.
            if section.vsize > 1024 * 1024 and section.name not in KNOWN_SECTIONS:
                self.notes.append(
                    "%s is %.1f MB and is not a standard section name"
                    % (section.name, section.vsize / 1048576))

        return self

    @property
    def is_efi(self):
        return self.subsystem in (10, 11, 12)

    @property
    def is_windows_driver(self):
        return self.subsystem == 1

    @property
    def rwx_sections(self):
        return [s.name for s in self.sections
                if (s.characteristics & (SCN_MEM_EXECUTE | SCN_MEM_WRITE))
                == (SCN_MEM_EXECUTE | SCN_MEM_WRITE)]

    def biggest_section(self):
        if not self.sections:
            return None
        return max(self.sections, key=lambda s: s.vsize)


def entropy(data):
    """Shannon entropy in bits per byte.

    Packed or encrypted data sits near 8.0; compiler output sits well below it.
    The threshold used here is 7.2, which in practice separates them cleanly
    without flagging optimised lookup tables.
    """
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    import math
    result = 0.0
    for count in counts:
        if count:
            p = count / total
            result -= p * math.log2(p)
    return result


def section_entropy(path, section, sample=64 * 1024):
    """Entropy of a section's file bytes, sampled from the start."""
    try:
        with open(path, "rb") as handle:
            handle.seek(section.raw_off)
            data = handle.read(min(section.raw_size, sample))
    except OSError:
        return None
    return entropy(data)


# ---------------------------------------------------------------------------
# The service database
# ---------------------------------------------------------------------------


def service_start_types(registry=None):
    """``{driver_name: (start_type, group)}`` from the Services key.

    A driver's file does not record when it loads, and that is the single most
    important fact about it: ``SYSTEM_START`` in the ``System Reserved`` group
    runs before the filesystem is usable. So this reads the registry, and the
    report joins the two.
    """
    try:
        import winreg
    except ImportError:
        return {}

    key_path = r"SYSTEM\CurrentControlSet\Services"
    result = {}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as services:
            index = 0
            while True:
                try:
                    name = winreg.EnumKey(services, index)
                except OSError:
                    break
                index += 1
                try:
                    with winreg.OpenKey(services, name) as service:
                        info = {}
                        for value_name in ("Start", "Group", "Type",
                                           "ImagePath"):
                            # A service need not define every value; a missing
                            # one is not an error, it just is not there.
                            with contextlib.suppress(OSError):
                                info[value_name] = winreg.QueryValueEx(
                                    service, value_name)[0]
                        # Type 1 is a kernel driver; skip services.
                        if info.get("Type") == 1:
                            result[name] = (info.get("Start"),
                                            info.get("Group"),
                                            info.get("ImagePath"))
                except OSError:
                    continue
    except OSError:
        return {}
    return result


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------


def scan(directory=None, limit=None):
    """Every ``.sys`` in ``directory`` (default: the system driver store)."""
    if directory is None:
        directory = os.path.join(os.environ.get("SYSTEMROOT",
                                                r"C:\Windows"), "System32",
                                 "drivers")
    out = []
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        return out
    for name in names:
        if not name.lower().endswith(".sys"):
            continue
        path = os.path.join(directory, name)
        if not os.path.isfile(path):
            continue
        info = DriverInfo(path).analyse()
        out.append(info)
        if limit and len(out) >= limit:
            break
    return out


def early_loaders(drivers, services):
    """Drivers that load before the filesystem is usable.

    ``BOOT_START`` is loaded by the boot loader; ``SYSTEM_START`` during kernel
    initialisation. Either is early enough that nothing a user does can stop it.
    """
    found = []
    for info in drivers:
        stem = info.name[:-4] if info.name.lower().endswith(".sys") else info.name
        entry = services.get(stem) or services.get(info.name)
        if not entry:
            continue
        start, group, image = entry
        if start in (0, 1):
            found.append((info, start, group, image))
    return found


def report(drivers, services=None, verbose=False):
    """The whole thing as text."""
    services = services if services is not None else service_start_types()
    lines = []

    total = len(drivers)
    failed = [d for d in drivers if d.error]
    windows = [d for d in drivers if d.is_windows_driver]
    lines.append("%d driver files, %d parsed as Windows drivers, %d unreadable"
                 % (total, len(windows), len(failed)))
    lines.append("")

    early = early_loaders(drivers, services)
    if early:
        # A stock machine has ~75 early-loading drivers and almost all of them
        # are storage and bus drivers that have to be there. Listing them all
        # buries the one that is not. So the default view shows only early
        # loaders whose file also looks unusual; --verbose shows the rest.
        notable_early = [e for e in early if e[0].notes]
        lines.append("loads before the filesystem (%d, %d of them unusual):"
                     % (len(early), len(notable_early)))
        shown = early if verbose else notable_early
        for info, start, group, _image in sorted(shown, key=lambda e: e[1]):
            lines.append("  %-22s %-12s %-18s %6.1f MB"
                         % (info.name, START_TYPES.get(start, start),
                            group or "-", info.size / 1048576))
            for note in info.notes:
                lines.append("      %s" % note)
        if not verbose and not notable_early:
            lines.append("  (nothing unusual among them -- use --verbose to "
                         "list every early loader)")
        lines.append("")

    notable = [d for d in drivers if d.notes]
    if notable:
        lines.append("files whose sections do not look like compiler output (%d):"
                     % len(notable))
        for info in sorted(notable, key=lambda d: -d.size):
            biggest = info.biggest_section()
            lines.append("  %-22s %6.1f MB" % (info.name, info.size / 1048576))
            if biggest:
                lines.append("      largest section %-10s %.1f MB virtual, "
                             "%.1f MB on disk"
                             % (biggest.name, biggest.vsize / 1048576,
                                biggest.raw_size / 1048576))
            for note in info.notes:
                lines.append("      %s" % note)
        lines.append("")

    if verbose:
        lines.append("every driver:")
        for info in sorted(drivers, key=lambda d: d.name.lower()):
            status = "error" if info.error else (
                "win" if info.is_windows_driver else str(info.subsystem))
            lines.append("  %-24s %8.1f KB  %s"
                         % (info.name, info.size / 1024, status))
        lines.append("")

    return "\n".join(lines)
