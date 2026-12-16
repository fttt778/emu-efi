"""Fetch QEMU for Windows without an installer or administrator rights.

Why this exists
---------------
One code path in this project needs a Linux host: a compiler whose linker has
no PE emulation, so the image is linked as ELF and converted by objcopy. CI
covers it, but the loop is a push and four minutes of waiting. A local Linux
runtime turns that into seconds.

WSL is the obvious answer and it is not available here: enabling the optional
feature needs administrator rights and a reboot, and this machine must not be
rebooted. QEMU needs neither -- it is a userland program that reads a disk
image, so its whole lifecycle is "unpack a directory, run it, delete the
directory".

Why not the official installer
------------------------------
The Windows build from qemu.weilnetz.de is an NSIS package that requests
elevation even to unpack, and its payload is not a plain archive. The MSYS2
packages are zstd-compressed tar with no such request.

Why the dependency resolution looks unusual
-------------------------------------------
MSYS2's ``mingw64.db`` on this mirror is a partial index: 748 packages, and
``qemu`` is not among them, though the package file is right there in the
directory. The full ``mingw64.files`` index does not list it either. What is
complete is the directory listing, and what is authoritative is each package's
own ``.PKGINFO``. So this resolves dependencies the honest way: read the
directory to learn which versions exist, download a package, read its
``.PKGINFO``, and recurse.

Usage::

    python tools/fetch_qemu.py --check
    python tools/fetch_qemu.py                 # into tools/qemu
    python tools/fetch_qemu.py --root D:/x     # somewhere else
    python tools/fetch_qemu.py --list          # show the closure, download nothing
"""

import argparse
import pathlib
import re
import sys
import tarfile
import urllib.request

MIRROR = "https://repo.msys2.org/mingw/mingw64"
ROOT_PACKAGE = "mingw-w64-x86_64-qemu"

#: Packages QEMU loads at runtime that its ``.PKGINFO`` does not list.
#:
#: MSYS2 leaves the toolchain out of a package's DEPENDS on the assumption that
#: a mingw build environment already has it. A bare unpack does not, and the
#: failure is a bare ``0xC0000135`` from the Windows loader with no name
#: attached -- which is why :func:`missing_imports` exists rather than trust.
EXTRA = (
    "mingw-w64-x86_64-gcc-libs",
    "mingw-w64-x86_64-gcc",
    "mingw-w64-x86_64-libgcc",
    "mingw-w64-x86_64-libstdc++",
    "mingw-w64-x86_64-libwinpthread-git",
    "mingw-w64-x86_64-ncurses",
    "mingw-w64-x86_64-openssl",
)

#: Prefixes and names the Windows loader resolves without help.
SYSTEM_DLLS = frozenset((
    "kernel32.dll", "user32.dll", "advapi32.dll", "shell32.dll", "ole32.dll",
    "oleaut32.dll", "gdi32.dll", "ws2_32.dll", "winmm.dll", "msvcrt.dll",
    "ntdll.dll", "comdlg32.dll", "imm32.dll", "setupapi.dll", "version.dll",
    "netapi32.dll", "userenv.dll", "dwmapi.dll", "uxtheme.dll", "bcrypt.dll",
    "crypt32.dll", "wldap32.dll", "dnsapi.dll", "iphlpapi.dll", "secur32.dll",
    "authz.dll", "psapi.dll", "powrprof.dll", "shlwapi.dll", "winhttp.dll",
    "dbghelp.dll", "msimg32.dll", "dxgi.dll", "hid.dll", "opengl32.dll",
    "gdiplus.dll", "cfgmgr32.dll", "d3d9.dll", "ncrypt.dll", "comctl32.dll",
    "winspool.drv", "dwrite.dll", "rpcrt4.dll", "usp10.dll", "mswsock.dll",
    "bcryptprimitives.dll", "wsock32.dll",
))

DESTINATION_NAME = "qemu"


def api(url, timeout=180):
    request = urllib.request.Request(url, headers={"User-Agent": "emu-efi"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def directory_listing():
    """``{package name: newest matching filename}`` from the mirror's index.

    Newest by the version string's numeric components, because the directory
    holds every build ever published and taking the last alphabetically picks
    ``9.2.3`` over ``11.1.1``.
    """
    html = api("%s/" % MIRROR, timeout=300).decode("utf-8", "replace")
    names = set(re.findall(r'href="(mingw-w64-x86_64-[^"]+?-any\.pkg\.tar\.zst)"',
                           html))
    best = {}
    for filename in names:
        package, version = _split_filename(filename)
        if package is None:
            continue
        if package not in best or _newer(version, best[package][0]):
            best[package] = (version, filename)
    return {name: filename for name, (_v, filename) in best.items()}


def _split_filename(filename):
    m = re.match(r"^(mingw-w64-x86_64-.+?)-(\d[^-]*(?:-\d+)?)-any\.pkg\.tar\.zst$",
                 filename)
    if not m:
        return None, None
    return m.group(1), m.group(2)


def _newer(candidate, current):
    """Compare ``1.2.3-4`` style versions numerically, component by component."""
    def parts(text):
        return [int(chunk) if chunk.isdigit() else chunk
                for chunk in re.split(r"[.\-]", text)]
    a, b = parts(candidate), parts(current)
    for left, right in zip(a, b):
        if left == right:
            continue
        if isinstance(left, int) and isinstance(right, int):
            return left > right
        return str(left) > str(right)
    return len(a) > len(b)


def package_info(blob):
    """``(name, [dependencies])`` from a downloaded package's ``.PKGINFO``."""
    import io

    import zstandard

    data = zstandard.ZstdDecompressor().stream_reader(io.BytesIO(blob)).read()
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for member in archive.getnames():
            if not member.endswith(".PKGINFO"):
                continue
            text = archive.extractfile(member).read().decode("utf-8", "replace")
            name, depends = None, []
            for line in text.splitlines():
                if line.startswith("pkgname ="):
                    name = line.split("=", 1)[1].strip()
                elif line.startswith("depend ="):
                    depends.append(line.split("=", 1)[1].strip())
            return name, depends
    return None, []


def unpack(blob, destination):
    """Extract one package, stripping its leading directory."""
    import io

    import zstandard

    data = zstandard.ZstdDecompressor().stream_reader(io.BytesIO(blob)).read()
    count = 0
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for member in archive:
            parts = member.name.split("/")
            if len(parts) < 2:
                continue
            member.name = "/".join(parts[1:])
            if member.isfile() or member.isdir():
                archive.extract(member, destination, filter="data")
                count += 1
    return count


def resolve(listing, fetch=api, log=print):
    """Download ``ROOT_PACKAGE`` and everything it needs, one at a time.

    Dependencies come from each package's own ``.PKGINFO``, which is the only
    complete answer available: the mirror's indexes do not list every package.

    Yields ``(name, filename, blob)``. The blob is always real: the dependency
    list cannot be known without it, so there is no "resolve without
    downloading" mode. ``--list`` downloads and discards.
    """
    pending = [ROOT_PACKAGE, *EXTRA]
    done = set()
    while pending:
        name = pending.pop()
        if name in done:
            continue
        if name not in listing:
            log("  missing from the mirror: %s" % name)
            done.add(name)
            continue
        filename = listing[name]
        log("  %-46s %s" % (name.replace("mingw-w64-x86_64-", ""), filename))
        blob = fetch("%s/%s" % (MIRROR, filename), timeout=1200)
        yield name, filename, blob
        _info_name, depends = package_info(blob)
        done.add(name)
        for dependency in depends:
            if dependency not in done:
                pending.append(dependency)


def imported_dlls(pe_path):
    """The DLL names in a PE file's import table."""
    import struct

    data = pathlib.Path(pe_path).read_bytes()
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    coff = e_lfanew + 4
    section_count = struct.unpack_from("<H", data, coff + 2)[0]
    optional_size = struct.unpack_from("<H", data, coff + 16)[0]
    optional = coff + 20
    import_rva = struct.unpack_from("<I", data, optional + 112 + 8)[0]

    sections, base = [], optional + optional_size
    for index in range(section_count):
        offset = base + index * 40
        vsize, vaddr, rawsize, rawoff = struct.unpack_from("<IIII", data, offset + 8)
        sections.append((vaddr, max(vsize, rawsize), rawoff))

    def to_offset(rva):
        for vaddr, size, rawoff in sections:
            if vaddr <= rva < vaddr + size:
                return rawoff + (rva - vaddr)
        return None

    names, cursor = [], to_offset(import_rva)
    while cursor:
        entry = data[cursor:cursor + 20]
        if len(entry) < 20 or entry == b"\x00" * 20:
            break
        name_rva = struct.unpack_from("<I", entry, 12)[0]
        if not name_rva:
            break
        offset = to_offset(name_rva)
        names.append(data[offset:data.index(b"\x00", offset)].decode("latin-1"))
        cursor += 20
    return names


def missing_imports(exe, directory=None):
    """Which of ``exe``'s imports the Windows loader cannot resolve.

    The whole reason this function exists: Windows reports a missing DLL as
    ``0xC0000135`` with no name. Finding out *which* one by bisecting a
    two-hundred-DLL directory is what cost an afternoon here, so the answer is
    computed instead: read the import table, drop what is present in the
    package directory and what Windows supplies itself, and report the rest.

    Only the top level is checked -- a missing second-level import shows up as
    the first level failing to load, which is a different diagnostic.
    """
    directory = pathlib.Path(directory or pathlib.Path(__file__).resolve().parent
                             / DESTINATION_NAME / "bin")
    present = {item.name.lower() for item in directory.iterdir() if item.is_file()}
    system_root = pathlib.Path(
        __import__("os").environ.get("SystemRoot", r"C:\Windows")) / "system32"

    unresolved = []
    for name in imported_dlls(exe):
        low = name.lower()
        if low.startswith(("api-ms-win-", "ext-ms-")):
            continue
        if low in present or low in SYSTEM_DLLS:
            continue
        if (system_root / name).exists():
            continue
        unresolved.append(name)
    return unresolved


def installed(root):
    for name in ("qemu-system-x86_64.exe", "qemu-system-x86_64"):
        candidate = pathlib.Path(root) / "bin" / name
        if candidate.exists():
            return candidate
    return None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=None,
                        help="where to unpack (default: tools/qemu)")
    parser.add_argument("--check", action="store_true",
                        help="report what is installed without downloading")
    parser.add_argument("--list", action="store_true",
                        help="print the dependency closure without downloading")
    parser.add_argument("--force", action="store_true",
                        help="re-download even if already installed")
    parser.add_argument("--proxy", default=None,
                        help="proxy URL, e.g. http://127.0.0.1:10808")
    args = parser.parse_args(argv)

    root = pathlib.Path(args.root or (pathlib.Path(__file__).resolve().parent
                                      / DESTINATION_NAME))
    found = installed(root)

    if args.check:
        print("qemu system binary : %s" % (found or "none"))
        print("root               : %s" % root)
        return 0 if found else 1

    if found and not args.force:
        print("already installed: %s" % found)
        return 0

    if args.proxy:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": args.proxy,
                                         "https": args.proxy}))
        urllib.request.install_opener(opener)

    print("reading the mirror index")
    listing = directory_listing()
    print("%d packages available" % len(listing))

    if args.list:
        seen = set()
        for name, _filename, _blob in resolve(listing):
            seen.add(name)
        print("\n%d packages in the closure" % len(seen))
        return 0

    root.mkdir(parents=True, exist_ok=True)
    count = 0
    for _name, _filename, blob in resolve(listing):
        count += 1
        if blob:
            unpack(blob, root)

    found = installed(root)
    if found is None:                                # pragma: no cover
        print("\n%d packages unpacked, but no qemu-system binary under %s"
              % (count, root))
        return 1
    print("\n%d packages unpacked" % count)

    # Verify by reading the import table, not by running the binary. A missing
    # DLL makes Windows exit with 0xC0000135 and no name, which is a bad error
    # message and a worse debugging session; this names it.
    unresolved = missing_imports(found)
    if unresolved:
        print("\nstill missing:")
        for name in unresolved:
            print("  %s" % name)
        print("\nInstall the package that ships these, then re-run with --force.")
        return 1

    print("all imports resolve")
    print("installed: %s" % found)
    print("Nothing was added to PATH and there is nothing to uninstall: "
          "delete the directory.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
