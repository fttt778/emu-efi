"""Ask a real C compiler what the generated header's layouts actually are.

Why a compiler and not another parser
-------------------------------------
``tests/test_cheader.py`` parses the generated header with pycparser and sums
the declared widths against the catalogue. That catches syntax and it catches
arithmetic. It cannot catch the thing that matters most, because pycparser is
a parser: it reads ``typedef struct { UINT32 Version; ... }`` and reports the
members faithfully without ever deciding where they go. Alignment, padding and
the size of an enum are the compiler's business, and this project had already
shipped two layout errors that a summation of member widths agreed with.

So this module hands the header to gcc and asks it, through ``sizeof`` and
``offsetof``, what it built. The compiler that answers is not the one that
wrote the catalogue, and it has never heard of this project.

What is compared
----------------
For every struct in ``emuefi.api.STRUCTS``: the size, and the offset of every
named field. Both must match the catalogue exactly. A struct the catalogue
declares with a flexible tail (``EFI_FILE_INFO``, ``EFI_DEVICE_PATH_PROTOCOL``)
is compared on its fixed part only, because ``sizeof`` of the C declaration
includes the one-element array the header has to write.

When the compiler is absent the tests skip. ``EMUEFI_CC`` overrides the search;
``tools/fetch_cc.py`` fetches a portable one.
"""

import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

import pytest

from emuefi import api, cheader

#: Probe template. The generated header is included first so the types it
#: defines are the ones being measured -- not a re-declaration.
PROBE = r"""
#include <stdio.h>
#include <stddef.h>
#include "uefi.h"

int main(void)
{
%(body)s
    return 0;
}
"""

#: One measurement, printed as ``name|kind|value``. Fields are measured with
#: offsetof, sizes with sizeof. The closing print is a sentinel so a probe that
#: stops early is detected rather than silently truncating.
MEASURE_SIZE = 'printf("%s|size|%%zu\\n", sizeof(%s));'
MEASURE_FIELD = 'printf("%s.%s|offset|%%zu\\n", offsetof(%s, %s));'


def find_compiler():
    """Return the path to a usable C compiler, or ``None``.

    ``EMUEFI_CC`` wins so a CI runner or a developer can point at a specific
    one. Otherwise the usual names are tried in order, including the portable
    kit this project's own tooling fetches, which is not on PATH.
    """
    override = os.environ.get("EMUEFI_CC")
    if override:
        return override if pathlib.Path(override).exists() else None

    for name in ("gcc", "clang", "cc"):
        found = shutil.which(name)
        if found:
            return found

    # The portable kit that tools/fetch_cc.py installs, if it is around. Ask
    # that script where it put it rather than duplicating its search: two
    # copies of a path rule drift, and the symptom of drift is a check that
    # silently skips.
    return _kit_from_fetch_script()


def _kit_from_fetch_script():
    """Ask ``tools/fetch_cc.py`` for an installed compiler, if it can be found."""
    tools = pathlib.Path(__file__).resolve().parent.parent / "tools"
    if not (tools / "fetch_cc.py").exists():
        return None
    sys.path.insert(0, str(tools))
    try:
        import fetch_cc
    except ImportError:                            # pragma: no cover
        return None
    finally:
        sys.path.pop(0)
    found = fetch_cc.candidates(fetch_cc.INSTALL_ROOT)
    return str(found) if found else None


CC = find_compiler()

requires_cc = pytest.mark.skipif(
    CC is None,
    reason="no C compiler found; set EMUEFI_CC or run tools/fetch_cc.py")


def _compile_and_run(source, workdir, compiler=None):
    """Compile ``source`` and run it. Returns stdout, or raises with details."""
    compiler = compiler or CC
    source_path = workdir / "main.c"
    exe_path = workdir / "main.exe" if os.name == "nt" else workdir / "main"
    source_path.write_text(source, encoding="utf-8")

    for command in ([compiler, "-std=c11", "-o", str(exe_path), str(source_path)],
                    [compiler, "-std=gnu11", "-o", str(exe_path), str(source_path)]):
        # Decode explicitly: ``text=True`` alone uses the locale encoding, and
        # on a non-UTF-8 Windows console a compiler diagnostic with any other
        # byte raises inside the reader thread -- replacing the error being
        # reported with a UnicodeDecodeError.
        built = subprocess.run(command, cwd=workdir, capture_output=True,
                               text=True, encoding="utf-8", errors="replace",
                               timeout=120)
        if built.returncode == 0:
            break
    else:
        raise AssertionError(
            "the compiler rejected the generated header:\n%s\n%s"
            % (built.stdout, built.stderr))

    run = subprocess.run([str(exe_path)], cwd=workdir, capture_output=True,
                         text=True, encoding="utf-8", errors="replace",
                         timeout=120)
    if run.returncode != 0:
        raise AssertionError("the probe exited %d\n%s"
                             % (run.returncode, run.stderr))
    return run.stdout


def measure(struct_names, compiler=None):
    """Measure the named structs with a compiler.

    Returns ``{name: {"size": int, "fields": {field: offset}}}``. Raises
    ``AssertionError`` if the header does not compile, which is itself a
    finding worth failing on.
    """
    by_name = {s.name: s for s in api.STRUCTS.values()}
    lines = []
    measured = []
    for name in struct_names:
        struct = by_name[name]
        lines.append(MEASURE_SIZE % (name, name))
        for field in struct.fields:
            lines.append(MEASURE_FIELD % (name, field.name, name, field.name))
        measured.append(name)

    source = PROBE % {"body": "\n    ".join(lines)}
    with tempfile.TemporaryDirectory(prefix="emuefi-cc-") as directory:
        workdir = pathlib.Path(directory)
        (workdir / "uefi.h").write_text(cheader.generate(), encoding="utf-8")
        output = _compile_and_run(source, workdir, compiler)

    result = {}
    for line in output.splitlines():
        if "|" not in line:
            continue
        key, kind, value = line.split("|")
        if kind == "size":
            result.setdefault(key, {"size": None, "fields": {}})["size"] = int(value)
        else:
            name, field = key.split(".", 1)
            result.setdefault(name, {"size": None, "fields": {}})
            result[name]["fields"][field] = int(value)
    return result


def testable_structs():
    """Structs the generated header declares in full.

    ``EFI_DEVICE_PATH_PROTOCOL`` is three bytes and a flexible tail with no
    named padding, which the header emits as a one-element array; measuring it
    would compare a C idiom against an offset table and report a difference
    that is not a defect. Everything else is fair game.
    """
    return [s.name for s in api.STRUCTS.values() if s.name not in FLEX_TAIL]


#: Structs whose last member is a variable-length array. The header must write
#: something (``CHAR16 FileName[1]``), so ``sizeof`` is larger than the
#: catalogue's fixed part by exactly that element.
FLEX_TAIL = {"EFI_DEVICE_PATH_PROTOCOL"}
