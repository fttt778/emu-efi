"""Refresh the vendored EDK2 headers under ``tests/spec``.

The test suite compares ``emuefi/api.py`` against the firmware interface
headers, which is the only check here that does not share the catalogue's
assumptions. Those headers are vendored rather than fetched at test time: a
suite that needs the network to know whether an offset is right will be
skipped exactly when it matters.

This script is how they get there. It is not run by the tests.

Usage::

    python tools/fetch_spec_headers.py            # download
    python tools/fetch_spec_headers.py --check    # verify the vendored set
"""

import argparse
import hashlib
import pathlib
import sys
import urllib.error
import urllib.request

BASE = "https://raw.githubusercontent.com/tianocore/edk2/master"
DESTINATION = pathlib.Path(__file__).resolve().parent.parent / "tests" / "spec"

#: Where each vendored header comes from, relative to ``BASE``. Kept in sync
#: with ``tests.speccheck.VENDORED`` by the test that checks that list.
SOURCES = {
    "Base.h": "MdePkg/Include/Base.h",
    "ProcessorBind.h": "MdePkg/Include/X64/ProcessorBind.h",
    "UefiSpec.h": "MdePkg/Include/Uefi/UefiSpec.h",
    "UefiBaseType.h": "MdePkg/Include/Uefi/UefiBaseType.h",
    "UefiMultiPhase.h": "MdePkg/Include/Uefi/UefiMultiPhase.h",
    "DevicePath.h": "MdePkg/Include/Protocol/DevicePath.h",
    "FileInfo.h": "MdePkg/Include/Guid/FileInfo.h",
    "GlobalVariable.h": "MdePkg/Include/Guid/GlobalVariable.h",
    "GraphicsOutput.h": "MdePkg/Include/Protocol/GraphicsOutput.h",
    "LoadImage.h": "MdePkg/Include/Protocol/LoadedImage.h",
    "SimpleFileSystem.h": "MdePkg/Include/Protocol/SimpleFileSystem.h",
    "SimpleNetwork.h": "MdePkg/Include/Protocol/SimpleNetwork.h",
    "SimpleTextIn.h": "MdePkg/Include/Protocol/SimpleTextIn.h",
    "SimpleTextOut.h": "MdePkg/Include/Protocol/SimpleTextOut.h",
}


def fetch(url, timeout=30):
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return response.read()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="report what is present without downloading")
    parser.add_argument("--proxy", default=None,
                        help="proxy URL, e.g. http://127.0.0.1:10808")
    args = parser.parse_args(argv)

    DESTINATION.mkdir(parents=True, exist_ok=True)
    if args.proxy:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": args.proxy,
                                         "https": args.proxy}))
        urllib.request.install_opener(opener)

    missing, present = [], []
    for name, path in sorted(SOURCES.items()):
        target = DESTINATION / name
        if args.check:
            (present if target.exists() else missing).append(name)
            continue
        url = "%s/%s" % (BASE, path)
        try:
            data = fetch(url)
        except (urllib.error.URLError, TimeoutError) as exc:
            print("FAIL %-20s %s" % (name, exc))
            missing.append(name)
            continue
        target.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()[:16]
        print("ok   %-20s %7d bytes  sha256:%s" % (name, len(data), digest))
        present.append(name)

    if args.check:
        for name in present:
            print("present %s" % name)
        for name in missing:
            print("MISSING %s" % name)
        return 1 if missing else 0

    if missing:
        print("\n%d header(s) could not be fetched: %s"
              % (len(missing), ", ".join(missing)))
        return 1
    print("\n%d headers in %s" % (len(present), DESTINATION))
    return 0


if __name__ == "__main__":
    sys.exit(main())
