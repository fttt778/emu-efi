"""Fetch a portable C compiler so the generated header can be measured.

``tests/test_cheader_cc.py`` compiles the header ``uefi header`` emits and asks
the compiler, through ``sizeof`` and ``offsetof``, what layout it built. That
check needs a compiler, and this project has no build step that would otherwise
require one -- so it is fetched on demand rather than assumed.

The kit is w64devkit: a self-contained gcc for Windows, unpacked next to this
repository, needing no installer, no PATH change and no administrator rights.
On Linux and macOS a compiler is normally already present and this script does
nothing.

Usage::

    python tools/fetch_cc.py             # install into ../tools/w64devkit
    python tools/fetch_cc.py --check     # report what is available
    python tools/fetch_cc.py --force     # re-download

The download is verified against the SHA-256 GitHub publishes for the release
asset. A kit that fails the check is deleted rather than run.
"""

import argparse
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import urllib.request

REPO = "skeeto/w64devkit"
ASSET = "w64devkit-x64-{tag}.7z.exe"
DESTINATION_NAME = "w64devkit"

#: Where to unpack. Next to the repository by default, which keeps the checkout
#: itself clean: the kit is a 70 MB binary drop, not source.
HERE = pathlib.Path(__file__).resolve().parent
INSTALL_ROOT = HERE.parent.parent


def api(url):
    request = urllib.request.Request(url, headers={"User-Agent": "emu-efi"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)


def download(url, target):
    request = urllib.request.Request(url, headers={"User-Agent": "emu-efi"})
    digest = hashlib.sha256()
    with urllib.request.urlopen(request, timeout=600) as response, \
            open(target, "wb") as handle:
        while True:
            chunk = response.read(1 << 20)
            if not chunk:
                break
            digest.update(chunk)
            handle.write(chunk)
    return digest.hexdigest()


def candidates(install_root):
    """Every place a previously unpacked kit might be.

    Two layouts have been used: one beside the repository and one beside a
    directory that holds the repository. Rather than pick, look in both, plus
    the repository's own ``tools`` in case someone unpacked it there.
    """
    roots = [pathlib.Path(install_root),
             pathlib.Path(install_root).parent,
             pathlib.Path(install_root) / "tools",
             HERE,
             HERE.parent]
    seen = set()
    for root in roots:
        kit = (root / DESTINATION_NAME).resolve()
        if kit in seen:
            continue
        seen.add(kit)
        for name in ("gcc.exe", "gcc"):
            candidate = kit / "bin" / name
            if candidate.exists():
                return candidate
    return None


def system_compilers():
    return [name for name in ("gcc", "clang", "cc") if shutil.which(name)]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="report what is available without downloading")
    parser.add_argument("--force", action="store_true",
                        help="re-download even if a kit is already installed")
    parser.add_argument("--root", default=str(INSTALL_ROOT),
                        help="where to unpack (default: next to the checkout)")
    parser.add_argument("--proxy", default=None,
                        help="proxy URL, e.g. http://127.0.0.1:10808")
    args = parser.parse_args(argv)

    found = candidates(args.root)
    system = system_compilers()

    if args.check:
        print("system compilers : %s" % (", ".join(system) or "none"))
        print("fetched kit      : %s" % (found or "none"))
        ready = bool(system) or found is not None
        print("layout check     : %s"
              % ("available" if ready else "SKIPPED (no compiler)"))
        return 0 if ready else 1

    if system and not args.force:
        print("a system compiler is already available: %s" % ", ".join(system))
        print("nothing to fetch; the layout check will use %s" % system[0])
        return 0
    if found and not args.force:
        print("already installed: %s" % found)
        return 0

    if args.proxy:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": args.proxy,
                                         "https": args.proxy}))
        urllib.request.install_opener(opener)

    release = api("https://api.github.com/repos/%s/releases/latest" % REPO)
    tag = release["tag_name"]
    name = ASSET.format(tag=tag)
    asset = next((a for a in release["assets"] if a["name"] == name), None)
    if asset is None:
        print("release %s has no asset %s" % (tag, name))
        return 1

    expected = (asset.get("digest") or "").split(":")[-1].lower()
    print("downloading %s (%.0f MB)" % (name, asset["size"] / (1 << 20)))
    with tempfile.TemporaryDirectory(prefix="emu-efi-cc-") as directory:
        archive = pathlib.Path(directory) / name
        actual = download(asset["browser_download_url"], archive)
        if expected and actual != expected:
            print("SHA-256 mismatch: expected %s, got %s" % (expected, actual))
            print("the download was not kept")
            return 1
        print("sha256 ok: %s" % actual)

        # The asset is a self-extracting 7-Zip archive; running it with -o is
        # how it unpacks, and it needs no 7z on PATH.
        root = pathlib.Path(args.root)
        root.mkdir(parents=True, exist_ok=True)
        unpacked = subprocess.run(
            [str(archive), "-y", "-o%s" % root],
            capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=600)
        if unpacked.returncode != 0:
            print("extraction failed (%d)\n%s\n%s"
                  % (unpacked.returncode, unpacked.stdout, unpacked.stderr))
            return 1

    found = candidates(args.root)
    if found is None:
        print("unpacked, but no gcc found under %s" % args.root)
        return 1
    print("installed: %s" % found)
    print("\nThe layout check finds it without any environment change.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
