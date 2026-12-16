"""Download the Alpine packages the guest needs, so it needs no network.

Why
---
The guest can reach the mirror but cannot finish an ``apk add``: the index
downloads and then every package fetch reports "temporary error", which is what
QEMU's user-mode networking behind a TLS-intercepting proxy produces. Rather
than debug that, the host fetches the packages and the guest installs from the
disk it already has -- which is also more honest about what is being tested.

Why not a fixed list
--------------------
A hand-written list of packages is wrong within a release and silently short by
one on the day it matters. The index is authoritative: parse the dependencies,
walk the closure, download.

Usage::

    python tools/fetch_apk.py               # into ../linux/apk
    python tools/fetch_apk.py --check
"""

import argparse
import io
import pathlib
import re
import sys
import tarfile
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
PROJECT = HERE.parent
DEFAULT_OUT = PROJECT.parent / "linux" / "apk"

MIRROR = "https://dl-cdn.alpinelinux.org/alpine"
RELEASE = "v3.20"
ARCH = "x86_64"
REPOSITORIES = ("main", "community")

#: Everything the guest installs. pytest is not a package here -- Alpine keeps
#: it in community under ``py3-pytest``.
ROOTS = (
    "gcc", "musl-dev", "binutils", "python3", "py3-pytest", "py3-packaging",
)


def fetch(url, timeout=300):
    request = urllib.request.Request(url, headers={"User-Agent": "emu-efi"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def parse_index(blob):
    """``{package: {...}}`` from an APKINDEX tarball."""
    packages = {}
    with tarfile.open(fileobj=io.BytesIO(blob)) as archive:
        member = next((m for m in archive.getmembers() if m.name == "APKINDEX"),
                      None)
        if member is None:
            return packages
        text = archive.extractfile(member).read().decode("utf-8", "replace")

    for block in text.split("\n\n"):
        entry, key = {}, None
        for line in block.splitlines():
            if len(line) > 1 and line[1] == ":":
                key = line[0]
                entry[key] = line[2:]
            elif key and line.startswith(" "):
                entry[key] = entry[key] + " " + line.strip()
        name = entry.get("P")
        if name:
            packages[name] = {
                "version": entry.get("V", ""),
                "depends": _split_depends(entry.get("D", "")),
                "provide": _split_depends(entry.get("p", "")),
                "repo": entry.get("_repo", ""),
            }
    return packages


def _split_depends(text):
    """Plain package names from an APKINDEX ``D:`` field.

    The field packs constraints -- ``so:libc.musl-x86_64.so.1``,
    ``cmd:sh``, ``!pkg``, version comparisons. Only the ``!`` (conflict) and
    ``cmd:``/``so:`` virtual forms are irrelevant to a download list; the rest
    reduce to a name.
    """
    names = []
    for token in re.split(r"[\s,]+", text or ""):
        token = token.strip()
        if not token or token.startswith("!"):
            continue
        token = token.split("=")[0].split("<")[0].split(">")[0].split("~")[0]
        # ``so:`` and ``cmd:`` are soname/applet dependencies. They are real
        # requirements and must be resolved through the index's ``p:`` provide
        # list; skipping them produced a package set that installed gcc but
        # left python3 short of libreadline and libsqlite.
        if not token:
            continue
        names.append(token)
    return names


def resolve(index, roots):
    """Every package ``roots`` needs, transitively, as ``{name: version}``."""
    # ``so:`` and ``cmd:`` dependencies name a capability, not a package, and
    # the only way to satisfy one is the index's ``p:`` field. Building the
    # map once is what makes python3's libreadline and libsqlite requirements
    # resolvable -- without it they were reported as "could not fetch" and the
    # installation stopped two packages short.
    provider = {}
    for name, entry in index.items():
        for provided in entry["provide"]:
            provider.setdefault(provided.split("=")[0], name)

    # ``seen`` holds every name already queued or satisfied. Without it a
    # genuine cycle in the metadata -- python3 depends on a library whose
    # provider depends back on python3 -- re-queues the same names forever, and
    # the walk ends in a MemoryError rather than in a package list.
    wanted, seen, pending = {}, set(roots), list(roots)
    while pending:
        name = pending.pop()
        real, entry = name, index.get(name)
        if entry is None:
            real = provider.get(name)
            entry = index.get(real) if real else None
        if entry is None:
            continue
        wanted[real] = entry["version"]
        for dependency in entry["depends"]:
            if dependency not in seen:
                seen.add(dependency)
                pending.append(dependency)
    return wanted


def _write_repository_index(out, indexes, merged):
    """Give the guest a real apk repository, not a bag of files.

    ``apk add /apk/*.apk`` treats each file as a standalone package and then
    resolves its ``so:`` requirements against *repositories* -- of which there
    are none -- so it fails on capability names that a proper index would
    satisfy. Writing an ``APKINDEX`` beside the files turns the directory into
    a repository: ``apk add --repository /apk gcc`` then resolves normally.

    The index is a tar of the per-package ``.PKGINFO`` files, which is the
    format the mirror serves.
    """
    import tarfile as _tarfile

    members = []
    for name, version in sorted(merged.items()):
        apk = out / ("%s-%s.apk" % (name, version))
        if not apk.exists():
            continue
        try:
            info = _pkginfo(apk)
        except Exception:                          # noqa: BLE001
            continue
        members.append(info)

    if not members:
        return
    index_path = out / "APKINDEX"
    with open(index_path, "w", encoding="utf-8") as handle:
        handle.write("\n\n".join(members))
    archive = out / "APKINDEX.tar.gz"
    import gzip as _gzip

    raw = io.BytesIO()
    with _tarfile.open(fileobj=raw, mode="w") as tar:
        data = index_path.read_bytes()
        info = _tarfile.TarInfo("APKINDEX")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    archive.write_bytes(_gzip.compress(raw.getvalue()))


def _pkginfo(apk):
    """The APKINDEX block for one package, read from the package itself."""
    with tarfile.open(apk) as archive:
        name = next((m for m in archive.getnames() if m.endswith(".PKGINFO")),
                    None)
        if name is None:
            return ""
        text = archive.extractfile(name).read().decode("utf-8", "replace")
    out = ["C:Q1placeholder"]
    for line in text.splitlines():
        if line.startswith("pkgname = "):
            out.append("P:" + line.split("= ", 1)[1])
        elif line.startswith("pkgver = "):
            out.append("V:" + line.split("= ", 1)[1])
        elif line.startswith("depend = "):
            out.append("D:" + line.split("= ", 1)[1])
        elif line.startswith("provides = "):
            out.append("p:" + line.split("= ", 1)[1])
        elif line.startswith("arch = "):
            out.append("A:" + line.split("= ", 1)[1])
        elif line.startswith("size = "):
            out.append("I:" + line.split("= ", 1)[1])
    return "\n".join(out)


def package_url(name, version, indexes_by_repo):
    """Where a package file lives, given the version the index reports."""
    for repo in REPOSITORIES:
        if name in indexes_by_repo.get(repo, {}):
            filename = "%s-%s.apk" % (name, version)
            return "%s/%s/%s/%s/%s" % (MIRROR, RELEASE, repo, ARCH, filename)
    return None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--proxy", default=None)
    args = parser.parse_args(argv)

    out = pathlib.Path(args.out)
    if args.check:
        apks = sorted(out.glob("*.apk")) if out.exists() else []
        print("packages : %d" % len(apks))
        print("directory: %s" % out)
        return 0 if apks else 1

    if args.proxy:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": args.proxy,
                                         "https": args.proxy}))
        urllib.request.install_opener(opener)

    out.mkdir(parents=True, exist_ok=True)
    indexes = {}
    for repo in REPOSITORIES:
        url = "%s/%s/%s/%s/APKINDEX.tar.gz" % (MIRROR, RELEASE, repo, ARCH)
        print("index %s" % repo)
        indexes[repo] = parse_index(fetch(url))

    merged = {}
    for repo in REPOSITORIES:
        for name, entry in indexes[repo].items():
            entry["repo"] = repo
            merged.setdefault(name, entry)

    wanted = resolve(merged, ROOTS)
    print("%d packages in the closure" % len(wanted))

    missing, downloaded = [], 0
    for name, version in sorted(wanted.items()):
        target = out / ("%s-%s.apk" % (name, version))
        if target.exists():
            continue
        url = package_url(name, version, indexes)
        if url is None:
            missing.append(name)
            continue
        try:
            target.write_bytes(fetch(url, timeout=600))
            downloaded += 1
            print("  %-32s %s" % (name, version))
        except Exception as exc:                    # noqa: BLE001
            missing.append("%s (%s)" % (name, exc))

    _write_repository_index(out, indexes, merged)

    print("\ndownloaded %d, already present %d"
          % (downloaded, len(list(out.glob("*.apk"))) - downloaded))
    if missing:
        print("could not fetch: %s" % ", ".join(missing))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
