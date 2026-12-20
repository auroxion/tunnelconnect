#!/usr/bin/env python3
"""Fetch, verify and lay out the core binaries a release carries.

Reads ``packaging/cores.json``, downloads each pinned archive, checks the
archive hash, extracts only the listed members, checks each member's hash, and
writes them to ``vendor/cores/<platform>/`` with a ``MANIFEST.txt`` beside them
saying where every file came from.

Standard library only, so it runs on a bare CI image without a virtualenv.
Nothing is fetched at first run of the app: this is a build step.

    python3 scripts/fetch-cores.py --platform linux-x64
    python3 scripts/fetch-cores.py --platform all --check-only
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MANIFEST = ROOT / "packaging" / "cores.json"
DEFAULT_DEST = ROOT / "vendor" / "cores"
PLATFORMS = ("linux-x64", "windows-x64")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download(url: str, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    request = urllib.request.Request(url, headers={"User-Agent": "tunnelconnect-build"})
    with urllib.request.urlopen(request, timeout=120) as response, target.open("wb") as handle:
        shutil.copyfileobj(response, handle)


def extract_member(archive: Path, member: str, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as bundle:
            with bundle.open(member) as source, destination.open("wb") as handle:
                shutil.copyfileobj(source, handle)
        return
    with tarfile.open(archive) as bundle:
        source = bundle.extractfile(member)
        if source is None:
            raise SystemExit(f"{archive.name} has no member {member}")
        with source, destination.open("wb") as handle:
            shutil.copyfileobj(source, handle)


def fetch_platform(spec: dict, platform: str, dest: Path, cache: Path, check_only: bool) -> int:
    """Lay out one platform's cores. Returns the number of files written."""
    target_dir = dest / platform
    written = 0
    manifest_lines = [f"# tunnelconnect bundled cores ({platform})", ""]
    for core in spec["cores"]:
        entry = core["platforms"].get(platform)
        if entry is None:
            raise SystemExit(f"{core['name']} has no {platform} build in cores.json")
        archive = cache / Path(entry["url"]).name

        # Where each listed file belongs: the binaries at the top of the
        # platform folder, the licence texts they came with in licenses/.
        wanted = [(target_dir / member["as"], member) for member in entry["members"]]
        wanted += [(target_dir / "licenses" / licence["as"], licence)
                   for licence in entry.get("licenses", [])]

        if check_only:
            for path, member in wanted:
                if not path.exists():
                    raise SystemExit(f"missing {path}; run without --check-only to fetch it")
                actual = sha256_file(path)
                if actual != member["sha256"]:
                    raise SystemExit(f"{path} has hash {actual}, expected {member['sha256']}")
                written += 1
            continue

        if not archive.exists():
            print(f"fetching {entry['url']}")
            download(entry["url"], archive)
        actual_archive = sha256_file(archive)
        if actual_archive != entry["archive_sha256"]:
            raise SystemExit(
                f"{archive.name} has hash {actual_archive}, expected {entry['archive_sha256']}; "
                "refusing to build a release from an archive that does not match cores.json"
            )

        for member in entry["members"]:
            destination = target_dir / member["as"]
            extract_member(archive, member["path"], destination)
            actual = sha256_file(destination)
            if actual != member["sha256"]:
                raise SystemExit(f"{destination} has hash {actual}, expected {member['sha256']}")
            if member.get("executable"):
                destination.chmod(destination.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            written += 1
            manifest_lines.append(
                f"{member['as']}  sha256:{member['sha256']}  {core['name']} {core['version']}  {entry['url']}"
            )

        # The licence each core ships with, taken from the same verified archive
        # as the binary it covers, so a release never carries a text that does
        # not belong to the build beside it.
        for licence in entry.get("licenses", []):
            destination = target_dir / "licenses" / licence["as"]
            extract_member(archive, licence["path"], destination)
            actual = sha256_file(destination)
            if actual != licence["sha256"]:
                raise SystemExit(f"{destination} has hash {actual}, expected {licence['sha256']}")
            written += 1
            manifest_lines.append(
                f"licenses/{licence['as']}  sha256:{licence['sha256']}  {core['name']} {core['version']}  {entry['url']}"
            )

    if not check_only:
        (target_dir / "MANIFEST.txt").write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")
        (target_dir / "cores.json").write_text(json.dumps(spec, indent=2) + "\n", encoding="utf-8")
    print(f"{platform}: {written} file(s) verified in {target_dir}")
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--platform", default="all", choices=(*PLATFORMS, "all"))
    parser.add_argument("--dest", type=Path, default=DEFAULT_DEST, help="where the cores are laid out")
    parser.add_argument("--cache", type=Path, default=ROOT / ".cache" / "cores", help="downloaded archives")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST, help="the pinned core list")
    parser.add_argument("--check-only", action="store_true", help="verify what is on disk, fetch nothing")
    args = parser.parse_args(argv)

    spec = json.loads(args.manifest.read_text(encoding="utf-8"))
    platforms = PLATFORMS if args.platform == "all" else (args.platform,)
    for platform in platforms:
        fetch_platform(spec, platform, args.dest, args.cache, args.check_only)
    return 0


if __name__ == "__main__":
    sys.exit(main())
