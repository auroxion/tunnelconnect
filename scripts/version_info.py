"""The version resource a Windows build carries, written from the one version.

PyInstaller embeds a version resource only when the spec hands it a file, and a
frozen exe without one shows nothing in its file properties: no version, no
publisher, no product name. Support cannot tell two builds apart that way, and
Windows' own "Apps & features" list shows a blank version for the app.

The file is written at build time from ``src/tunnelconnect/__init__.py``, so the
resource cannot drift from the version the app reports. PyInstaller accepts the
plain ``key=value`` form below; everything not named here is filled in with
sensible defaults by PyInstaller itself.
"""

from __future__ import annotations

import re
from pathlib import Path

#: Where the version lives. The same line both build scripts read.
VERSION_SOURCE = Path("src") / "tunnelconnect" / "__init__.py"

_VERSION_LINE = re.compile(r'^__version__ = "([^"]+)"', re.MULTILINE)

_TEMPLATE = """\
# UTF-8
CompanyName={company}
FileDescription={description}
FileVersion={file_version}
InternalName={internal_name}
LegalCopyright={copyright}
OriginalFilename={original_filename}
ProductName=TunnelConnect
ProductVersion={file_version}
"""


def read_version(root: Path) -> str:
    """The app version, from the only place that holds it."""
    text = (Path(root) / VERSION_SOURCE).read_text(encoding="utf-8")
    match = _VERSION_LINE.search(text)
    if match is None:
        raise SystemExit(f"no __version__ line in {Path(root) / VERSION_SOURCE}")
    return match.group(1)


def _four_part(version: str) -> str:
    """A version Windows accepts in a resource: four numbers, nothing else.

    ``1.1.0`` becomes ``1.1.0.0``. A suffix such as ``-rc1`` is dropped rather
    than guessed at, because the resource holds numbers only.
    """
    numbers: list[int] = []
    for piece in re.split(r"[.\-+]", version.strip())[:4]:
        digits = re.match(r"\d+", piece)
        numbers.append(int(digits.group()) if digits else 0)
    while len(numbers) < 4:
        numbers.append(0)
    return ".".join(str(number) for number in numbers[:4])


def write_version_file(
    destination: Path,
    version: str,
    *,
    description: str = "TunnelConnect",
    internal_name: str = "TunnelConnect",
    original_filename: str = "TunnelConnect.exe",
    company: str = "AUROXION",
    copyright_text: str = "Copyright (C) 2026 AUROXION",
) -> Path:
    """Write a PyInstaller version resource and return its path."""
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        _TEMPLATE.format(
            company=company,
            description=description,
            file_version=_four_part(version),
            internal_name=internal_name,
            copyright=copyright_text,
            original_filename=original_filename,
        ),
        encoding="utf-8",
    )
    return destination
