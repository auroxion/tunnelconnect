"""The version resource a Windows build carries, written from the one version.

PyInstaller embeds a version resource only when the spec hands it a file, and a
frozen exe without one shows nothing in its file properties: no version, no
publisher, no product name. Support cannot tell two builds apart that way, and
Windows' own "Apps & features" list shows a blank version for the app.

The file is written at build time from ``src/tunnelconnect/__init__.py``, so the
resource cannot drift from the version the app reports. PyInstaller reads the
file as a Python ``VSVersionInfo`` expression, so it is written as one and
parsed here before it is handed over: a bad value fails the build with a clear
message instead of PyInstaller's "failed to deserialize".
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

#: Where the version lives. The same line both build scripts read.
VERSION_SOURCE = Path("src") / "tunnelconnect" / "__init__.py"

_VERSION_LINE = re.compile(r'^__version__ = "([^"]+)"', re.MULTILINE)

_TEMPLATE = """\
# UTF-8
VSVersionInfo(
  ffi=FixedFileInfo(
    filevers={four},
    prodvers={four},
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo([
      StringTable('040904B0', [
{strings}
      ])
    ]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"""


def read_version(root: Path) -> str:
    """The app version, from the only place that holds it."""
    text = (Path(root) / VERSION_SOURCE).read_text(encoding="utf-8")
    match = _VERSION_LINE.search(text)
    if match is None:
        raise SystemExit(f"no __version__ line in {Path(root) / VERSION_SOURCE}")
    return match.group(1)


def _four_part(version: str) -> tuple[int, int, int, int]:
    """A version Windows accepts in a resource: four numbers, nothing else.

    ``1.1.0`` becomes ``1, 1, 0, 0``. A suffix such as ``-rc1`` is dropped
    rather than guessed at, because the resource holds numbers only.
    """
    numbers: list[int] = []
    for piece in re.split(r"[.\-+]", version.strip())[:4]:
        digits = re.match(r"\d+", piece)
        numbers.append(int(digits.group()) if digits else 0)
    while len(numbers) < 4:
        numbers.append(0)
    return numbers[0], numbers[1], numbers[2], numbers[3]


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
    four = _four_part(version)
    fields = (
        ("CompanyName", company),
        ("FileDescription", description),
        ("FileVersion", ".".join(str(part) for part in four)),
        ("InternalName", internal_name),
        ("LegalCopyright", copyright_text),
        ("OriginalFilename", original_filename),
        ("ProductName", "TunnelConnect"),
        ("ProductVersion", ".".join(str(part) for part in four)),
    )
    strings = ",\n".join(
        f"        StringStruct({key!r}, {value!r})" for key, value in fields
    )
    text = _TEMPLATE.format(four=four, strings=strings)
    ast.parse(text)  # a resource PyInstaller cannot read must not reach the build

    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(text, encoding="utf-8")
    return destination
