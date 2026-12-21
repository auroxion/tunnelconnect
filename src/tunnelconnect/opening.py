"""Opening a config file the app was handed, rather than one dragged onto it.

Windows is where a config normally arrives as an argument: the installer
registers ``.tls``, ``.hc`` and ``.npvt``, so a double-click or "Open with"
starts TunnelConnect with the file on its command line. The same command line
works on Linux (``tunnelconnect some.tls``); only the registration itself is
Windows-specific, and it lives in ``packaging/windows/installer.iss``.

Everything that has to agree between the two platforms is here: which arguments
name a file, whether a path can be imported at all, and the message a second
launch sends to the window that is already running. Nothing in this module
needs Qt, so it is testable and identical on both platforms.
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path

from tunnelcodec import EXTENSION_MAP
from tunnelconnect.profile import NOT_IMPORTED_FORMATS

#: Suffixes the codec carries but this app does not offer anywhere, because a
#: file dialog or a file manager should not invite one in only to fail. Nothing
#: has ever been decoded with the .ssc decoder, and .npv4 is NPV Tunnel's legacy
#: one-liner, which is recognised and then refused as not opened. The decoders
#: and their profile mappings stay in place; only the invitation is gone. Soar
#: needs no entry here: the app refuses to import it at all, so
#: NOT_IMPORTED_FORMATS already keeps it out of the list below.
NOT_OFFERED_SUFFIXES: frozenset[str] = frozenset({".ssc", ".npv4"})

#: Suffixes this app opens, taken from the codec so a format added there cannot
#: be forgotten here - minus the formats the codec reads but this app does not
#: import, and minus the ones it does not offer, which a file dialog should not
#: offer either.
CONFIG_SUFFIXES: tuple[str, ...] = tuple(
    sorted(
        suffix
        for suffix, fmt in EXTENSION_MAP.items()
        if fmt.format_id not in NOT_IMPORTED_FORMATS and suffix not in NOT_OFFERED_SUFFIXES
    )
)

#: The file dialog filter. The bare ``*.json``/``*.txt`` are there because the
#: codec also reads a config pasted into a text file.
def file_dialog_filter() -> str:
    """The Open dialog's filter, in the language the window is using.

    Built when the dialog opens, not at import: the module is imported before
    anybody has chosen a language.
    """
    from tunnelconnect import i18n

    patterns = " ".join(f"*{suffix}" for suffix in CONFIG_SUFFIXES)
    return (
        f"{i18n.tr('Tunnel configs')} ({patterns} *.json *.txt)"
        f";;{i18n.tr('All files')} (*)"
    )


def config_paths(arguments: Sequence[str]) -> list[str]:
    """The arguments that name a file, made absolute, in the order given.

    The app's own options (``--smoke``, ``--selftest``, ``--privileged-helper``)
    are skipped. Paths are made absolute here because a second launch hands them
    to a window that may have been started in another directory.
    """
    return [os.path.abspath(argument) for argument in arguments
            if argument and not argument.startswith("-")]


def openable(path: str) -> tuple[bool, str]:
    """``(True, "")`` when the app should try to import this path, else ``(False, why)``.

    Only the path is checked, not the format: the codec identifies a config by
    its content as well as its suffix, so a file it cannot read gets the codec's
    own message rather than a guess made from the extension here.
    """
    candidate = Path(path)
    if not candidate.exists():
        return False, f"{candidate.name} is not there any more."
    if candidate.is_dir():
        return False, f"{candidate.name} is a folder, not a config file."
    if not os.access(candidate, os.R_OK):
        return False, f"{candidate.name} cannot be read: permission denied."
    return True, ""


# -- the message between two launches ------------------------------------------
#
# A NUL separates the tokens because no path on either platform may contain one,
# so a path with a space or a quote in it needs no escaping and nothing can be
# mistaken for a separator. Every message starts with "raise", so a window left
# running by a previous build (which only understands the word "raise") still
# comes forward instead of ignoring the second launch.

_RAISE = b"raise"
_OPEN = b"open"
_SEPARATOR = b"\0"
#: What the previous build sent. Still understood, and still complete.
_LEGACY_RAISE = b"raise\n"


def message(paths: Sequence[str] = ()) -> bytes:
    """The bytes a second launch sends: always "raise", plus any paths to open."""
    parts = [_RAISE, _SEPARATOR, _OPEN, _SEPARATOR]
    for path in paths:
        parts.append(os.fsencode(path))
        parts.append(_SEPARATOR)
    return b"".join(parts)


def is_complete(data: bytes) -> bool:
    """Whether ``data`` holds a whole message, so a half-read one is not acted on."""
    return data.endswith(_SEPARATOR) or _LEGACY_RAISE in data


def decode(data: bytes) -> tuple[bool, list[str]]:
    """``(raise the window, paths to open)`` from a message. Never raises."""
    tokens = data.split(_SEPARATOR)
    raise_window = _RAISE in tokens or _LEGACY_RAISE in data
    paths: list[str] = []
    if _OPEN in tokens:
        for token in tokens[tokens.index(_OPEN) + 1:]:
            if token:
                paths.append(os.fsdecode(token))
    return raise_window, paths
