"""Which build is this? One line, so a log can be tied to an artefact.

Every pre-release asset has the same filename, so a session log could not say
which build produced it and two people reading the same log could disagree about
what was run. This answers that from what the build recorded, and says plainly
when there is no record rather than inventing one.

The release workflow writes ``_build_stamp.py`` into the package before it
builds (see scripts/build-stamp.py). A source checkout has no stamp, and says so.
"""

from __future__ import annotations

import os

from tunnelconnect import __version__


def version() -> str:
    """The version this build was made from, tag form when the build recorded one."""
    try:
        from tunnelconnect import _build_stamp  # written by the release build
    except ImportError:
        return __version__
    return str(getattr(_build_stamp, "VERSION", "") or __version__)


def commit() -> str:
    try:
        from tunnelconnect import _build_stamp
    except ImportError:
        return os.environ.get("TUNNELCONNECT_COMMIT", "")
    return str(getattr(_build_stamp, "COMMIT", "") or "")


def built_at() -> str:
    try:
        from tunnelconnect import _build_stamp
    except ImportError:
        return ""
    return str(getattr(_build_stamp, "BUILT_AT", "") or "")


def describe() -> str:
    """One line naming the build, for the top of a session log."""
    parts = [f"TunnelConnect {version()}"]
    short = commit()[:7]
    if short:
        parts.append(f"commit {short}")
    else:
        parts.append("no build stamp (running from a source tree)")
    stamp = built_at()
    if stamp:
        parts.append(f"built {stamp}")
    return " · ".join(parts)
