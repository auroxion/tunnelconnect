"""tunnelcodec — decode proprietary VPN/SSH-tunnel client config formats.

Supported formats: HTTP Custom (.hc), HTTP Injector / EHI (.ehi),
NPV Tunnel (.npvt, plus the .npvs / .npv4 export containers), SSC (.ssc),
Dark Tunnel (.dark / darktunnel:// links), TLS Tunnel (.tls), and
HA Tunnel Plus (.hat / .ha).

Typical usage::

    from pathlib import Path
    from tunnelcodec import decode

    result = decode(Path("profile.ehi").read_bytes(), filename="profile.ehi")
    print(result.format_label)
    print(result.data)

The library never performs network I/O and never writes files; it only
transforms bytes you already have in memory.
"""

from __future__ import annotations

import logging
from pathlib import Path

from tunnelcodec.exceptions import (
    DecodingError,
    MissingDependencyError,
    TunnelCodecError,
    UnsupportedFormatError,
)
from tunnelcodec.formats import BY_ID, EXTENSION_MAP, REGISTRY, DecodedConfig, FormatDecoder

__version__ = "1.1.0"

__all__ = [
    "DecodedConfig",
    "DecodingError",
    "FormatDecoder",
    "MissingDependencyError",
    "TunnelCodecError",
    "UnsupportedFormatError",
    "decode",
    "decode_file",
    "detect_format",
    "supported_formats",
]

_log = logging.getLogger("tunnelcodec")


def supported_formats() -> tuple[FormatDecoder, ...]:
    """Return the decoders for every currently supported config format."""
    return REGISTRY


def detect_format(data: bytes, *, filename: str | None = None) -> FormatDecoder:
    """Identify which format decoder applies to ``data``.

    Detection order:

    1. If ``filename`` has a recognized extension, that format is used.
    2. Otherwise, each registered decoder's cheap :meth:`FormatDecoder.sniff`
       check is tried in registry order.
    3. If nothing matches, :class:`UnsupportedFormatError` is raised. Callers
       that want to brute-force every decoder regardless of extension or
       sniff result should use :func:`decode` directly, which does this
       automatically as a last resort.

    Args:
        data: Raw file bytes.
        filename: Original filename, if known. Only the suffix is used.

    Raises:
        UnsupportedFormatError: No format could be identified.
    """
    if filename:
        suffix = Path(filename).suffix.lower()
        fmt = EXTENSION_MAP.get(suffix)
        if fmt is not None:
            return fmt

    for fmt in REGISTRY:
        try:
            if fmt.sniff(data):
                return fmt
        except Exception:
            _log.debug("sniff() raised for format %r; ignoring", fmt.format_id, exc_info=True)

    raise UnsupportedFormatError(
        "Could not identify the config format from its filename or content.",
        filename=filename,
    )


def decode(
    data: bytes,
    *,
    filename: str | None = None,
    format_id: str | None = None,
    try_all_on_failure: bool = True,
) -> DecodedConfig:
    """Decode raw tunnel-config bytes into a :class:`DecodedConfig`.

    Args:
        data: Raw file bytes (or, for text-based share strings such as
            Dark Tunnel's ``darktunnel://...``, the UTF-8 encoded string).
        filename: Original filename, used for extension-based format
            detection. Ignored if ``format_id`` is given.
        format_id: Force a specific format (see :func:`supported_formats`
            for valid IDs), skipping detection entirely.
        try_all_on_failure: If the detected format fails to decode (or no
            format could be detected at all), fall back to trying every
            other registered decoder in turn and return the first success.
            This makes the function robust to missing/incorrect extensions,
            at the cost of extra work on failure. Set to False for strict
            single-format behavior.

    Returns:
        The decoded configuration.

    Raises:
        UnsupportedFormatError: No decoder could handle the input.
        DecodingError: A format was identified but decoding failed, and
            ``try_all_on_failure`` (or a forced ``format_id``) left no
            further options.
        MissingDependencyError: The matching format requires an optional
            dependency that is not installed.
    """
    if not data:
        raise UnsupportedFormatError("No data provided.", filename=filename)

    if format_id is not None:
        fmt = BY_ID.get(format_id)
        if fmt is None:
            valid = ", ".join(sorted(BY_ID))
            raise UnsupportedFormatError(f"Unknown format_id {format_id!r}. Valid options: {valid}")
        return fmt.decode(data)

    tried: set[str] = set()
    last_error: Exception | None = None
    # The failure of the format the file says it is, kept apart: when a .tls
    # will not open, the reason a .tls will not open is the useful one, not
    # whatever the last decoder tried happened to complain about.
    claimed_error: Exception | None = None

    try:
        fmt = detect_format(data, filename=filename)
        tried.add(fmt.format_id)
        return fmt.decode(data)
    except UnsupportedFormatError as exc:
        last_error = exc
    except (DecodingError, MissingDependencyError) as exc:
        last_error = claimed_error = exc
        if not try_all_on_failure:
            raise

    if not try_all_on_failure:
        assert last_error is not None
        raise last_error

    for fmt in REGISTRY:
        if fmt.format_id in tried:
            continue
        try:
            return fmt.decode(data)
        except MissingDependencyError as exc:
            last_error = exc
        except DecodingError as exc:
            last_error = exc
            continue

    if claimed_error is not None:
        raise claimed_error
    if isinstance(last_error, (DecodingError, MissingDependencyError)):
        raise last_error
    raise UnsupportedFormatError(
        "No registered decoder could parse this file, even after trying every supported format.",
        filename=filename,
    )


def decode_file(path: str | Path, *, format_id: str | None = None, try_all_on_failure: bool = True) -> DecodedConfig:
    """Convenience wrapper: read a file from disk and decode it.

    Args:
        path: Path to the config file.
        format_id: See :func:`decode`.
        try_all_on_failure: See :func:`decode`.
    """
    path = Path(path)
    data = path.read_bytes()
    return decode(data, filename=path.name, format_id=format_id, try_all_on_failure=try_all_on_failure)
