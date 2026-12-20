"""tunnelcodec — decode proprietary VPN/SSH-tunnel client config formats.

Supported formats: HTTP Custom (.hc), HTTP Injector / EHI (.ehi),
NPV Tunnel (.npvt, plus .npvs export containers, open or passphrase-protected,
and app-key ones only where this build carries the matching key tables),
Dark Tunnel (.dark / darktunnel:// links), TLS Tunnel (.tls), HA Tunnel Plus
(.hat / .ha), SlipNet (.slip / slipnet:// links) and Soar (soar:// links). The
legacy .npv4 one-liners are recognised as NPV Tunnel and refused as not opened.

Two are carried but not proven. SSC (.ssc) decodes only files this library
builds itself, so it is not listed above as supported. HTTP Injector .ehi is
implemented for plain and password-protected exports, but no real export has
opened yet: the ones found are from version 4.5.8, whose outer layer this build
does not carry. HA Tunnel Plus files in the app's newer v5 profile shape decrypt
and are then refused, because the v5 payload encoding is not known.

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
    PassphraseRequired,
    TunnelCodecError,
    UnsupportedFormatError,
    WrongPassphrase,
)
from tunnelcodec.formats import BY_ID, EXTENSION_MAP, REGISTRY, DecodedConfig, FormatDecoder

__version__ = "1.1.0"

__all__ = [
    "EXTENSION_MAP",
    "DecodedConfig",
    "DecodingError",
    "FormatDecoder",
    "MissingDependencyError",
    "PassphraseRequired",
    "TunnelCodecError",
    "UnsupportedFormatError",
    "WrongPassphrase",
    "decode",
    "decode_file",
    "decode_with_passphrase",
    "detect_format",
    "supported_formats",
]

_log = logging.getLogger("tunnelcodec")


def supported_formats() -> tuple[FormatDecoder, ...]:
    """Return the decoders for every currently supported config format."""
    return REGISTRY


def _claimants_by_extension(filename: str | None) -> list[FormatDecoder]:
    """Decoders whose declared extensions match ``filename``'s suffix."""
    if not filename:
        return []
    suffix = Path(filename).suffix.lower()
    return [fmt for fmt in REGISTRY if suffix in fmt.extensions]


def _claimants_by_sniff(data: bytes) -> list[FormatDecoder]:
    """Decoders whose ``sniff()`` says this data is theirs."""
    claimed = []
    for fmt in REGISTRY:
        try:
            if fmt.sniff(data):
                claimed.append(fmt)
        except Exception:
            _log.debug("sniff() raised for format %r; ignoring", fmt.format_id, exc_info=True)
    return claimed


def _try_formats(formats: list[FormatDecoder], data: bytes) -> tuple[DecodedConfig | None, list[Exception]]:
    """Decode with the first of ``formats`` that accepts the data."""
    errors: list[Exception] = []
    for fmt in formats:
        try:
            return fmt.decode(data), errors
        except (DecodingError, MissingDependencyError) as exc:
            errors.append(exc)
    return None, errors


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
    named = _claimants_by_extension(filename)
    if named:
        return named[0]

    sniffed = _claimants_by_sniff(data)
    if sniffed:
        return sniffed[0]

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

    A file is read as the format it names: its extension, or a ``sniff()`` that
    only that format can satisfy. If that format cannot read it, its own error
    is what comes back, and no other decoder is asked - a corrupt ``.hat`` must
    not be reported as a Dark Tunnel file because some unrelated decoder would
    have accepted the bytes.

    Trying every decoder in turn is the last resort, for input that names no
    format at all.

    Args:
        data: Raw file bytes (or, for text-based share strings such as
            Dark Tunnel's ``darktunnel://...``, the UTF-8 encoded string).
        filename: Original filename, used for extension-based format
            detection. Ignored if ``format_id`` is given.
        format_id: Force a specific format (see :func:`supported_formats`
            for valid IDs), skipping detection entirely.
        try_all_on_failure: When nothing identifies the input, try every
            registered decoder in turn. Set to False to fail immediately.

    Returns:
        The decoded configuration.

    Raises:
        UnsupportedFormatError: No decoder could handle the input.
        DecodingError: The format the input names could not read it.
        MissingDependencyError: The matching format needs an optional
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

    named = _claimants_by_extension(filename)
    decoded, errors = _try_formats(named, data)
    if decoded is not None:
        return decoded

    # An exact sniff outranks a filename: a file saved under a generic suffix is
    # still whatever its bytes prove it to be. Only formats that were not
    # already asked are tried here.
    sniffed = [fmt for fmt in _claimants_by_sniff(data) if fmt not in named]
    decoded, sniff_errors = _try_formats(sniffed, data)
    if decoded is not None:
        return decoded
    errors.extend(sniff_errors)

    if errors:
        # A format identified this file and could not read it. Say so, with its
        # own words, rather than whatever the last decoder happened to hit.
        missing = [exc for exc in errors if isinstance(exc, MissingDependencyError)]
        raise missing[0] if missing else errors[0]

    if not try_all_on_failure:
        raise UnsupportedFormatError(
            "Could not identify the config format from its filename or content.",
            filename=filename,
        )

    for candidate in REGISTRY:
        try:
            return candidate.decode(data)
        except (DecodingError, MissingDependencyError):
            continue

    # Naming one decoder's complaint here would be a guess: the file did not say
    # what it was, and every decoder said something different about it.
    raise UnsupportedFormatError(
        "No decoder could read this file. It does not identify as any supported format, "
        "and trying every decoder in turn did not help.",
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


def decode_with_passphrase(
    data: bytes,
    passphrase: str,
    *,
    filename: str | None = None,
    format_id: str | None = None,
) -> DecodedConfig:
    """Decode bytes that are locked behind a passphrase.

    The formats that can be locked are the ones that carry a
    ``decode_with_passphrase``: today the NPV Tunnel containers (both
    generations) and SlipNet's encrypted bundles. Everything else has no
    passphrase to take, and asking one of them with this call is an error
    rather than a quiet decode.

    A wrong passphrase raises :class:`WrongPassphrase`, which is the one
    failure that says the passphrase was the problem and not the file.

    Args:
        data: Raw file bytes.
        passphrase: What the person typed, exactly as typed.
        filename: Original filename, used for extension-based detection.
            Ignored if ``format_id`` is given.
        format_id: Force a specific format, skipping detection entirely.

    Returns:
        The decoded configuration.

    Raises:
        WrongPassphrase: The passphrase did not open this file.
        PassphraseRequired: The file is locked and the format found nothing to
            unlock it with.
        UnsupportedFormatError: This file's format does not take a passphrase.
        MissingDependencyError: The matching format needs an optional
            dependency that is not installed.
    """
    if not data:
        raise UnsupportedFormatError("No data provided.", filename=filename)

    if format_id is not None:
        fmt = BY_ID.get(format_id)
        if fmt is None:
            valid = ", ".join(sorted(BY_ID))
            raise UnsupportedFormatError(f"Unknown format_id {format_id!r}. Valid options: {valid}")
        candidates = [fmt]
    else:
        named = _claimants_by_extension(filename)
        candidates = named + [fmt for fmt in _claimants_by_sniff(data) if fmt not in named]

    errors: list[Exception] = []
    asked_any = False
    for fmt in candidates:
        opener = getattr(fmt, "decode_with_passphrase", None)
        if opener is None:
            continue
        asked_any = True
        try:
            return opener(data, passphrase)
        except (WrongPassphrase, MissingDependencyError):
            # The format identified this file and gave its own verdict on the
            # passphrase; another decoder has nothing better to say about it.
            raise
        except DecodingError as exc:
            errors.append(exc)

    if not asked_any:
        raise UnsupportedFormatError(
            "This file's format does not take a passphrase.", filename=filename
        )

    if errors:
        raise errors[0]

    # The file named no format that takes a passphrase: ask every decoder that
    # does, rather than guess which one it was meant to be.
    for candidate in REGISTRY:
        opener = getattr(candidate, "decode_with_passphrase", None)
        if opener is None:
            continue
        try:
            return opener(data, passphrase)
        except (DecodingError, MissingDependencyError):
            continue

    raise UnsupportedFormatError(
        "No decoder could open this file with a passphrase. It does not identify as "
        "any supported format that takes one.",
        filename=filename,
    )
