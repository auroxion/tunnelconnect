"""Exception hierarchy for tunnelcodec.

All errors raised by this library derive from :class:`TunnelCodecError`, so
callers can catch a single base class if they don't care about the exact
failure mode.
"""

from __future__ import annotations


class TunnelCodecError(Exception):
    """Base class for all tunnelcodec errors."""


class UnsupportedFormatError(TunnelCodecError):
    """Raised when a config's format cannot be identified or is not supported.

    Attributes:
        filename: The filename that was supplied, if any.
    """

    def __init__(self, message: str, *, filename: str | None = None) -> None:
        super().__init__(message)
        self.filename = filename


class DecodingError(TunnelCodecError):
    """Raised when a config was identified but could not be decoded.

    This covers malformed input, corrupted payloads, and cryptographic
    verification failures (e.g. an AEAD tag mismatch). It intentionally does
    not distinguish "wrong format" from "corrupt file" at the type level,
    since the underlying proprietary formats do not provide a reliable way
    to tell the two apart; the message explains what stage failed.

    Attributes:
        format_name: The format handler that raised the error, if known.
    """

    def __init__(self, message: str, *, format_name: str | None = None) -> None:
        super().__init__(message)
        self.format_name = format_name


class PassphraseRequired(DecodingError):
    """Raised when a container is locked and the passphrase is what is missing.

    Its own type so a caller can ask for the passphrase and try again, instead
    of parsing the message to find out whether asking would help.
    """


class WrongPassphrase(DecodingError):
    """Raised when the passphrase offered did not open the container."""


class MissingDependencyError(TunnelCodecError):
    """Raised when an optional dependency required by a format is not installed.

    Attributes:
        package: The pip package name that needs to be installed.
        extra: The optional-dependency extra that provides it
            (``pip install tunnelconnect[ehi]`` when using TunnelConnect).
    """

    def __init__(self, message: str, *, package: str, extra: str) -> None:
        super().__init__(message)
        self.package = package
        self.extra = extra
