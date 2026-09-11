"""Shared base types for format decoders.

Each concrete format module (``http_custom``, ``ehi``, ``npvt``, ``ssc``,
``dark_tunnel``) exposes a module-level ``FORMAT`` instance implementing
:class:`FormatDecoder`. The registry in :mod:`tunnelcodec.formats` collects
these into a single lookup table used by the public API and the CLI.
"""

from __future__ import annotations

import abc
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class DecodedConfig:
    """The result of successfully decoding a tunnel client config file.

    Attributes:
        format_id: Stable machine-readable identifier of the format that
            produced this result (e.g. ``"ehi"``, ``"http_custom"``).
        format_label: Human-readable display name (e.g. ``"HTTP Injector (EHI)"``).
        data: The decoded configuration, as plain JSON-serializable Python
            objects (``dict`` / ``list`` / ``str`` / ``int`` / ``bool`` / ``None``).
        warnings: Non-fatal issues encountered while decoding (e.g. a field
            that could not be fully normalized). Decoding still succeeded.
    """

    format_id: str
    format_label: str
    data: dict[str, Any]
    warnings: tuple[str, ...] = field(default_factory=tuple)


class FormatDecoder(abc.ABC):
    """Interface implemented by every supported tunnel-config format.

    Attributes:
        format_id: Stable machine-readable identifier, used as the dict key
            in the format registry and as the ``--format`` CLI value.
        format_label: Human-readable display name.
        extensions: File extensions (including the leading dot, lowercase)
            that this format is normally distributed with. Used for
            extension-based auto-detection; not authoritative on its own.
    """

    format_id: str
    format_label: str
    extensions: tuple[str, ...]

    @abc.abstractmethod
    def sniff(self, data: bytes) -> bool:
        """Return True if ``data`` looks like this format's binary/text envelope.

        This is a cheap, best-effort structural check (magic bytes, prefix
        strings, outer container shape) used for content-based
        auto-detection. It must never raise; on any uncertainty it should
        return False rather than let :meth:`decode` be attempted needlessly.
        """

    @abc.abstractmethod
    def decode(self, data: bytes) -> DecodedConfig:
        """Decode raw file bytes into a :class:`DecodedConfig`.

        Args:
            data: The raw bytes of the config file (or, for text-based
                formats, its UTF-8/ASCII-encoded content).

        Returns:
            The decoded configuration.

        Raises:
            tunnelcodec.exceptions.DecodingError: The input was recognized
                as (plausibly) this format but could not be decoded.
            tunnelcodec.exceptions.MissingDependencyError: An optional
                dependency required by this format is not installed.
        """
