"""Decoder for Soar (``soar://``) profiles, WhiteDNS's DNS-tunnel config.

A ``soar://`` link is base64 over a small JSON document: a schema name, a
version, and one profile carrying a server (a domain and a public key), the
Soar transport settings, and the resolvers to ask.

This module reads that profile. It does not carry a Soar client: the tunnel
itself is WhiteDNS's own protocol, so a decoded profile can be shown and kept
but cannot be connected with here. Saying that in one place is the point of
decoding it at all - the alternative is a file that looks like a config and
fails somewhere later with nothing useful to say.
"""

from __future__ import annotations

import base64
import binascii
import json
from typing import Any

from tunnelcodec.exceptions import DecodingError
from tunnelcodec.formats.base import DecodedConfig, FormatDecoder

SCHEME = "soar://"

#: The only schema this decoder knows. Anything else is named, not guessed at.
SCHEMA = "whitedns.profile"

#: The schema version whose field names this decoder knows.
VERSION = 1

_MAX_SIZE = 1 << 20

#: Settings carried through as they are, in the app's own spelling.
_SETTINGS = (
    "transport",
    "discovery",
    "country",
    "discoveryWant",
    "discoveryConcurrency",
    "discoveryPaceMs",
    "safeQName",
    "maxQName",
    "maxAnswer",
    "holdMs",
    "maxInflight",
    "maxPathWindow",
    "maxStreams",
    "streamWindowKiB",
    "sendBufferKiB",
    "sessionIdleSeconds",
    "dialTimeoutSeconds",
)


def _base64(text: str) -> bytes:
    """Base64 as the link carries it: unpadded, and either alphabet."""
    cleaned = "".join(text.split()).replace("-", "+").replace("_", "/")
    padded = cleaned + "=" * (-len(cleaned) % 4)
    try:
        return base64.b64decode(padded, validate=False)
    except (binascii.Error, ValueError) as exc:
        raise DecodingError(f"The Soar link is not valid base64: {exc}", format_name="soar") from exc


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _flag(value: Any) -> bool | None:
    """Soar writes its switches as "on"/"off", and sometimes as a real boolean."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = _text(value).lower()
    if text in ("on", "true", "1", "yes"):
        return True
    if text in ("off", "false", "0", "no"):
        return False
    return None


def _resolvers(value: Any) -> list[str]:
    if isinstance(value, str):
        value = [part for part in value.replace(",", " ").split()]
    if not isinstance(value, list):
        return []
    return [entry.strip() for entry in value if isinstance(entry, str) and entry.strip()]


def _profile(entry: dict[str, Any]) -> dict[str, Any]:
    server = entry.get("server") if isinstance(entry.get("server"), dict) else {}
    settings_in = entry.get("soarSettings") if isinstance(entry.get("soarSettings"), dict) else {}

    domain = _text(server.get("domain"))
    if not domain:
        raise DecodingError(
            "This Soar profile has no server domain, so there is nothing to connect to.",
            format_name="soar",
        )

    settings = {name: settings_in[name] for name in _SETTINGS if name in settings_in}
    return {
        "name": _text(entry.get("name")),
        "domain": domain,
        "public_key": _text(server.get("public_key")),
        "resolvers": _resolvers(entry.get("resolvers")),
        "transport": _flag(settings.get("transport")) if "transport" in settings else None,
        "discovery": _flag(settings.get("discovery")) if "discovery" in settings else None,
        "country": _text(settings.get("country")),
        "settings": settings,
    }


class SoarFormat(FormatDecoder):
    """Decoder for Soar (``soar://``) profiles."""

    format_id = "soar"
    format_label = "Soar"
    extensions = (".soar",)

    def sniff(self, data: bytes) -> bool:
        return data.lstrip()[: len(SCHEME)].lower() == SCHEME.encode("ascii")

    def decode(self, data: bytes) -> DecodedConfig:
        if not data:
            raise DecodingError("Empty file.", format_name=self.format_id)
        if len(data) > _MAX_SIZE:
            raise DecodingError(
                f"File is {len(data)} bytes, larger than any Soar link this decoder accepts.",
                format_name=self.format_id,
            )

        text = data.decode("utf-8", errors="replace").strip()
        if not text.lower().startswith(SCHEME):
            raise DecodingError(
                "Not a Soar profile: the text does not start with soar://.",
                format_name=self.format_id,
            )

        document = _base64(text[len(SCHEME):])
        try:
            parsed = json.loads(document.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise DecodingError(
                f"The Soar link does not decode to JSON: {exc}", format_name=self.format_id
            ) from exc
        if not isinstance(parsed, dict):
            raise DecodingError("The Soar link decoded to something that is not a profile.", format_name=self.format_id)

        schema = _text(parsed.get("schema"))
        if schema != SCHEMA:
            raise DecodingError(
                f"This is not a Soar profile: its schema is {schema or 'missing'!r}, not {SCHEMA!r}.",
                format_name=self.format_id,
            )

        version = parsed.get("version")
        if version != VERSION:
            raise DecodingError(
                f"This Soar profile is schema version {version!r}; this decoder knows version {VERSION}.",
                format_name=self.format_id,
            )

        entries = parsed.get("profile")
        if isinstance(entries, dict):
            entries = [entries]
        if not isinstance(entries, list) or not entries:
            raise DecodingError("This Soar link carries no profile.", format_name=self.format_id)

        profiles = [_profile(entry) for entry in entries if isinstance(entry, dict)]
        if not profiles:
            raise DecodingError("This Soar link carries no profile.", format_name=self.format_id)

        warnings: list[str] = []
        off = [profile["name"] or profile["domain"] for profile in profiles if profile["transport"] is False]
        if off:
            warnings.append(
                "Soar's transport is switched off in " + ", ".join(off)
                + "; the profile is kept as it was written."
            )

        return DecodedConfig(
            format_id=self.format_id,
            format_label=self.format_label,
            data={"schema": schema, "version": version, "profiles": profiles},
            warnings=tuple(warnings),
        )


FORMAT = SoarFormat()
