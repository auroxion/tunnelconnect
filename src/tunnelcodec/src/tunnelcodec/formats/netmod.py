"""Decoder for NetMod (.nm) share strings and configuration files.

NetMod exports a profile as a URI whose payload is the profile JSON sealed with
AES-ECB and PKCS#7 padding under one of three fixed 16-byte keys baked into the
client.  The URI scheme carries the profile kind (``nm-ssh://``,
``nm-vless://``, ``nm-vmess://``, ...), so the scheme is preserved in the output.

The keys are protocol constants, not user secrets: they are the same for every
NetMod install and are only ever used to unwrap the app's own export format.

Key provenance: ``_netsyna_netmod_`` is carried by two independent
implementations (Pantegnos' ``netmod.go`` and config-breaker's ``netmod.go``);
the other two come from Pantegnos' key list only and are tried as candidates.
A wrong key cannot pass the padding and UTF-8 checks below, so a candidate list
is safe here, but every accepted decode is still padding-validated.
"""

from __future__ import annotations

import base64
import contextlib
import json
import re
from typing import Any

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

from tunnelcodec.exceptions import DecodingError
from tunnelcodec.formats.base import DecodedConfig, FormatDecoder

_KEYS: tuple[bytes, ...] = (
    b"<n3t5yn4^n3tm0d>",
    b"_netsyna_netmod_",
    b"nicetrybuddygoon",
)

_SCHEME_RE = re.compile(r"^(nm-[a-z0-9-]+)://(.+)$", re.DOTALL)


def _decode_base64(payload: str) -> bytes | None:
    cleaned = re.sub(r"\s+", "", payload)
    if not cleaned:
        return None
    standard = cleaned.replace("-", "+").replace("_", "/")
    standard += "=" * (-len(standard) % 4)
    with contextlib.suppress(Exception):
        return base64.b64decode(standard, validate=True)
    return None


def _open_with_keys(ciphertext: bytes) -> bytes | None:
    """Return the plaintext for the first key whose padding and UTF-8 check out."""
    if not ciphertext or len(ciphertext) % 16:
        return None
    for key in _KEYS:
        with contextlib.suppress(Exception):
            plain = unpad(AES.new(key, AES.MODE_ECB).decrypt(ciphertext), 16)
            if not plain:
                continue
            # A wrong key almost never yields valid padding *and* decodable text.
            text = plain.decode("utf-8")
            if text.strip():
                return plain
    return None


class NetModFormat(FormatDecoder):
    """Decoder for NetMod (.nm) profiles."""

    format_id = "netmod"
    format_label = "NetMod VPN Client"
    extensions = (".nm",)

    def sniff(self, data: bytes) -> bool:
        with contextlib.suppress(Exception):
            text = data.decode("utf-8-sig", errors="ignore").strip()
            match = _SCHEME_RE.match(text)
            if match and len(match.group(2)) > 16:
                return True
        return False

    def decode(self, data: bytes) -> DecodedConfig:
        text = data.decode("utf-8-sig", errors="ignore").strip()
        if not text:
            raise DecodingError("Empty input.", format_name=self.format_id)

        protocol: str | None = None
        payload = text
        match = _SCHEME_RE.match(text)
        if match:
            protocol = match.group(1)
            payload = match.group(2).strip()

        profile: Any = None
        plain = _open_with_keys(_decode_base64(payload) or b"")
        if plain is not None:
            decoded_text = plain.decode("utf-8", errors="ignore").rstrip("\x00").strip()
            with contextlib.suppress(json.JSONDecodeError):
                profile = json.loads(decoded_text)
            if profile is None:
                profile = decoded_text

        if profile is None and match is not None:
            # Some exports carry the profile JSON in the clear behind the scheme.
            # Only behind it: a bare JSON document is somebody else's export, and
            # claiming it here is how a V2Ray JSON file came to be labelled
            # "NetMod VPN Client".
            with contextlib.suppress(json.JSONDecodeError):
                profile = json.loads(payload)

        if profile is None:
            raise DecodingError(
                "Payload did not decrypt with any known NetMod key.", format_name=self.format_id
            )

        result: dict[str, Any] = {"config": profile}
        if protocol:
            result = {"protocol": protocol, "config": profile}
        return DecodedConfig(format_id=self.format_id, format_label=self.format_label, data=result)


FORMAT = NetModFormat()
