"""Decoder for Dark Tunnel (.dark / darktunnel:// share-string) configuration files.

Dark Tunnel share strings are base64url-encoded MessagePack, nested two
layers deep behind AES-CFB, with a "locked config" object that can itself
carry per-field AES-CFB-encrypted sub-values. The two AES keys and shared
IV below are fixed protocol constants baked into the client app.
"""

from __future__ import annotations

import base64
import contextlib
import json
import re
from typing import Any

from Crypto.Cipher import AES

from tunnelcodec.exceptions import DecodingError, MissingDependencyError
from tunnelcodec.formats.base import DecodedConfig, FormatDecoder

try:
    import msgpack

    _MSGPACK_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised via MissingDependencyError path
    _MSGPACK_AVAILABLE = False

_KEY_256: bytes = b"$B&E)H@McQfThWmZq4t7w!z%C*F-JaNd"
_KEY_192: bytes = b"F)J@NcRfUjXn2r4u7x!A%D*G"
_IV: bytes = bytes.fromhex("232e39185523184a5723586242200e05")

_JSON_VALUE_PATCH = re.compile(r"(:\s*)(\$[A-Za-z0-9_]+)")

#: What a decoded Dark Tunnel profile always carries. The locked block is in
#: every file seen, under one spelling or the other depending on which envelope
#: it came out of; a profile that keeps its settings in the clear carries a
#: ``<protocol>TunnelConfig`` block instead.
_LOCKED_FIELDS = ("encryptedLockedConfig", "EncryptedLockedConfig")


def _looks_like_profile(decoded: dict[str, Any]) -> bool:
    if any(field in decoded for field in _LOCKED_FIELDS):
        return True
    return any(isinstance(key, str) and key.endswith("TunnelConfig") for key in decoded)


def _base64_decode_safe(data: str) -> bytes:
    data = data.strip()
    cleaned = data.replace("-", "+").replace("_", "/")
    if remainder := len(cleaned) % 4:
        cleaned += "=" * (4 - remainder)
    return base64.b64decode(cleaned)


def _aes_cfb_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    return AES.new(key, AES.MODE_CFB, iv=iv, segment_size=128).decrypt(data)


def _is_utf8_printable(value: bytes) -> bool:
    if not value:
        return False
    try:
        return bool(re.fullmatch(r"[^\x00-\x08\x0B\x0C\x0E-\x1F\x7F]*", value.decode("utf-8")))
    except UnicodeDecodeError:
        return False


def _try_parse_json_string(value: str) -> Any:
    stripped = value.strip()
    is_object_or_array = (stripped.startswith("{") and stripped.endswith("}")) or (
        stripped.startswith("[") and stripped.endswith("]")
    )
    if is_object_or_array:
        with contextlib.suppress(Exception):
            fixed = _JSON_VALUE_PATCH.sub(r'\1"\2"', stripped)
            return _normalize_for_json(json.loads(fixed))
    return value


def _normalize_for_json(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _normalize_for_json(v) for k, v in value.items() if k != "Password"}
    if isinstance(value, list):
        return [_normalize_for_json(v) for v in value]
    if isinstance(value, (bytes, bytearray)) and not value:
        # Empty decrypted fields must look "empty", not like the string "[]".
        return ""
    if isinstance(value, bytes):
        return _try_parse_json_string(value.decode("utf-8")) if _is_utf8_printable(value) else list(value)
    if isinstance(value, str):
        return _try_parse_json_string(value)
    return value


def _clean_encrypted(value: Any, key: bytes, iv: bytes) -> Any:
    if isinstance(value, dict):
        cleaned: dict[Any, Any] = {}
        for k, v in value.items():
            if isinstance(k, str) and k.startswith("Encrypted") and v and isinstance(v, (bytes, bytearray)):
                try:
                    cleaned[k] = _aes_cfb_decrypt(bytes(v), key, iv)
                except Exception:
                    cleaned[k] = v
            else:
                cleaned[k] = _clean_encrypted(v, key, iv)
        return cleaned
    if isinstance(value, list):
        return [_clean_encrypted(v, key, iv) for v in value]
    return value


def _unpack_msgpack_lenient(data: bytes) -> Any:
    """Unpack MessagePack, tolerating a handful of trailing garbage bytes.

    Some Dark Tunnel builds pad the encrypted blob to the AES block size,
    which leaves 1-15 extra bytes after the real MessagePack payload.
    """
    try:
        return msgpack.unpackb(data, raw=False, strict_map_key=False)
    except Exception:
        pass
    for trim in range(1, 16):
        with contextlib.suppress(Exception):
            return msgpack.unpackb(data[:-trim], raw=False, strict_map_key=False)
    raise DecodingError("MessagePack payload could not be unpacked, even after trimming padding.")


class DarkTunnelFormat(FormatDecoder):
    """Decoder for Dark Tunnel configuration files and share strings."""

    format_id = "dark_tunnel"
    format_label = "Dark Tunnel"
    extensions = (".dark", ".darktunnel", ".darkcloud")

    def sniff(self, data: bytes) -> bool:
        with contextlib.suppress(Exception):
            text = data.decode("utf-8", errors="ignore").strip()
            candidate = text.split("://", 1)[1] if "://" in text else text
            candidate = "".join(candidate.split())
            candidate = candidate.removeprefix("/")
            decoded = _base64_decode_safe(candidate)
            # A link is not a config: the payload has to carry a field a real
            # profile has before this decoder claims the file.
            return b"encryptedLockedConfig" in decoded[:4096] or b"TunnelConfig" in decoded[:4096]
        return False

    def decode(self, data: bytes) -> DecodedConfig:
        if not _MSGPACK_AVAILABLE:
            raise MissingDependencyError(
                "Decoding Dark Tunnel configs requires the 'msgpack' package.",
                package="msgpack",
                extra="",
            )

        raw_input = data.decode("utf-8", errors="ignore").strip()
        if not raw_input:
            raise DecodingError("Empty input.", format_name=self.format_id)

        if raw_input.startswith("darktunnel://"):
            raw_input = raw_input[len("darktunnel://") :].strip()
        elif "://" in raw_input:
            raw_input = raw_input.split("://", 1)[1]

        raw_input = "".join(raw_input.split())
        raw_input = raw_input.removeprefix("/")
        if not raw_input:
            raise DecodingError("Empty payload after stripping scheme prefix.", format_name=self.format_id)

        try:
            decoded_bytes = _base64_decode_safe(raw_input)
        except Exception as exc:
            raise DecodingError(f"Payload is not valid base64: {exc}", format_name=self.format_id) from exc

        outer: dict[str, Any] | None = None
        for encoding in ("utf-8", "latin-1"):
            with contextlib.suppress(Exception):
                outer = json.loads(decoded_bytes.decode(encoding))
                break

        # The payload has to be a JSON object to be an envelope. A JSON scalar -
        # 123, true, 1.5 - decodes cleanly and is not one, and asking it for a
        # key raised a TypeError out of decode() instead of refusing the file.
        if isinstance(outer, dict) and "encryptedLockedConfig" in outer:
            normalized = self._decode_json_envelope(outer)
        else:
            normalized = self._decode_binary_envelope(decoded_bytes)

        if not _looks_like_profile(normalized):
            # The link decoded and the layers opened, but what came out is not a
            # profile: refusing it is the difference between "this file is not a
            # Dark Tunnel config" and an empty profile imported as if it were.
            raise DecodingError(
                "This is not a Dark Tunnel config: the payload opened, but it has none of the fields "
                "a Dark Tunnel profile carries (no encryptedLockedConfig, and no <protocol>TunnelConfig "
                "block).",
                format_name=self.format_id,
            )

        return DecodedConfig(format_id=self.format_id, format_label=self.format_label, data=normalized)

    def _decode_json_envelope(self, outer: dict[str, Any]) -> dict[str, Any]:
        try:
            encrypted_locked = _base64_decode_safe(outer["encryptedLockedConfig"])
            decrypted_outer = _aes_cfb_decrypt(encrypted_locked, _KEY_256, _IV)
            unpacked_outer = _unpack_msgpack_lenient(decrypted_outer)
        except Exception as exc:
            raise DecodingError(
                f"Failed to decrypt 'encryptedLockedConfig': {exc}", format_name=self.format_id
            ) from exc

        if isinstance(unpacked_outer, dict) and "EncryptedLockedConfig" in unpacked_outer:
            with contextlib.suppress(Exception):
                decrypted_inner = _aes_cfb_decrypt(unpacked_outer["EncryptedLockedConfig"], _KEY_192, _IV)
                unpacked_inner = _unpack_msgpack_lenient(decrypted_inner)
                unpacked_outer["EncryptedLockedConfig"] = _clean_encrypted(unpacked_inner, _KEY_192, _IV)

        outer["encryptedLockedConfig"] = unpacked_outer
        normalized = _normalize_for_json(outer)
        if not isinstance(normalized, dict):
            raise DecodingError("Decoded envelope was not a JSON object.", format_name=self.format_id)
        return normalized

    def _decode_binary_envelope(self, decoded_bytes: bytes) -> dict[str, Any]:
        decrypted = _aes_cfb_decrypt(decoded_bytes, _KEY_256, _IV)
        unpacked = _unpack_msgpack_lenient(decrypted)

        if isinstance(unpacked, dict):
            if "EncryptedLockedConfig" in unpacked:
                inner = unpacked["EncryptedLockedConfig"]
                if isinstance(inner, bytes):
                    with contextlib.suppress(Exception):
                        decrypted_inner = _aes_cfb_decrypt(inner, _KEY_192, _IV)
                        unpacked_inner = _unpack_msgpack_lenient(decrypted_inner)
                        unpacked["EncryptedLockedConfig"] = _clean_encrypted(unpacked_inner, _KEY_192, _IV)
            normalized = _normalize_for_json(unpacked)
            if not isinstance(normalized, dict):
                raise DecodingError("Decoded envelope was not a JSON object.", format_name=self.format_id)
            return normalized

        raise DecodingError(
            "This is not a Dark Tunnel config: the payload decrypted to something other than a profile.",
            format_name=self.format_id,
        )


FORMAT = DarkTunnelFormat()
