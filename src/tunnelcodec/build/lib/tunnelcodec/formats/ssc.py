"""Decoder for SSC (.ssc) tunnel client configuration files.

SSC profiles are hex-encoded ChaCha20 ciphertext wrapping a compact
single-letter-keyed JSON object; some fields carry a second, per-profile
ChaCha20 layer keyed by a nonce derived from a "user key" embedded in the
same object. The three layer keys below are fixed protocol constants, not
per-user secrets.
"""

from __future__ import annotations

import contextlib
import json
import re
from typing import Any

from Crypto.Cipher import ChaCha20

from tunnelcodec.exceptions import DecodingError
from tunnelcodec.formats.base import DecodedConfig, FormatDecoder

_FIXED_NONCE: bytes = (0xF7479D9F87F3D074).to_bytes(8, "little")
_L1_KEY: bytes = bytes.fromhex("c8a6a8ea102d5a0baf8fdb1b39cd615c0d07c1edcbde4e82cfdd309bc4587f6b")
_L2_KEY: bytes = bytes.fromhex("7f9db48ffde449ad19f9ed44b8b27eee334ab4a85b972dca8ff20e4e8ed44e4e")
_L3_KEY: bytes = bytes.fromhex("d39394517a48971f6e8555e994bee5bd835e5ab2f85fbd76bbd99800f32b967e")

_KEY_MAP: dict[str, str] = {
    "a": "configs", "b": "note", "c": "expiryDate", "e": "configName",
    "f": "payloadEnabled", "g": "payload", "h": "proxy", "i": "proxyPort",
    "j": "type", "k": "proxyEnabled", "l": "address", "m": "port",
    "n": "isPremium", "o": "username", "p": "password", "q": "timeout",
    "r": "protocol", "s": "version", "t": "encryption", "u": "compressionLevel",
    "v": "dns", "w": "nsServer", "x": "pubKey", "y": "isDefault",
    "z": "localPort",
}

_ENCRYPTED_FIELDS = frozenset({"g", "h", "l", "o", "p", "v", "x", "i", "w"})
_ADDRESS_LIKE_KEYS = frozenset({"address", "dns", "h", "nsServer"})
_CREDENTIAL_KEYS = frozenset({"username", "password"})


def _chacha20_decrypt(key: bytes, nonce: bytes, data: bytes) -> bytes:
    cipher = ChaCha20.new(key=key, nonce=nonce)
    cipher.seek(64)  # block size 64 bytes -> counter = 1
    return cipher.decrypt(data)


def _decode_cstring(raw: bytes) -> str:
    if not raw:
        return ""
    raw = raw.split(b"\x00")[0]
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return raw[: exc.start].decode("utf-8", errors="ignore")


def _sanitize_field(key: str, value: Any) -> Any:
    if not isinstance(value, str):
        return value
    value = "".join(c for c in value if ord(c) >= 32)

    if key in _ADDRESS_LIKE_KEYS:
        match = re.search(r"(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?", value)
        if match:
            return match.group(0)
        return "".join(c for c in value if c.isalnum() or c in ".-_")

    if key in _CREDENTIAL_KEYS:
        if value.isalnum():
            return value
        match = re.match(r"^[a-zA-Z0-9!@#$%^&*()._-]+", value)
        if match:
            return match.group(0)

    if key == "payload":
        return value.split("\x00")[0] if "[crlf]" in value else value.strip()

    return value.strip()


def _derive_inner_nonce(user_key: str) -> bytes | None:
    if not user_key or len(user_key) != 32:
        return None
    return bytes.fromhex(f"{user_key[16:32][::-1]}68{user_key[0:16]}")[:8]


def _clean_json_blob(raw: bytes) -> dict[str, Any] | None:
    if not raw:
        return None
    with contextlib.suppress(Exception):
        text = raw.decode("utf-8", errors="ignore").split("\x00")[0]
        start, end = text.find("{"), text.rfind("}")
        if start == -1 or end == -1:
            return None
        candidate = text[start : end + 1]
        try:
            return json.loads(candidate)
        except json.JSONDecodeError as exc:
            if exc.msg.startswith("Extra data"):
                return json.loads(candidate[: exc.pos])
    return None


def _process_configs(json_obj: dict[str, Any]) -> dict[str, Any]:
    configs = json_obj.get("a")
    if not isinstance(configs, list):
        return json_obj

    processed = []
    for item in configs:
        user_key = item.get("b")
        if user_key:
            inner_nonce = _derive_inner_nonce(user_key)
            if inner_nonce:
                for field_key in _ENCRYPTED_FIELDS.intersection(item.keys()):
                    enc_val = item[field_key]
                    if isinstance(enc_val, str) and len(enc_val) > 16:
                        with contextlib.suppress(Exception):
                            dec_bytes = _chacha20_decrypt(_L3_KEY, inner_nonce, bytes.fromhex(enc_val))
                            plain = _decode_cstring(dec_bytes)
                            item[field_key] = (
                                "".join(c for c in plain if c.isalnum() or c in ".-:_")
                                if field_key in {"l", "v", "w", "h"}
                                else plain
                            )

        new_item: dict[str, Any] = {}
        for key, value in item.items():
            new_key = _KEY_MAP.get(key, key)
            new_value = _sanitize_field(new_key, value)
            if new_value == "" and key in _ENCRYPTED_FIELDS:
                continue
            new_item[new_key] = new_value
        processed.append(new_item)

    json_obj["a"] = processed
    return json_obj


class SscFormat(FormatDecoder):
    """Decoder for SSC (.ssc) configuration files."""

    format_id = "ssc"
    format_label = "SSC"
    extensions = (".ssc",)

    def sniff(self, data: bytes) -> bool:
        with contextlib.suppress(Exception):
            text = data.decode("utf-8-sig", errors="ignore").strip()
            if text.startswith("ssc://"):
                return True
            # Bare-hex profiles (no "ssc://" prefix) are otherwise
            # indistinguishable from other hex blobs, so this is
            # intentionally conservative and defers to extension /
            # decode-attempt fallback for that case.
        return False

    def decode(self, data: bytes) -> DecodedConfig:
        with contextlib.suppress(Exception):
            content = data.decode("utf-8-sig", errors="ignore").strip()
            if content.startswith("ssc://"):
                content = content[6:][::-1]

            cipher_hex = "".join(content.split())
            if len(cipher_hex) % 2 != 0:
                raise DecodingError("Ciphertext has an odd number of hex digits.", format_name=self.format_id)

            layer1 = _chacha20_decrypt(_L1_KEY, _FIXED_NONCE, bytes.fromhex(cipher_hex))
            layer1_json = _clean_json_blob(layer1)
            if not layer1_json:
                raise DecodingError("Outer layer did not decode to JSON.", format_name=self.format_id)

            target_json: dict[str, Any] | None = None
            if "c" in layer1_json and isinstance(layer1_json.get("a"), str):
                l2_nonce = bytes.fromhex(layer1_json["a"][:16])
                layer2 = _chacha20_decrypt(_L2_KEY, l2_nonce, bytes.fromhex(layer1_json["c"]))
                layer2_json = _clean_json_blob(layer2)
                if layer2_json:
                    target_json = {
                        _KEY_MAP.get(k, k): (v if k == "a" else _sanitize_field(_KEY_MAP.get(k, k), v))
                        for k, v in layer2_json.items()
                    }
            elif "a" in layer1_json and isinstance(layer1_json["a"], list):
                target_json = layer1_json

            if not target_json:
                raise DecodingError("Could not locate the config payload in either layer.", format_name=self.format_id)

            final_struct = _process_configs(target_json)
            final_obj = {
                _KEY_MAP.get(k, k): (
                    v if k in {"a", "configs"} and isinstance(v, list) else _sanitize_field(_KEY_MAP.get(k, k), v)
                )
                for k, v in final_struct.items()
            }
            return DecodedConfig(format_id=self.format_id, format_label=self.format_label, data=final_obj)

        raise DecodingError("Failed to decode SSC payload.", format_name=self.format_id)


FORMAT = SscFormat()
