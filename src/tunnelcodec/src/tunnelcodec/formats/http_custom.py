"""Decoder for HTTP Custom (.hc) tunnel client configuration files.

HTTP Custom stores its config as a nested, versioned envelope: an outer XOR
layer, a JSON shell, then a payload split into pipe-delimited tokens that are
individually obfuscated with one of a small set of static ChaCha20 keys, a
byte-substitution cipher ("JKL"), or (in newer builds) AES-ECB behind an XOR
pass ("RST"). None of this is secret key material belonging to any user or
server; the constants below are protocol-level obfuscation parameters
intrinsic to the file format itself, the same way a fixed IV or magic number
would be, and are required to parse the format at all.
"""

from __future__ import annotations

import base64
import contextlib
import json
import re
from typing import Any

from Crypto.Cipher import AES, ChaCha20
from Crypto.Util.Padding import unpad

from tunnelcodec.exceptions import DecodingError
from tunnelcodec.formats.base import DecodedConfig, FormatDecoder

_CHACHA_KEYS: list[bytes] = [
    bytes.fromhex("2be4342943c6f91ff58987f41a1aafd179eeb4e053f5cea55b11d6a7db58bd7d"),
    bytes.fromhex("3380aa278b744ba5b529a7f32fa803e48749280dae378345d9b526cf1dbce372"),
    bytes.fromhex("cea9305c95168b162a335b137c61983b8df54e6375da01136547890f14c5fac3"),
    bytes.fromhex("4beeace0e42bae8f29470cf40cf2dfacd5f4e1f751912bf52e803c8c85792193"),
    bytes.fromhex("f8e5f6ebea90558eb32229da24fd0fb7d813091dafe89bb2954fda33b4c60f63"),
    bytes.fromhex("81342f558a6273bac4548d473f54c4ffc7c41747dee81369acab9c787d41ab9c"),
    bytes.fromhex("45635e6fc70486e2fd10d3c2b4780f02d0b4c5f4aa929fc54f86bb8fa4417944"),
    bytes.fromhex("3d632a251c9820f2baf83e15498d27548fc67921cb437f8ce48505989378adea"),
]

_RST_KEYS: list[bytes] = [
    b"JN1k3YHc2.6_v235", b"JN1k3YHc_2.7_v71", b"JN1k3YHc2.7.ps69",
    b"JN1k3YHc2.7.6950", b"Jn1K3yHc2.8.ps08", b"Jn1K3yHc2.9.ps6c",
    b"Zk:L7>WKaiK*s9>D", b"!<f!&WIlM**R.B0X", b"b4a5opinx2uloec6",
]

_JKL_KEY_OLD: bytes = bytes([
    0xD5, 0xD4, 0xD3, 0xD2, 0xD1, 0xD0, 0xCF, 0xCE, 0xCD, 0xCC,
    0xBD, 0xBC, 0xBB, 0xBA, 0xB9, 0xB8, 0xB7, 0xB6, 0xB5, 0xB4,
])

_JKL_KEY_NEW: bytes = bytes([
    8, 9, 10, 11, 12, 13, 14, 15, 17, 17,
    5, 4, 3, 2, 1, 0, 255, 254, 253, 252,
])

_TOKEN_MAP: dict[int, str] = {
    0: "payload", 1: "proxy", 2: "lockAllConfig", 3: "blockedByRoot",
    4: "expiryTime", 5: "noteEnabled", 6: "notes", 7: "sshField",
    8: "mobileDataAndLockProvider", 9: "unlockUserAndPass", 10: "ovpnConfig",
    11: "ovpnUserAndPass", 12: "sni", 13: "unlockUserAndPass2",
    14: "unknown14", 15: "blockedByHwid", 16: "cloudConfig",
    17: "psiphon", 18: "name", 19: "blockArea",
    20: "connectionMode", 21: "blockedByPassword", 22: "unknown22",
    23: "extraSniffer", 24: "psiphon2", 25: "v2rayEnabled",
    26: "v2rayConfig", 27: "version", 28: "slowDnsEnabled",
    29: "slowDnsServer", 30: "slowDnsPublicKey", 31: "dnsResolver",
}

_BRAILLE_ALPHABET: str = "⠁⠃⠉⠙⠑⠋⠛⠓⠊⠚⠅⠇⠍⠝⠕⠏⠟⠗⠎⠞⠥⠧⠺⠭⠽⠵⠼⠁⠼⠃⠼⠉⠼⠙⠼⠑⠼⠋⠼⠛⠼⠓⠼⠊⠼⠚"
_STATIC_NONCE: bytes = b"\xdb" * 8
_RST_XOR_KEY: bytes = bytes(range(2, 22))
_ENTRY_XOR_KEY_HEX: str = "e382e4b8adc386f09f9293"


def _clean_hex(raw: str) -> str:
    cleaned = re.sub(r"[^0-9a-fA-F]", "", raw or "")
    return f"0{cleaned}" if len(cleaned) % 2 else cleaned


def _is_hex(value: str) -> bool:
    return bool(value and len(value) >= 16 and re.fullmatch(r"[0-9a-fA-F]+", value))


def _is_mostly_printable(value: str, strict: bool = False) -> bool:
    if not value:
        return False
    if len(value) < 4:
        return True
    printable = sum(1 for c in value if c.isprintable() or c in "\t\n\r")
    return (printable / len(value)) > (0.90 if strict else 0.80)


def _extract_scaled_digits(data: str, iv: int) -> str:
    if not data:
        return ""
    out = bytearray()
    for match in re.finditer(r"(-?\d+)\.(-?\d+)", data):
        a, b = int(match.group(1)) - iv, int(match.group(2)) - iv
        with contextlib.suppress(Exception):
            divisor = 1 << b
            if divisor:
                out.append((a // divisor) % 256)
    return out.decode("utf-8", errors="ignore")


def _decrypt_braille(ciphertext: str) -> str:
    try:
        return bytes(
            (_BRAILLE_ALPHABET.index(ciphertext[i]) * 16 + _BRAILLE_ALPHABET.index(ciphertext[i + 1])) & 255
            for i in range(0, len(ciphertext) - 1, 2)
        ).decode("utf-8")
    except ValueError:
        return ciphertext


def _process_credentials(raw_value: str, is_ssh: bool = False) -> str:
    if not raw_value:
        return raw_value
    if is_ssh and raw_value[0] in _BRAILLE_ALPHABET:
        raw_value = _decrypt_braille(raw_value)

    pattern = r"^([\w.-]+):([\d-]+)@(.+):(.+)$" if is_ssh else r"^([^:]+):(.+)$"
    match = re.match(pattern, raw_value)
    if not match:
        return raw_value

    groups = match.groups()
    user_enc, pass_enc = groups[-2:]
    user_dec = _extract_scaled_digits(user_enc, len(re.findall(r"(-?\d+)\.(-?\d+)", user_enc)))
    pass_dec = _extract_scaled_digits(pass_enc, len(re.findall(r"(-?\d+)\.(-?\d+)", pass_enc)))
    final_user, final_pass = user_dec or user_enc, pass_dec or pass_enc
    return f"{groups[0]}:{groups[1]}@{final_user}:{final_pass}" if is_ssh else f"{final_user}:{final_pass}"


def _chacha_decrypt(raw_input: str, key: bytes, nonce: bytes = _STATIC_NONCE) -> str:
    if not raw_input:
        return ""
    with contextlib.suppress(Exception):
        data = bytes.fromhex(_clean_hex(raw_input))
        if len(data) > 16:
            cipher = ChaCha20.new(key=key, nonce=nonce)
            cipher.seek(64)
            return cipher.decrypt(data[:-16]).decode("utf-8", errors="ignore")
    return ""


def _rst_decrypt(encrypted: str) -> str | None:
    with contextlib.suppress(Exception):
        xored = bytes(b ^ _RST_XOR_KEY[i % 20] for i, b in enumerate(encrypted.encode("utf-8")))
        ciphertext = base64.b64decode(xored)
        for key in _RST_KEYS:
            with contextlib.suppress(Exception):
                plain = unpad(AES.new(key, AES.MODE_ECB).decrypt(ciphertext), AES.block_size)
                text = plain.decode("utf-8", errors="ignore")
                if "[splitConfig]" in text:
                    return text
    return None


def _jkl_decrypt(value: str, is_new: bool = False) -> str:
    if not value:
        return value
    key = _JKL_KEY_NEW if is_new else _JKL_KEY_OLD
    with contextlib.suppress(Exception):
        pad = len(value) % 4
        padded = value + "=" * (4 - pad) if pad else value
        data = bytearray(base64.b64decode(padded, validate=True))
        for i, byte in enumerate(data):
            k = key[i % 20]
            data[i] = (((byte ^ 0xFF) & 0xCA) | (byte & 0x35)) ^ (((k ^ 0xFF) & 0xCA) | (k & 0x35))
        return base64.b64decode(data.decode("utf-8"), validate=True).decode("utf-8")
    return value


def _decrypt_token_field(token: str, dynamic_nonce: bytes) -> str:
    if not token or token in {"true", "false", "lifeTime", "[splitPsiphon][splitPsiphon]"} or token.startswith("<"):
        return token

    candidates: list[bytes] = []
    clean = _clean_hex(token)
    if _is_hex(clean) and len(clean) >= 32:
        with contextlib.suppress(Exception):
            candidates.append(bytes.fromhex(clean))
    if len(token) > 16:
        with contextlib.suppress(Exception):
            candidates.append(token.encode("latin-1"))
        with contextlib.suppress(Exception):
            candidates.append(token.encode("utf-8"))

    for data_bytes in dict.fromkeys(candidates):
        if len(data_bytes) <= 16:
            continue
        ciphertext = data_bytes[:-16]
        for key in _CHACHA_KEYS:
            with contextlib.suppress(Exception):
                cipher = ChaCha20.new(key=key, nonce=dynamic_nonce)
                cipher.seek(64)
                decrypted = cipher.decrypt(ciphertext).decode("utf-8", errors="ignore")
                for is_new in (True, False):
                    out = _jkl_decrypt(decrypted, is_new)
                    if out and out != decrypted and _is_mostly_printable(out):
                        return out
                looks_structured = any(x in decrypted for x in ("HTTP", "@", ":", "{"))
                if (_is_mostly_printable(decrypted, strict=True) and looks_structured) or decrypted.isalnum():
                    return decrypted

    for is_new in (True, False):
        out = _jkl_decrypt(token, is_new)
        if out != token and _is_mostly_printable(out):
            return out
    return token


def _extract_initial_payload(data: bytes, hex_key: str) -> str | None:
    with contextlib.suppress(Exception):
        key_bytes = bytes.fromhex(hex_key)
        key_len = len(key_bytes)
        try:
            encrypted = data.decode("utf-8", errors="ignore").encode("latin-1", errors="ignore")
        except Exception:
            encrypted = data
        return bytes(b ^ key_bytes[i % key_len] for i, b in enumerate(encrypted)).decode("utf-8")
    return None


class HttpCustomFormat(FormatDecoder):
    """Decoder for HTTP Custom (.hc) configuration files."""

    format_id = "http_custom"
    format_label = "HTTP Custom"
    extensions = (".hc",)

    def sniff(self, data: bytes) -> bool:
        # HTTP Custom's outer envelope is a byte-for-byte XOR of the whole
        # file with a fixed key; there is no plaintext magic number to
        # check cheaply, so extension-based detection is authoritative and
        # this format relies on the registry's decode-attempt fallback.
        return False

    def decode(self, data: bytes) -> DecodedConfig:
        hex_payload = _extract_initial_payload(data, _ENTRY_XOR_KEY_HEX) if data else None
        if not hex_payload:
            raise DecodingError("Could not recover the outer payload envelope.", format_name=self.format_id)

        outer_text = _chacha_decrypt(hex_payload, _CHACHA_KEYS[5])
        if not outer_text.startswith("{"):
            raise DecodingError("Outer layer did not decode to a JSON object.", format_name=self.format_id)

        try:
            outer: dict[str, Any] = json.loads(outer_text)
        except json.JSONDecodeError as exc:
            raise DecodingError(f"Outer JSON envelope is malformed: {exc}", format_name=self.format_id) from exc

        cfg_obj = outer.get("cfg", {})
        is_new_format = isinstance(cfg_obj, dict) and "content" in cfg_obj

        meta_values: dict[str, str] = {}
        protections: dict[str, str] = {}
        target_cipher: Any
        split_delim: Any

        if is_new_format:
            for key, name in {"b": "hwid", "f": "area"}.items():
                meta_value = str(outer.get(key) or cfg_obj.get(key) or "")
                if meta_value:
                    meta_values[name] = protections[name] = meta_value
            target_cipher = cfg_obj.get("content")
            split_delim = "[splitConfig]"
        else:
            raw_a = outer.get("a")
            obj_a: dict[str, Any] = raw_a if isinstance(raw_a, dict) else {}
            for key, name in {"bb": "hwid", "e": "password", "fe": "area", "ed": "provider"}.items():
                raw_value = outer.get(key) if key == "e" else obj_a.get(key)
                if raw_value:
                    decoded = _chacha_decrypt(str(raw_value), _CHACHA_KEYS[7])
                    if decoded:
                        meta_values[name] = protections[name] = decoded
            target_cipher = outer.get("xy") or obj_a.get("xy")
            split_delim = outer.get("uv") or obj_a.get("uv")

        if not target_cipher or not split_delim:
            raise DecodingError("Config payload or field delimiter missing from envelope.", format_name=self.format_id)

        hwid = meta_values.get("hwid")
        password = meta_values.get("password")
        provider = meta_values.get("provider")
        area = meta_values.get("area")
        def to_hex(value: str | None) -> str:
            return value.encode().hex() if value else ""

        if hwid and not any((password, provider, area)):
            derived_hex = to_hex(hwid) * 2
        else:
            derived_hex = to_hex(password) + to_hex(hwid) + to_hex(provider) + to_hex(area)

        dynamic_nonce = bytearray(_STATIC_NONCE)
        if derived_hex:
            with contextlib.suppress(Exception):
                for i, b in enumerate(bytes.fromhex(derived_hex)[:8]):
                    dynamic_nonce[i] = b

        if is_new_format:
            payload_text = _rst_decrypt(str(target_cipher))
            if not payload_text:
                for chacha_key in _CHACHA_KEYS:
                    candidate = _chacha_decrypt(str(target_cipher), chacha_key)
                    if candidate and split_delim in candidate:
                        payload_text = candidate
                        break
        else:
            payload_text = _chacha_decrypt(str(target_cipher), _CHACHA_KEYS[1])

        if not payload_text:
            raise DecodingError("Failed to decrypt the config payload with any known key.", format_name=self.format_id)

        config_data: dict[str, Any] = {}
        warnings: list[str] = []
        for index, token in enumerate(payload_text.split(str(split_delim))):
            if index in {22, 24}:
                continue

            label = _TOKEN_MAP.get(index, f"field_{index}")
            value: Any
            if is_new_format:
                value = _decrypt_token_field(token, bytes(dynamic_nonce))
            else:
                value = _chacha_decrypt(token, _CHACHA_KEYS[7], bytes(dynamic_nonce)) if _is_hex(token) else token
                value = _jkl_decrypt(value, is_new=False)

            if index == 7:
                value = _process_credentials(value, is_ssh=True)
            elif index == 11:
                value = _process_credentials(value, is_ssh=False)

            if not value:
                continue
            if isinstance(value, str):
                value = value.replace(
                    "88a05e8772eac3e5703e0cd26c6e6f23de72fb09f7ee5a43283d1681f19d", ""
                )
                if value.startswith(("{", "[")):
                    try:
                        value = json.loads(value)
                    except json.JSONDecodeError:
                        warnings.append(f"Field '{label}' looked like JSON but failed to parse.")

            if isinstance(value, str) and _is_hex(value):
                continue
            config_data[label] = value

        result = {"protections": protections, "config": config_data}
        return DecodedConfig(
            format_id=self.format_id,
            format_label=self.format_label,
            data=result,
            warnings=tuple(warnings),
        )


FORMAT = HttpCustomFormat()
