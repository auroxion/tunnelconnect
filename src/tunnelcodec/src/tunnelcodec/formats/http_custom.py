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

import ast
import base64
import contextlib
import hashlib
import hmac
import json
import re
import struct
from typing import Any

from Crypto.Cipher import AES, ChaCha20
from Crypto.Util.Padding import unpad

from tunnelcodec.exceptions import DecodingError
from tunnelcodec.formats import http_custom_hcx4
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

# --- verified record layer -------------------------------------------------
# Real files wrap every individual value in a ChaCha20-Poly1305 record using
# the *original* Poly1305 construction (message = LE64(0) || ciphertext ||
# LE64(len), no AAD) rather than the RFC 8439 layout, and the record key is
# fixed per slot class.  Slot 27 ("version") tells which content key the file
# generation used.
_FIELD_COUNT = 32
_RECORD_MIN_HEX = 32
_MAIN_KEY: bytes = _CHACHA_KEYS[1]
_FIELD_KEY: bytes = _CHACHA_KEYS[7]
_CONTENT_KEY_BY_VERCFG: dict[int, int] = {51: 5, 54: 0, 57: 1}
_FIELD_MARKER: str = "88a05e8772eac3e5703e0cd26c6e6f23de72fb09f7ee5a43283d1681f19d"
_SKIP_SLOTS: frozenset[int] = frozenset({22, 24})

# --- modern HCCFG envelope (app builds 8.x) --------------------------------
# An XChaCha20 envelope: 24-byte salt, then the JSON manifest, then a 16-byte
# trailer.  Keys come from two published implementations (see README).
_HCCFG_OUTER_KEY: bytes = bytes.fromhex("88702df6ae8c089c9478b8cd2bd3f30961b3574a58063d024bdc50f6b779e26f")
_HCCFG_SEAL_KEY: bytes = bytes.fromhex("9ba7ff3baf33db7aad807a86574b7ca55bef2f048ead51f3a1fe0cff389db3b3")
_HCCFG_SEAL_INFO: bytes = bytes.fromhex(
    "95dd433d7e4a0be02d55cc62553edcfc8f077fe780be5a7da7f861c2558dc181"
    "38cabb40b2f81a5a30b11a97cbcf0fed755aa8c2b5495e9bc0c1902077a4cd92"
)
_HCCFG_APP_ID = "xyz.easypro.httpcustom"
_HCCFG_SCHEMAS = frozenset({2, 5, 7})
_HCCFG_SCHEDULE = "n7"
_HCCFG_NONCE_BYTES = 24
_HCCFG_TAG_BYTES = 16
_HCCFG_RUNTIME_HEADER = b"HPR1"
_HCCFG_SECTION_HEADER = b"HPC1"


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


def _lenient_json(text: str) -> Any:
    """Repair the shapes these fields arrive in when plain JSON will not do.

    Some builds write a Python repr instead of JSON, and some leave a byte or two
    after the object. Both are recoverable, and recovering them matters for the
    fields that carry a name: an SNI that cannot be read is a TLS session that
    cannot be opened.
    """
    try:
        return ast.literal_eval(text)
    except (ValueError, SyntaxError):
        pass
    for closing in ("}", "]"):
        end = text.rfind(closing)
        if end > 0:
            try:
                return json.loads(text[: end + 1])
            except ValueError:
                continue
    raise ValueError("not JSON")


_PLACEHOLDER = re.compile(r"^\[[a-zA-Z_][a-zA-Z0-9_]*\]$")


def _json_field(value: str, label: str, warnings: list[str]) -> Any:
    """Parse a field that looks like JSON, and say what happened when it does not."""
    if not value.startswith(("{", "[")):
        return value
    if _PLACEHOLDER.match(value):
        # A placeholder such as [host], not a broken array: it is substituted
        # later, and warning about it sends the reader after a fault that is
        # not there.
        return value
    for attempt in (json.loads, _lenient_json):
        try:
            return attempt(value)
        except (ValueError, SyntaxError, TypeError):
            continue
    warnings.append(
        f"Field '{label}' looked like JSON but failed to parse; it was kept as text, "
        "so anything that needed a value out of it is missing."
    )
    return value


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


def _latin_bytes(data: bytes) -> bytes:
    """Return the byte sequence the app XORs, without losing bytes.

    The outer layer XORs the file's *character* values, so a UTF-8 file has to
    be mapped back to one byte per character.  Invalid UTF-8 is used raw, and a
    character above 0xFF (which cannot round-trip) aborts the mapping instead of
    silently shifting every later byte.
    """
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return data
    out = bytearray()
    for char in text:
        code = ord(char)
        if code > 0xFF:
            return data
        out.append(code)
    return bytes(out)


def _unwrap_outer_hex(data: bytes) -> str | None:
    """XOR the outer layer and return the hexadecimal text it carries.

    Real files are sometimes saved with a stray trailing newline or space that
    is not part of the ciphertext, so a few trailing bytes are trimmed before
    giving up.
    """
    if not data:
        return None
    latin = _latin_bytes(data)
    key = bytes.fromhex(_ENTRY_XOR_KEY_HEX)
    key_len = len(key)
    for cut in range(9):
        body = latin[: len(latin) - cut] if cut else latin
        if not body:
            continue
        raw = bytes(b ^ key[i % key_len] for i, b in enumerate(body))
        text = raw.decode("latin-1")
        cleaned = re.sub(r"[^0-9a-fA-F]", "", text)
        if len(cleaned) >= 32 and len(cleaned) == len(text):
            return cleaned
    return None


def _poly1305(one_time_key: bytes, message: bytes) -> bytes:
    """Raw Poly1305 (the layout the app uses), without any RFC 8439 framing.

    pycryptodome only exposes Poly1305 through its AES or RFC 8439 helpers, so
    the MAC is computed here directly from the one-time key.
    """
    r = int.from_bytes(one_time_key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(one_time_key[16:32], "little")
    modulus = (1 << 130) - 5
    accumulator = 0
    for start in range(0, len(message), 16):
        block = message[start : start + 16]
        accumulator = ((accumulator + int.from_bytes(block + b"\x01", "little")) * r) % modulus
    return ((accumulator + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _keystream(key: bytes, nbytes: int, offset: int = 0) -> bytes:
    cipher = ChaCha20.new(key=key, nonce=_STATIC_NONCE)
    if offset:
        cipher.seek(offset)
    return cipher.encrypt(bytes(nbytes))


def _open_sealed(key: bytes, blob: bytes) -> bytes | None:
    """Open one ChaCha20-Poly1305 record, verifying its tag.

    Returns ``None`` when the tag does not verify, which is the only honest
    answer for a wrong key: the caller must not treat a bad tag as plaintext.
    """
    if len(blob) < 16:
        return None
    ciphertext, tag = blob[:-16], blob[-16:]
    one_time_key = _keystream(key, 32)
    authenticated = bytes(8) + ciphertext + struct.pack("<Q", len(ciphertext))
    if not hmac.compare_digest(_poly1305(one_time_key, authenticated), tag):
        return None
    cipher = ChaCha20.new(key=key, nonce=_STATIC_NONCE)
    cipher.seek(64)
    return cipher.decrypt(ciphertext)


def _is_record(value: str) -> bool:
    """The app's own rule: an even-length hex token of at least 32 chars."""
    return (
        bool(value)
        and len(value) >= _RECORD_MIN_HEX
        and len(value) % 2 == 0
        and re.fullmatch(r"[0-9a-fA-F]+", value) is not None
    )


def _open_record(key: bytes, value: str) -> str | None:
    if not _is_record(value):
        return None
    with contextlib.suppress(Exception):
        plain = _open_sealed(key, bytes.fromhex(value))
        if plain is not None:
            return plain.decode("utf-8")
    return None


def _jkl_open(value: str) -> str:
    """Strip the JKL layer (base64 -> repeating XOR -> base64) when it applies.

    The value is returned unchanged unless both base64 layers decode and the
    result reads as text, so ordinary values are never mangled.
    """
    if not value or len(value) < 8:
        return value
    with contextlib.suppress(Exception):
        first = base64.b64decode(value.strip() + "=" * (-len(value.strip()) % 4), validate=True)
        middle = bytes(b ^ _JKL_KEY_OLD[i % 20] for i, b in enumerate(first))
        text = base64.b64decode(middle, validate=True).decode("utf-8")
        if text and _is_mostly_printable(text):
            return text
    return value


def _open_envelope(data: bytes) -> dict[str, Any] | None:
    """Recover the outer JSON shell, or ``None`` if this is not one."""
    hex_payload = _unwrap_outer_hex(data)
    if not hex_payload:
        return None
    outer_text = _chacha_decrypt(hex_payload, _CHACHA_KEYS[5])
    if not outer_text.startswith("{"):
        return None
    with contextlib.suppress(json.JSONDecodeError, UnicodeDecodeError):
        outer = json.loads(outer_text)
        if isinstance(outer, dict):
            return outer
    return None


def _decode_verified(outer: dict[str, Any], format_id: str, format_label: str) -> DecodedConfig | None:
    """Decode a shell whose records authenticate, or return ``None``.

    ``None`` means this file does not use the authenticated record layer (an
    older or hand-built file), and the caller must fall back to the historical
    decoder rather than guess.
    """
    container: dict[str, Any] | None = None
    content = outer.get("cfg")
    if isinstance(content, dict) and isinstance(content.get("content"), str):
        blob = content["content"]
        delimiter = "[splitConfig]"
        ver_cfg = outer.get("verCfg")
        key_index = _CONTENT_KEY_BY_VERCFG.get(ver_cfg) if isinstance(ver_cfg, int) else None
        keys = [_CHACHA_KEYS[key_index]] if key_index is not None else []
        keys += [k for i, k in enumerate(_CHACHA_KEYS) if i != key_index]
    else:
        candidate = outer.get("a")
        if not isinstance(candidate, dict) or not isinstance(candidate.get("xy"), str):
            return None
        blob = candidate["xy"]
        delimiter = candidate.get("uv")
        container = candidate
        keys = [_MAIN_KEY]
        if not isinstance(delimiter, str) or not delimiter:
            return None

    joined: str | None = None
    for key in keys:
        with contextlib.suppress(Exception):
            plain = _open_sealed(key, bytes.fromhex(blob))
            if plain is None:
                continue
            text = plain.decode("utf-8")
            if text.count(delimiter) == _FIELD_COUNT - 1:
                joined = text
                break
    if joined is None:
        return None

    protections: dict[str, str] = {}
    if container is not None:
        for key, name in {"bb": "hwid", "e": "password", "fe": "area", "ed": "provider"}.items():
            value = _open_record(_FIELD_KEY, container.get(key) or "")
            if value:
                protections[name] = value
        build = _open_record(_FIELD_KEY, container.get("vw") or "")
        if build:
            protections["build"] = build

    config: dict[str, Any] = {}
    warnings: list[str] = []
    for index, token in enumerate(joined.split(delimiter)):
        if index in _SKIP_SLOTS:
            continue
        label = _TOKEN_MAP.get(index, f"field_{index}")
        value: Any = _open_record(_FIELD_KEY, token)
        if value is None:
            value = token
        value = _jkl_open(value)
        if index == 7:
            value = _process_credentials(value, is_ssh=True)
        elif index == 11:
            value = _process_credentials(value, is_ssh=False)
        if not value:
            continue
        if isinstance(value, str):
            value = value.replace(_FIELD_MARKER, "")
            value = _json_field(value, label, warnings)
        if isinstance(value, str) and _is_hex(value):
            # A record that did not authenticate stays opaque; do not emit it.
            warnings.append(f"Field '{label}' could not be decrypted.")
            continue
        config[label] = value

    if not config:
        return None
    return DecodedConfig(
        format_id=format_id,
        format_label=format_label,
        data={"protections": protections, "config": config},
        warnings=tuple(warnings),
    )


# ---------------------------------------------------------------------------
# Modern HCCFG envelope
# ---------------------------------------------------------------------------
def _hkdf_sha256(secret: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt or bytes(32), secret, hashlib.sha256).digest()
    okm = b""
    block = b""
    counter = 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


def _xchacha_decrypt(key: bytes, nonce: bytes, data: bytes) -> bytes | None:
    with contextlib.suppress(Exception):
        cipher = ChaCha20.new(key=key, nonce=nonce)
        cipher.seek(64)
        return cipher.decrypt(data)
    return None


def _hccfg_manifest(data: bytes) -> dict[str, Any] | None:
    """Open the outer XChaCha20 envelope of a modern .hc file."""
    latin = _latin_bytes(data)
    for candidate in (data, latin):
        if len(candidate) < _HCCFG_NONCE_BYTES + _HCCFG_TAG_BYTES + 2:
            continue
        for cut in range(9):
            body = candidate[: len(candidate) - cut] if cut else candidate
            if len(body) <= _HCCFG_NONCE_BYTES + _HCCFG_TAG_BYTES:
                continue
            plain = _xchacha_decrypt(
                _HCCFG_OUTER_KEY,
                body[:_HCCFG_NONCE_BYTES],
                body[_HCCFG_NONCE_BYTES : len(body) - _HCCFG_TAG_BYTES],
            )
            if not plain:
                continue
            with contextlib.suppress(json.JSONDecodeError, UnicodeDecodeError):
                manifest = json.loads(plain)
                if isinstance(manifest, dict) and manifest.get("a") == "HCCFG":
                    return manifest
    return None


def _hccfg_item(item: Any, key: bytes) -> bytes | None:
    if not isinstance(item, dict):
        return None
    salt = item.get("b")
    blob = item.get("c")
    if not isinstance(salt, str) or not isinstance(blob, str):
        return None
    with contextlib.suppress(Exception):
        salt_bytes = bytes.fromhex(salt)
        ciphertext = bytes.fromhex(blob)
        if len(salt_bytes) != _HCCFG_NONCE_BYTES or len(ciphertext) <= _HCCFG_TAG_BYTES:
            return None
        plain = _xchacha_decrypt(key, salt_bytes, ciphertext[:-_HCCFG_TAG_BYTES])
        if plain is None:
            return None
        if plain.startswith(_HCCFG_RUNTIME_HEADER) and len(plain) > 4 + _HCCFG_NONCE_BYTES + _HCCFG_TAG_BYTES:
            rest = plain[4:]
            return _xchacha_decrypt(key, rest[:_HCCFG_NONCE_BYTES], rest[_HCCFG_NONCE_BYTES : -_HCCFG_TAG_BYTES])
        return plain
    return None


def _parse_hpc1(data: bytes) -> dict[str, Any] | None:
    """Parse a length-prefixed HPC1 profile section."""
    if not data.startswith(_HCCFG_SECTION_HEADER):
        return None
    view = memoryview(data)[len(_HCCFG_SECTION_HEADER) :]
    offset = 0

    def read_uint() -> int | None:
        nonlocal offset
        if offset + 4 > len(view):
            return None
        value = int.from_bytes(view[offset : offset + 4], "big")
        offset += 4
        return value

    def read_text() -> str | None:
        nonlocal offset
        length = read_uint()
        if length is None or offset + length > len(view):
            return None
        text = bytes(view[offset : offset + length]).decode("utf-8", errors="replace")
        offset += length
        return text

    if read_uint() is None:
        return None
    fields = {}
    for name in ("name", "protocol", "host"):
        value = read_text()
        if value is None:
            return None
        fields[name] = value
    port = read_uint()
    if port is None:
        return None
    fields["port"] = port
    for name in ("username", "password", "payload", "options"):
        value = read_text()
        if value is None:
            return None
        fields[name] = value
    options = fields.get("options")
    if isinstance(options, str) and options.startswith("{"):
        with contextlib.suppress(json.JSONDecodeError):
            fields["options"] = json.loads(options)
    return fields


def _hccfg_section(plain: bytes) -> Any:
    profile = _parse_hpc1(plain)
    if profile is not None:
        return profile
    text = plain.decode("utf-8", errors="replace")
    with contextlib.suppress(json.JSONDecodeError, UnicodeDecodeError):
        return json.loads(text)
    return text


def _decode_hccfg(data: bytes, format_id: str, format_label: str) -> DecodedConfig | None:
    """Decode a modern HCCFG envelope, or ``None`` when this is not one."""
    manifest = _hccfg_manifest(data)
    if manifest is None:
        return None

    schema = manifest.get("b")
    schedule = manifest.get("e")
    protected = manifest.get("h")
    if protected not in (0, None, False):
        raise DecodingError(
            "This .hc file is password protected; the unlock key is not recoverable offline.",
            format_name=format_id,
        )
    if schema not in _HCCFG_SCHEMAS:
        raise DecodingError(
            f"HCCFG schema {schema!r} is not supported (known: 2, 5, 7).", format_name=format_id
        )
    if schedule != _HCCFG_SCHEDULE:
        raise DecodingError(
            f"HCCFG key schedule {schedule!r} is not supported (known: {_HCCFG_SCHEDULE}).",
            format_name=format_id,
        )

    key_hex = manifest.get("g")
    fields = manifest.get("f")
    version = manifest.get("n")
    if not isinstance(key_hex, str) or not isinstance(fields, list):
        raise DecodingError("HCCFG manifest is missing its key or field list.", format_name=format_id)
    try:
        gkey = bytes.fromhex(key_hex)
    except ValueError as exc:
        raise DecodingError("HCCFG manifest carries an invalid key.", format_name=format_id) from exc
    if len(gkey) != 32:
        raise DecodingError("HCCFG manifest carries an invalid key.", format_name=format_id)

    version_text = "" if version is None else str(version)
    field_csv = ",".join(str(item) for item in fields)
    header = b"\x00".join(
        [b"HCCFG", _HCCFG_APP_ID.encode(), b"1", field_csv.encode(), version_text.encode(), gkey]
    )
    header_key = hmac.new(
        _HCCFG_SEAL_KEY, b"\xd3" + _HCCFG_SEAL_INFO[:32] + header, hashlib.sha256
    ).digest()
    info = f"app-config|{schedule}|{_HCCFG_APP_ID}|1|{field_csv}"
    if version_text:
        info += f"|{version_text}"
    session_key = _hkdf_sha256(header_key, gkey, info.encode())

    sections: dict[str, Any] = {}
    main_item = manifest.get("i")
    if isinstance(main_item, dict):
        plain = _hccfg_item(main_item, session_key)
        if plain is None:
            raise DecodingError(
                "HCCFG manifest section did not decrypt with the derived key.", format_name=format_id
            )
        sections[str(main_item.get("a") or "main")] = _hccfg_section(plain)
    for item in manifest.get("j") or []:
        label = item.get("a") if isinstance(item, dict) else None
        plain = _hccfg_item(item, session_key)
        if plain is None:
            raise DecodingError(
                f"HCCFG section {label!r} did not decrypt with the derived key.", format_name=format_id
            )
        sections[str(label or len(sections))] = _hccfg_section(plain)

    if not sections:
        raise DecodingError("HCCFG envelope carried no sections.", format_name=format_id)

    return DecodedConfig(
        format_id=format_id,
        format_label=format_label,
        data={
            "protections": {},
            "config": sections,
            "container": {
                "schema": schema,
                "schedule": schedule,
                "version": version_text,
                "fields": [str(item) for item in fields],
            },
        },
    )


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
        outer = _open_envelope(data) if data else None
        if outer is not None:
            verified = _decode_verified(outer, self.format_id, self.format_label)
            if verified is not None:
                return verified
            return self._decode_legacy_shell(outer)

        modern = _decode_hccfg(data, self.format_id, self.format_label)
        if modern is not None:
            return modern

        # The newest generation (builds 899, 934 and 942) is a different
        # container again, and says so with its own error when it opens but
        # cannot be read - a password-protected file, say.
        newest = http_custom_hcx4.decode(data)
        if newest is not None:
            return newest

        text_config = _decode_text_config(data, self.format_id, self.format_label)
        if text_config is not None:
            return text_config

        raise DecodingError("Could not recover the outer payload envelope.", format_name=self.format_id)

    def _decode_legacy_shell(self, outer: dict[str, Any]) -> DecodedConfig:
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
                value = _json_field(value, label, warnings)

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


# -- the text config shape -----------------------------------------------------
#
# Not every .hc is a binary envelope. Some are plain text: a header comment and a
# [payload] section, or an INI-style document with [connection], [payload] and
# [ssh]. Both were distributed as .hc files, and both used to end at "could not
# recover the outer payload envelope", which says nothing about a file anybody
# can read with their eyes.

_TEXT_SECTION = re.compile(r"^[ \t]*\[([A-Za-z][A-Za-z0-9 ._-]*)\][ \t]*$")
_TEXT_KEY = re.compile(r"^[ \t]*([A-Za-z][A-Za-z0-9_.-]*)[ \t]*=[ \t]*(.*?)[ \t]*$")
_TEXT_COMMENT_STARTS = ("#", ";", "//")


def _text_sections(data: bytes) -> tuple[list[str], dict[str, dict[str, Any]]] | None:
    """Split a text config into its leading comments and its sections.

    A ``[name]`` line opens a section. Inside one, ``key = value`` lines become
    entries and every other line is kept as the section's body, which is what a
    payload is. ``None`` for anything that is not text.
    """
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None
    if "\x00" in text:
        return None

    comments: list[str] = []
    sections: dict[str, dict[str, Any]] = {}
    current: dict[str, Any] | None = None
    for line in text.splitlines():
        header = _TEXT_SECTION.match(line)
        if header is not None:
            current = sections.setdefault(header.group(1).strip().lower(), {"keys": {}, "body": []})
            continue
        stripped = line.strip()
        if stripped.startswith(_TEXT_COMMENT_STARTS):
            if current is None and stripped:
                comments.append(stripped.lstrip("#;/ ").strip())
            continue
        if current is None:
            continue
        entry = _TEXT_KEY.match(line)
        if entry is not None:
            current["keys"][entry.group(1).strip().lower()] = entry.group(2)
            continue
        current["body"].append(line.rstrip())

    if not sections:
        return None
    return comments, sections


def _text_payload(body: list[str]) -> str:
    """A payload written over several lines, in the token form the codec uses."""
    lines = list(body)
    while lines and not lines[-1].strip():
        lines.pop()
    if not lines:
        return ""
    payload = "[crlf]".join(lines)
    if not payload.endswith("[crlf][crlf]") and not payload.endswith("\r\n\r\n"):
        # A request has to end with a blank line. The file's own trailing blank
        # line was the one that did it, and it was stripped above.
        payload = payload.rstrip() + "[crlf][crlf]"
    return payload


def _text_truth(value: object, default: bool = False) -> bool:
    text = str(value if value is not None else "").strip().lower()
    if not text:
        return default
    return text in {"true", "1", "yes", "on"}


def _decode_text_config(data: bytes, format_id: str, format_label: str) -> DecodedConfig | None:
    """Read a text .hc, or ``None`` when this is not one.

    The result carries the same ``config`` shape the binary envelopes produce, so
    one profile builder serves every shape: ``sshField`` in its
    ``host:port@user:pass`` form, ``payload``, ``sni`` and the SSL switch in
    ``connection_settings.methods``.
    """
    parsed = _text_sections(data)
    if parsed is None:
        return None
    comments, sections = parsed

    named = any("http custom" in comment.lower() for comment in comments)
    if not named and not {"ssh", "payload"} <= set(sections):
        # A random text file with one bracket line in it is not a config.
        return None

    connection = sections.get("connection", {}).get("keys", {})
    ssh = sections.get("ssh", {}).get("keys", {})
    payload = _text_payload(sections.get("payload", {}).get("body", []))
    if not _text_truth(connection.get("use_payload"), default=True):
        payload = ""

    host = str(ssh.get("host", "")).strip()
    port = str(ssh.get("port", "")).strip()
    username = str(ssh.get("username", ssh.get("user", ""))).strip()
    password = str(ssh.get("password", ssh.get("pass", ""))).strip()
    ssh_field = f"{host}:{port or 22}@{username}:{password}" if host else ""

    methods = ["SSL"] if _text_truth(connection.get("use_ssl")) else []
    config: dict[str, Any] = {
        "name": (comments[0] if comments else "") or "HTTP Custom profile",
        "sshField": ssh_field,
        "payload": payload,
        "sni": str(connection.get("sni", "")).strip(),
        "connection_settings": {"methods": methods},
        # What the file said, kept as it was read so nothing is lost on the way.
        "text_config": {
            name: {"keys": dict(section["keys"]), "body": list(section["body"])}
            for name, section in sections.items()
        },
    }
    return DecodedConfig(
        format_id=format_id,
        format_label=format_label,
        data={"config": config, "text_shape": True},
        warnings=("This .hc is a text config, not one of the binary envelopes.",),
    )
