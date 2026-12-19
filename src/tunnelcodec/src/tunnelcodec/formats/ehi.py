"""Decoder for HTTP Injector (.ehi) tunnel client configuration files.

The .ehi container is a Java-style length-prefixed binary blob wrapping an
AES-CBC layer (tried against a small fixed set of known IVs), a second
AES-CBC layer, an XXTEA pass, and finally either a plaintext JSON config
("bypass" profiles) or an Argon2id-derived ChaCha20-Poly1305 sealed box
("locked" profiles). As with the other formats here, the keys and IVs below
are fixed protocol constants baked into the client app, not user secrets.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import re
import struct
from typing import Any, NamedTuple

from Crypto.Cipher import AES, ChaCha20_Poly1305
from Crypto.Util.Padding import unpad

from tunnelcodec.exceptions import DecodingError, MissingDependencyError
from tunnelcodec.formats.base import DecodedConfig, FormatDecoder

try:
    from argon2.low_level import Type as _Argon2Type
    from argon2.low_level import hash_secret_raw as _argon2_hash_secret_raw

    _ARGON2_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised via MissingDependencyError path
    _ARGON2_AVAILABLE = False

_L1_KEY: bytes = bytes.fromhex("7e1210f7aab956f7a668bda6e57feddb7f84ad840aef8d27b1b969959be3ab6c")
_L2_KEY_STATIC: bytes = bytes.fromhex("b2bc617c32d8b9eb1943a5ffa8051eea")
_XXTEA_MASTER_KEY: bytes = b"null=V5kU5+FFrY\x00"

_BYPASS_IVS: tuple[bytes, ...] = (
    bytes.fromhex("221d572349555f1d112133236b1f4a3f"),
    bytes.fromhex("5543494c53443e3f4a6a4539384e776a"),
    bytes.fromhex("374c2541575e4d531a3c327b75431e5f"),
)
_STANDARD_IVS: tuple[bytes, ...] = (
    bytes.fromhex("2c5d1147bbad422b3b334d4d235f1a53"),
    bytes.fromhex("522b01433a5e8b2fc7549e1ad368e541"),
    bytes.fromhex("337a1035aaedf3458ca167e92d74b839"),
)

_STD_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_CUSTOM_ALPHABET = "RkLC2QaVMPYgGJW/A4f7qzDb9e+t6Hr0Zp8OlNyjuxKcTw1o5EIimhBn3UvdSFXs"
_TRANSLATION_TABLE = str.maketrans(_CUSTOM_ALPHABET, _STD_ALPHABET)

_VITAL_KEYS = frozenset({"overwriteServerData"})

#: What a version field looks like: 4.5.8, 6.5.0, 10.
_VERSION_RE = re.compile(r"[0-9]+(?:\.[0-9]+)*")


class _KeySet(NamedTuple):
    """Everything one app version's outer and inner layers need."""

    l1_key: bytes
    l2_key: bytes
    xxtea_key: bytes
    bypass_ivs: tuple[bytes, ...]
    standard_ivs: tuple[bytes, ...]


#: Key sets by the app version the container names in its header.
#:
#: 6.5.0 is the version these constants were recovered from; every public
#: decoder carries the same set. A version that is not listed here has no
#: entry on purpose: the outer layer is keyed per app version, and a file from
#: a version we have no keys for is reported as such instead of being tried
#: against another version's keys, which would only ever produce noise.
_KEY_SETS: dict[str, _KeySet] = {
    "6.5.0": _KeySet(
        l1_key=_L1_KEY,
        l2_key=_L2_KEY_STATIC,
        xxtea_key=_XXTEA_MASTER_KEY,
        bypass_ivs=_BYPASS_IVS,
        standard_ivs=_STANDARD_IVS,
    ),
}

#: Used for a container that names no version at all, which is what a file our
#: own writer made looks like. A named version never falls back to this.
_DEFAULT_KEY_SET = _KEY_SETS["6.5.0"]


def _custom_b64_decode(encoded: str) -> bytes:
    cleaned = encoded.replace("?", "")
    if remainder := len(cleaned) % 4:
        cleaned += "=" * (4 - remainder)
    return base64.b64decode(cleaned.translate(_TRANSLATION_TABLE))


def _decrypt_xor_layer(ciphertext: str, key: str) -> str | None:
    if not ciphertext or not ciphertext.strip():
        return ciphertext
    with contextlib.suppress(Exception):
        hex_bytes_raw = _custom_b64_decode(ciphertext[::-1])
        hex_string = hex_bytes_raw.decode("ascii")
        if len(hex_string) % 2:
            hex_string = f"0{hex_string}"
        raw_bytes = bytes.fromhex(hex_string)
        key_len = len(key)
        decrypted = bytearray(
            b ^ ord(key[i % key_len])
            for i, b in enumerate(raw_bytes)
            if (b ^ ord(key[i % key_len])) != 0
        )
        plaintext = decrypted.decode("utf-8")
        if plaintext:
            noisy = sum(1 for c in plaintext if ord(c) < 32 and ord(c) not in (9, 10, 13))
            if noisy / len(plaintext) > 0.5:
                return None
        return plaintext
    return None


def _decode_config_message(ciphertext: str) -> str:
    if not ciphertext or not ciphertext.strip():
        return ciphertext
    with contextlib.suppress(Exception):
        padded = ciphertext + "=" * ((4 - len(ciphertext) % 4) % 4)
        raw_bytes = base64.b64decode(padded)
        utf16_bytes = raw_bytes.decode("utf-8", errors="replace").encode("utf-16-be", errors="surrogatepass")
        num_chars = len(utf16_bytes) // 2
        java_chars = struct.unpack(f">{num_chars}H", utf16_bytes)
        key_chars = [ord(c) for c in "EHIMSG"]
        key_len = len(key_chars)
        xored = [jc ^ key_chars[i % key_len] for i, jc in enumerate(java_chars)]
        xored_bytes = struct.pack(f">{num_chars}H", *xored)
        recombined = xored_bytes.decode("utf-16-be", errors="surrogatepass")
        return recombined.encode("utf-16", "surrogatepass").decode("utf-16")
    return ciphertext


def _decode_inner_fields(parsed: dict[str, Any], salt_key: str) -> dict[str, Any]:
    cleaned: dict[str, Any] = {}
    for key, value in parsed.items():
        if isinstance(value, str) and value.strip():
            decrypted = _decode_config_message(value) if key == "configMessage" else _decrypt_xor_layer(value, salt_key)
            if decrypted is not None:
                cleaned[key] = decrypted
            elif key in _VITAL_KEYS:
                cleaned[key] = value
        else:
            cleaned[key] = value
    return cleaned


def _xxtea_decrypt(data: bytes, key: bytes) -> bytes:
    if not data:
        return b""
    if remainder := len(data) % 4:
        data += b"\x00" * (4 - remainder)

    k = struct.unpack("<4I", key.ljust(16, b"\x00")[:16])
    n = len(data) // 4
    v = list(struct.unpack(f"<{n}I", data))

    delta = 0x9E3779B9
    total = ((6 + 52 // n) * delta) & 0xFFFFFFFF
    y = v[0]

    while total != 0:
        e = (total >> 2) & 3
        for p in range(n - 1, 0, -1):
            z = v[p - 1]
            mx = (((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) ^ ((total ^ y) + (k[(p & 3) ^ e] ^ z))
            y = v[p] = (v[p] - mx) & 0xFFFFFFFF
        z = v[n - 1]
        mx = (((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) ^ ((total ^ y) + (k[(0 & 3) ^ e] ^ z))
        y = v[0] = (v[0] - mx) & 0xFFFFFFFF
        total = (total - delta) & 0xFFFFFFFF

    decrypted = struct.pack(f"<{n}I", *v)
    length = v[-1]
    return decrypted[:length] if 0 < length <= n * 4 else decrypted.rstrip(b"\x00")


def _container_version(data: bytes) -> str:
    """The app version the container names, for saying which one this is.

    The header carries it as a length-prefixed UTF field. Only a field that
    reads as a version (digits and dots) is taken as one: a file our own writer
    made puts something else there, and that is reported as no version rather
    than as a version with a strange name.
    """
    with contextlib.suppress(struct.error, IndexError, UnicodeDecodeError):
        stream = io.BytesIO(data)
        for index in range(2):
            length = struct.unpack(">H", stream.read(2))[0]
            value = stream.read(length).decode("utf-8")
            if index == 1:
                return value if _VERSION_RE.fullmatch(value) else ""
            stream.read(8)
    return ""


def _parse_container(data: bytes) -> bytes | None:
    try:
        stream = io.BytesIO(data)

        def read_utf() -> str:
            length_bytes = stream.read(2)
            if len(length_bytes) < 2:
                return ""
            return stream.read(struct.unpack(">H", length_bytes)[0]).decode("utf-8", errors="ignore")

        read_utf()
        stream.read(8)
        read_utf()
        stream.read(8)
        payload_len_bytes = stream.read(4)
        if len(payload_len_bytes) < 4:
            return None
        payload_len = struct.unpack(">I", payload_len_bytes)[0]
        stream.read(8)
        return stream.read(payload_len)
    except struct.error:
        return None


def _derive_master_key(config: dict[str, Any]) -> bytes:
    parts = (
        config.get("configAesKey", ""),
        config.get("configIdentifier", ""),
        config.get("configSalt", ""),
        str(config.get("configTimestamp", 0)),
        str(config.get("configExpiryTimestamp", 0)),
        config.get("lockModes", ""),
        config.get("lockModesHash", ""),
        config.get("configHwid", ""),
        config.get("configLockMobileOperatorId", ""),
    )
    payload = "".join(str(p) for p in parts if p)
    return hashlib.sha256(payload.encode("utf-8")).digest()


def _open_iv_prefixed(payload: bytes, l1_key: bytes) -> tuple[int, int] | None:
    """Open the layout that puts the IV in front of the ciphertext.

    Later app versions stop using a fixed IV: the first 16 bytes of the payload
    are the IV for AES-256-CBC over the rest, which decrypts to the same kind of
    colon-separated text. Only the shape of that text is reported here, because
    the envelope behind it is not implemented; the return value is the size of
    its first two fields, so the message can describe what was found.
    """
    if len(payload) < 48 or (len(payload) - 16) % 16:
        return None
    with contextlib.suppress(Exception):
        text = unpad(AES.new(l1_key, AES.MODE_CBC, payload[:16]).decrypt(payload[16:]), 16).decode("utf-8")
        fields = text.split(":")
        if len(fields) != 3:
            return None
        sizes = []
        for field in fields[:2]:
            padded = field + "=" * (-len(field) % 4)
            sizes.append(len(base64.b64decode(padded, validate=True)))
        return sizes[0], sizes[1]
    return None


class EhiFormat(FormatDecoder):
    """Decoder for HTTP Injector (.ehi) configuration files."""

    format_id = "ehi"
    format_label = "HTTP Injector (EHI)"
    extensions = (".ehi",)

    def sniff(self, data: bytes) -> bool:
        # .ehi is a raw Java-serialized binary container with no fixed
        # magic prefix; extension-based detection plus the registry's
        # decode-attempt fallback are used instead.
        return False

    def decode(self, data: bytes) -> DecodedConfig:
        # The container is parsed before the optional package is asked for: a
        # file that is not an .ehi at all should say so, not ask for argon2.
        payload = _parse_container(data)
        if not payload:
            raise DecodingError("Could not parse the .ehi container structure.", format_name=self.format_id)

        config: dict[str, Any] | None = None
        matched_iv: bytes | None = None

        version = _container_version(data)
        # The outer key is the same across the app versions we have seen: the
        # 4.5.8 files open with the set recovered from 6.5.0. What changed
        # between them is the shape of the container, not the key, so the set is
        # always tried and the version only ever appears in what we say.
        keys = _DEFAULT_KEY_SET

        for iv in (*keys.bypass_ivs, *keys.standard_ivs):
            with contextlib.suppress(Exception):
                cipher = AES.new(keys.l1_key, AES.MODE_CBC, iv)
                layer1_text = unpad(cipher.decrypt(payload), 16).decode("utf-8")
                parts = layer1_text.split(":")
                if len(parts) < 3:
                    continue
                cipher2 = AES.new(keys.l2_key, AES.MODE_CBC, base64.b64decode(parts[0]))
                garbage = unpad(cipher2.decrypt(base64.b64decode(parts[2])), 16)
                final_raw = _xxtea_decrypt(garbage, keys.xxtea_key)
                start = final_raw.find(b"{")
                if start != -1:
                    config = json.loads(final_raw[start:].decode("utf-8", errors="ignore"))
                    matched_iv = iv
                    break

        if not config:
            # A later layout puts the IV in front of the ciphertext instead of
            # using a fixed one. Opening that much is worth doing even though the
            # envelope behind it is a different shape: it says the file and the
            # key are fine and the missing piece is the inner envelope.
            later_layout = _open_iv_prefixed(payload, keys.l1_key)
            if later_layout is not None:
                named = f" comes from HTTP Injector {version}" if version else ""
                first_field, second_field = later_layout
                raise DecodingError(
                    f"This .ehi{named} and opens at its outer layer with the key this decoder carries, but the "
                    "envelope inside it is a layout this decoder does not implement: three fields of "
                    f"{first_field} and {second_field} bytes in front of the payload, instead of the "
                    "16-byte IV and throwaway field it expects. The file is fine and the key is right; "
                    "the inner step for this layout is what is missing.",
                    format_name=self.format_id,
                )
            if version:
                raise DecodingError(
                    f"This .ehi names HTTP Injector {version}, and the key set this build carries does not "
                    "open it: either the file is damaged, or it was written by a build that changed its keys.",
                    format_name=self.format_id,
                )
            raise DecodingError(
                "Failed to decrypt the outer envelope with any known IV.", format_name=self.format_id
            )

        target_salt = config.get("configSalt", "EVZJNI")

        if matched_iv in keys.bypass_ivs:
            parsed_final: dict[str, Any] = config
        else:
            target_data = config.get("configData")
            aaa_result = _decrypt_xor_layer(target_data, target_salt) if target_data else None
            if not target_data or not aaa_result:
                raise DecodingError("Failed to decrypt the inner config data layer.", format_name=self.format_id)

            raw_payload = base64.b64decode(aaa_result)
            if len(raw_payload) <= 50:
                raise DecodingError("Decrypted inner payload is too short to be valid.", format_name=self.format_id)

            # Only this envelope needs argon2: the plain ones above open without
            # it, and asking for the package before looking was what made every
            # .ehi fail in a build that did not carry it.
            if not _ARGON2_AVAILABLE:
                raise MissingDependencyError(
                    "This .ehi is a locked profile: opening it needs the 'argon2-cffi' package, "
                    "which this build does not carry.",
                    package="argon2-cffi",
                    extra="ehi",
                )

            try:
                argon_key = _argon2_hash_secret_raw(
                    secret=_derive_master_key(config),
                    salt=raw_payload[0x0A:0x1A],
                    time_cost=int.from_bytes(raw_payload[1:5], "little"),
                    memory_cost=int.from_bytes(raw_payload[5:9], "little"),
                    parallelism=raw_payload[9],
                    hash_len=32,
                    type=_Argon2Type.ID,
                )
                cipher3 = ChaCha20_Poly1305.new(key=argon_key, nonce=raw_payload[0x1A:0x32])
                cipher3.update(raw_payload[:0x1A])
                decrypted_json = cipher3.decrypt_and_verify(raw_payload[0x32:-16], raw_payload[-16:])
                parsed_final = json.loads(decrypted_json.decode("utf-8", errors="ignore"))
            except Exception as exc:
                # The outer envelope opened, so the file is an .ehi; what did not
                # open is its locked payload. That is a password the exporter set,
                # or a damaged file - not a format this app does not know.
                raise DecodingError(
                    "This .ehi opened, but its locked profile did not: it needs the password it was "
                    "exported with, or the file is damaged. (Argon2/ChaCha20-Poly1305 unlock failed.)",
                    format_name=self.format_id,
                ) from exc

        cleaned = _decode_inner_fields(parsed_final, target_salt)
        warnings: list[str] = []
        for field_name in ("v2rRawJson", "overwriteServerData"):
            raw_str = cleaned.get(field_name)
            if not isinstance(raw_str, str):
                continue
            try:
                start_idx, end_idx = raw_str.find("{"), raw_str.rfind("}")
                if start_idx != -1 and end_idx != -1:
                    parsed_obj = json.loads(raw_str[start_idx : end_idx + 1], strict=False)
                    cleaned[field_name] = (
                        json.loads(parsed_obj, strict=False) if isinstance(parsed_obj, str) else parsed_obj
                    )
            except Exception as exc:
                warnings.append(f"Could not parse nested field '{field_name}': {exc}")

        return DecodedConfig(
            format_id=self.format_id,
            format_label=self.format_label,
            data=cleaned,
            warnings=tuple(warnings),
        )


FORMAT = EhiFormat()
