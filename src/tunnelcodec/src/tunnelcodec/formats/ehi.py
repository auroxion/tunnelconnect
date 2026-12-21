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

#: The Argon2 costs a real export asks for, and the most this decoder will do.
#:
#: The three numbers come out of the file, and they are not a hint: Argon2
#: allocates ``memory_cost`` KiB and runs ``time_cost`` passes. A crafted file
#: that asks for 4 GiB or four billion passes is not a config with a strange
#: password, it is a file that freezes or kills the app on import, so the
#: values are checked before they are used and a file outside these bounds is
#: refused as unreasonable rather than reported as damaged.
_ARGON2_MIN_MEMORY_KIB = 8
_ARGON2_MAX_MEMORY_KIB = 256 * 1024
_ARGON2_MAX_TIME_COST = 10
_ARGON2_MAX_PARALLELISM = 8


def _checked_argon2_costs(raw_payload: bytes) -> tuple[int, int, int]:
    """``(time_cost, memory_cost, parallelism)`` from the file, or a refusal."""
    time_cost = int.from_bytes(raw_payload[1:5], "little")
    memory_cost = int.from_bytes(raw_payload[5:9], "little")
    parallelism = raw_payload[9]
    if (
        not 1 <= time_cost <= _ARGON2_MAX_TIME_COST
        or not _ARGON2_MIN_MEMORY_KIB <= memory_cost <= _ARGON2_MAX_MEMORY_KIB
        or not 1 <= parallelism <= _ARGON2_MAX_PARALLELISM
    ):
        raise DecodingError(
            "This .ehi asks for an Argon2 setting no real export uses "
            f"(time_cost={time_cost}, memory_cost={memory_cost} KiB, parallelism={parallelism}). "
            "Refusing to open it: the most this build will run is "
            f"{_ARGON2_MAX_TIME_COST} passes, {_ARGON2_MAX_MEMORY_KIB // 1024} MiB and "
            f"{_ARGON2_MAX_PARALLELISM} lanes. The file is unreasonable, not merely damaged.",
            format_name="ehi",
        )
    return time_cost, memory_cost, parallelism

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
#: decoder carries the same set. Across the versions we have opened, the keys
#: are identical and only the IV that starts the outer layer differs, so a
#: version that is not listed here is a version whose IVs we do not have, not
#: one with different keys. Entries are additive: adding a version appends one.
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


_FIELD_TEXT_RE = re.compile(r"[A-Za-z0-9+/=:]+")


def _field_text_under_another_iv(payload: bytes, l1_key: bytes) -> bool:
    """Whether this payload is ours but was encrypted under an IV we lack.

    In CBC, plaintext block 1 is the ciphertext of block 0 xor block 0's own
    decryption, so it does not depend on the IV at all: with the right key and a
    wrong IV only the first 16 bytes are noise and everything after them is the
    real text. Decrypting from the second block therefore reads back the field
    text even when the IV is unknown, which is what tells "we are missing this
    version's IV" apart from "we are missing this version's keys".
    """
    if len(payload) < 64 or len(payload) % 16:
        return False
    with contextlib.suppress(Exception):
        raw = AES.new(l1_key, AES.MODE_CBC, bytes(16)).decrypt(payload[16:])
        # The first block of that decrypt is noise and the second starts inside
        # the first field, so the tail is checked for the shape of the text
        # rather than parsed: base64 and field separators, nothing else.
        tail = raw[32:]
        while tail and tail[-1] <= 16:  # the block padding, which is not text
            tail = tail[:-1]
        text = tail.decode("utf-8")
        return ":" in text and _FIELD_TEXT_RE.fullmatch(text) is not None
    return False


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
        # The keys are the same across the app versions we have seen; the IV that
        # opens the outer layer is what changes. The set named by the header is
        # the one tried, and it only counts when the whole stack behind it parses
        # to a config, so opening is never a guess. A version we carry no IVs
        # for is reported as that, not blamed on its keys.
        keys = _KEY_SETS.get(version, _DEFAULT_KEY_SET)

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
            if version and version not in _KEY_SETS and _field_text_under_another_iv(payload, keys.l1_key):
                raise DecodingError(
                    f"This .ehi comes from HTTP Injector {version}, and its outer layer starts with an IV "
                    "this build does not carry for that version, so it does not open yet. The key is right: "
                    "under it the payload reads back as clean field text, so the file is not damaged and "
                    "nothing is missing but that version's IV.",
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

            time_cost, memory_cost, parallelism = _checked_argon2_costs(raw_payload)
            try:
                argon_key = _argon2_hash_secret_raw(
                    secret=_derive_master_key(config),
                    salt=raw_payload[0x0A:0x1A],
                    time_cost=time_cost,
                    memory_cost=memory_cost,
                    parallelism=parallelism,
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
