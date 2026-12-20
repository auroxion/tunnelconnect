"""HTTP Custom's modern container, as written by app builds 899, 934 and 942.

The `.hc` files this decodes are a different generation from the two envelopes
in :mod:`tunnelcodec.formats.http_custom`. The file is text again, but it is a
Latin-1 rendering of a binary envelope: every byte of the envelope was written
as the character with that code point and the file was then saved as UTF-8, so
mapping each character back to its code point returns the bytes.

What the bytes hold:

    envelope   a 24-byte nonce, the XChaCha20-Poly1305 ciphertext of a JSON
               manifest, and the 16-byte tag. The key is derived, not fixed,
               and the manifest is authenticated with the AAD
               ``HCX4|xyz.easypro.httpcustom|1``.
    manifest   a JSON object: ``a`` is "HCCFG", ``b`` the container version
               (10, 12 or 14), ``e`` the key schedule ("n11", "n15" or "n19"),
               ``g`` the 32-byte salt, ``f`` the parts of the config, ``n`` the
               reader build, ``h`` the protection mode, ``i`` the main section
               and ``j`` the profile sections.
    sections   each is a nonce and a ciphertext in hex. The session key comes
               from the salt and the container's own description of itself; for
               n15 and n19 each section is then keyed again by its own AAD, so a
               section cannot be moved into another file or another slot.
    profile    a packed ``HPC1`` record: eleven fields, length-prefixed, or a
               JSON object. A profile can carry a second envelope behind an
               ``HPR1`` header, and a payload of its own beside it.

Where this knowledge comes from: the container is described by the public
decryptor github.com/kralonur/multi-vpn-decryptor-rs (MIT), whose compatibility
table names these builds and containers, and it was checked here against a real
container-14 file exported by build 942. The implementation below is written
from that description; no code from that project is used or copied. The
constants - the package id, the certificate digest, the precomputed SHA-256
states, the domain bytes and the AAD strings - are protocol-level values that
every copy of the app carries and that no .hc file can be opened without.

Only the unpassworded containers are decoded. A file whose manifest carries a
protection mode other than 0 is refused by name rather than guessed at.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import struct
from typing import Any

from Crypto.Cipher import ChaCha20_Poly1305

from tunnelcodec.exceptions import DecodingError
from tunnelcodec.formats.base import DecodedConfig

PACKAGE = "xyz.easypro.httpcustom"

_NONCE_BYTES = 24
_TAG_BYTES = 16
_RUNTIME_HEADER = b"HPR1"
_PACKED_HEADER = b"HPC1"

#: Every key in this generation is derived from this digest, which the app
#: carries as its own certificate fingerprint. It is a protocol constant.
_CERTIFICATE_DIGEST = bytes.fromhex(
    "95dd433d7e4a0be02d55cc62553edcfc8f077fe780be5a7da7f861c2558dc181"
)

#: SHA-256 states after the app's 64-byte HMAC ipad and opad blocks, one pair
#: per generation. Starting from these is what makes the derivation "native":
#: the app never hashes the HMAC key, it begins at the state it already has.
_N11_IPAD = (0x82515A9A, 0xF6EC05FC, 0xF650B6CD, 0x523F8CE6, 0xEDF419EC, 0x1D6D6573, 0x66FF1B89, 0xF40A0181)
_N11_OPAD = (0x82185B01, 0x35CB48BE, 0xDB6C3846, 0xBD714EC5, 0x627728AF, 0xDBAAE4DB, 0x463FBF8D, 0x88A24381)
_N15_IPAD = (0xAABD3A1E, 0x3D63A211, 0xE615B378, 0x46A07517, 0x11F5CAB4, 0xA7AEF829, 0x83C7543B, 0x2D971AB7)
_N15_OPAD = (0x423FCB79, 0xC4DD3DC8, 0x57D814AC, 0x1660ED59, 0xDBB328B7, 0xCC389261, 0x06F1803E, 0xE3130C6B)
_N19_IPAD = (0xBE68D8A0, 0x4972CC8B, 0xFB623F3A, 0x71B28162, 0xFEFAE202, 0xB892B6D7, 0x61211CB5, 0x47B148AE)
_N19_OPAD = (0x29EC5B88, 0xE7AACC30, 0xE7F995A0, 0xFE072DFB, 0x1D8962B0, 0x035437DB, 0xBBA98361, 0x4B991E23)

#: Container version, key schedule and the states that go with it.
_SCHEMES: dict[str, tuple[int, tuple[int, ...], tuple[int, ...], bytes]] = {
    "n11": (10, _N11_IPAD, _N11_OPAD, b""),
    "n15": (12, _N15_IPAD, _N15_OPAD, b"hc-config-content-v12"),
    "n19": (14, _N19_IPAD, _N19_OPAD, b"hc-config-content-v14"),
}

#: The two AEAD and key-derivation names the manifest may carry, in long form.
_AEAD_NAMES = {"s1": "XCHACHA20P1305", "XCHACHA20P1305": "XCHACHA20P1305"}
_KDF_NAMES = {"h1": "NATIVE-HKDF-SHA256", "NATIVE-HKDF-SHA256": "NATIVE-HKDF-SHA256"}

_ENVELOPE_AAD = f"HCX4|{PACKAGE}|1".encode()
_ENVELOPE_PREFIX = f"hc-envelope-seal-v4 {PACKAGE}".encode()
_ENVELOPE_SALT = b"hc-envelope-seal-salt-v4"
_ENVELOPE_INFO = b"hc-envelope-seal-info-v4"
_PART_SALT = b"hc-config-part-v12"

#: The packed profile's fields, in the order they are written.
_PROFILE_FIELDS = (
    "name", "protocol", "host", "port", "username", "password", "sni",
    "config_json", "sort_order", "created_at", "creator_profile_id",
)

_SHA256_K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)


def _rotr(value: int, count: int) -> int:
    return ((value >> count) | (value << (32 - count))) & 0xFFFFFFFF


def _compress(state: tuple[int, ...], block: bytes) -> tuple[int, ...]:
    """One SHA-256 block, starting from an existing state rather than the IV."""
    words = list(struct.unpack(">16I", block))
    for index in range(16, 64):
        s0 = _rotr(words[index - 15], 7) ^ _rotr(words[index - 15], 18) ^ (words[index - 15] >> 3)
        s1 = _rotr(words[index - 2], 17) ^ _rotr(words[index - 2], 19) ^ (words[index - 2] >> 10)
        words.append((words[index - 16] + s0 + words[index - 7] + s1) & 0xFFFFFFFF)

    a, b, c, d, e, f, g, h = state
    for index in range(64):
        s1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        choice = (e & f) ^ (~e & g)
        temp1 = (h + s1 + choice + _SHA256_K[index] + words[index]) & 0xFFFFFFFF
        s0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        majority = (a & b) ^ (a & c) ^ (b & c)
        temp2 = (s0 + majority) & 0xFFFFFFFF
        h, g, f, e, d, c, b, a = g, f, e, (d + temp1) & 0xFFFFFFFF, c, b, a, (temp1 + temp2) & 0xFFFFFFFF
    return tuple((x + y) & 0xFFFFFFFF for x, y in zip(state, (a, b, c, d, e, f, g, h)))


def _sha256_from_state(state: tuple[int, ...], data: bytes) -> bytes:
    """Finish a SHA-256 that has already absorbed one 64-byte block."""
    padded = bytearray(data)
    padded.append(0x80)
    while len(padded) % 64 != 56:
        padded.append(0)
    padded += ((64 + len(data)) * 8).to_bytes(8, "big")
    current = tuple(state)
    for start in range(0, len(padded), 64):
        current = _compress(current, bytes(padded[start : start + 64]))
    return b"".join(word.to_bytes(4, "big") for word in current)


def _hkdf_expand_one(salt: bytes, material: bytes, info: bytes) -> bytes:
    """HKDF-SHA256 with a single output block: enough for one 32-byte key."""
    pseudorandom = hmac.new(salt or bytes(32), material, hashlib.sha256).digest()
    return hmac.new(pseudorandom, info + b"\x01", hashlib.sha256).digest()


def _native_key(
    domain: int, ipad: tuple[int, ...], opad: tuple[int, ...], prefix: bytes, salt: bytes, info: bytes
) -> bytes:
    """The app's own HMAC, then one HKDF block, as the newer builds derive keys."""
    material = bytes([domain]) + _CERTIFICATE_DIGEST + prefix
    inner = _sha256_from_state(ipad, material)
    material_key = _sha256_from_state(opad, inner)
    return _hkdf_expand_one(salt, material_key, info)


def _open(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes | None:
    """Open one XChaCha20-Poly1305 box, or return None when it does not verify."""
    if len(ciphertext) <= _TAG_BYTES or len(nonce) != _NONCE_BYTES:
        return None
    try:
        cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
        cipher.update(aad)
        return cipher.decrypt_and_verify(ciphertext[:-_TAG_BYTES], ciphertext[-_TAG_BYTES:])
    except ValueError:
        return None


def _as_bytes(data: bytes) -> list[bytes]:
    """The byte sequences this file could be: as it is, and Latin-1 mapped.

    The app writes the envelope one character per byte and saves the file as
    UTF-8, so the mapped form is the real one; the raw form is tried as well so
    a file that was written as plain binary also opens.
    """
    candidates = [data]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return candidates
    if all(ord(char) <= 0xFF for char in text):
        mapped = bytes(ord(char) for char in text)
        if mapped != data:
            candidates.append(mapped)
    return candidates


def _envelope_key() -> bytes:
    return _native_key(0xE9, _N11_IPAD, _N11_OPAD, _ENVELOPE_PREFIX, _ENVELOPE_SALT, _ENVELOPE_INFO)


def manifest(data: bytes) -> dict[str, Any] | None:
    """Open the outer envelope, or return None when this is not that generation."""
    key = _envelope_key()
    for candidate in _as_bytes(data):
        for cut in range(9):
            body = candidate[: len(candidate) - cut] if cut else candidate
            if len(body) <= _NONCE_BYTES + _TAG_BYTES:
                continue
            plaintext = _open(key, body[:_NONCE_BYTES], body[_NONCE_BYTES:], _ENVELOPE_AAD)
            if plaintext is None:
                continue
            with contextlib.suppress(json.JSONDecodeError, UnicodeDecodeError):
                parsed = json.loads(plaintext)
                if isinstance(parsed, dict) and parsed.get("a") == "HCCFG":
                    return parsed
    return None


def _unhex(value: Any) -> bytes | None:
    if not isinstance(value, str):
        return None
    try:
        return bytes.fromhex(value)
    except ValueError:
        return None


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _session(manifest_data: dict[str, Any]) -> tuple[bytes, bytes, str, int]:
    """The session key, its AAD, the key schedule and the container version."""
    container = manifest_data.get("b")
    schedule = _text(manifest_data.get("e"))
    if schedule not in _SCHEMES:
        raise DecodingError(
            f"HTTP Custom container {container!r} uses key schedule {schedule!r}, which this "
            f"decoder does not know (known: {', '.join(sorted(_SCHEMES))}).",
            format_name="http_custom",
        )
    expected, ipad, opad, content_info = _SCHEMES[schedule]
    if container != expected:
        raise DecodingError(
            f"HTTP Custom key schedule {schedule!r} belongs to container {expected}, not {container!r}.",
            format_name="http_custom",
        )
    aead = _AEAD_NAMES.get(_text(manifest_data.get("c")))
    kdf = _KDF_NAMES.get(_text(manifest_data.get("d")))
    if aead is None or kdf is None:
        raise DecodingError(
            "This HTTP Custom container uses a cipher or key derivation this decoder does not "
            f"know ({manifest_data.get('c')!r}, {manifest_data.get('d')!r}).",
            format_name="http_custom",
        )
    protection = manifest_data.get("h")
    if protection not in (0, None):
        raise DecodingError(
            "This HTTP Custom config is password protected; the unlock key is not recoverable offline.",
            format_name="http_custom",
        )

    parts = manifest_data.get("f")
    if not isinstance(parts, list) or not all(isinstance(part, str) for part in parts):
        raise DecodingError("HTTP Custom manifest has no field list.", format_name="http_custom")
    joined = ",".join(parts)

    reader = manifest_data.get("n")
    reader = reader if isinstance(reader, int) and reader > 0 else 0
    suffix = f"|{reader}" if reader else ""
    aad = (
        f"HCCFG|{container}|{aead}|{kdf}|{schedule}|{PACKAGE}|1|{joined}|0{suffix}"
    ).encode()

    salt = _unhex(manifest_data.get("g"))
    if not salt or len(salt) != 32:
        raise DecodingError("HTTP Custom manifest carries no usable salt.", format_name="http_custom")

    if schedule == "n11":
        prefix = f"HCCFG\0{PACKAGE}\x001\0{joined}\0".encode()
        if reader:
            prefix += f"{reader}\0".encode()
        prefix += salt
        info = f"app-config|n11|{PACKAGE}|1|{joined}{suffix}".encode()
        session_key = _native_key(0xE9, ipad, opad, prefix, salt, info)
    else:
        session_key = _native_key(0xF1, ipad, opad, aad, salt, content_info)

    return session_key, aad, schedule, int(container)


def _section_key(session_key: bytes, schedule: str, section_aad: bytes) -> bytes:
    if schedule == "n11":
        return session_key
    return _hkdf_expand_one(_PART_SALT, session_key, section_aad)


def _open_section(
    section: Any, session_key: bytes, session_aad: bytes, schedule: str, context: str | None = None
) -> bytes | None:
    """Open one section, or the second envelope a profile can carry."""
    if not isinstance(section, dict):
        return None
    name = _text(section.get("a")) if context is None else context
    nonce = _unhex(section.get("b"))
    ciphertext = _unhex(section.get("c"))
    if nonce is None or ciphertext is None:
        return None
    aad = session_aad + b"\x00" + name.encode()
    return _open(_section_key(session_key, schedule, aad), nonce, ciphertext, aad)


def _unpack_profile(raw: bytes) -> dict[str, Any] | None:
    """Read the packed ``HPC1`` profile: eleven length-prefixed fields."""
    if not raw.startswith(_PACKED_HEADER) or len(raw) < 8:
        return None
    rest = raw[8:]
    fields: dict[str, Any] = {}
    for name in _PROFILE_FIELDS:
        if name == "created_at":
            if len(rest) < 8:
                return None
            fields[name] = int.from_bytes(rest[:8], "big", signed=True)
            rest = rest[8:]
        elif name in ("port", "sort_order"):
            if len(rest) < 4:
                return None
            fields[name] = int.from_bytes(rest[:4], "big", signed=True)
            rest = rest[4:]
        else:
            if len(rest) < 4:
                return None
            length = int.from_bytes(rest[:4], "big")
            rest = rest[4:]
            if len(rest) < length:
                return None
            fields[name] = rest[:length].decode("utf-8", errors="replace")
            rest = rest[length:]
    if rest:
        return None
    return fields


def _profile_from_section(section: Any, session_key: bytes, session_aad: bytes, schedule: str) -> dict[str, Any] | None:
    """A profile section: an optional second envelope, then a packed or JSON profile."""
    plaintext = _open_section(section, session_key, session_aad, schedule)
    if plaintext is None:
        return None
    if plaintext.startswith(_RUNTIME_HEADER):
        inner = plaintext[len(_RUNTIME_HEADER) :]
        if len(inner) <= _NONCE_BYTES + _TAG_BYTES:
            return None
        name = _text(section.get("a"))
        aad = session_aad + b"\x00" + f"{name}:r".encode()
        opened = _open(
            _section_key(session_key, schedule, aad), inner[:_NONCE_BYTES], inner[_NONCE_BYTES:], aad
        )
        if opened is None:
            return None
        plaintext = opened
    packed = _unpack_profile(plaintext)
    if packed is not None:
        return packed
    with contextlib.suppress(json.JSONDecodeError, UnicodeDecodeError):
        parsed = json.loads(plaintext)
        if isinstance(parsed, dict):
            return parsed
    return None


def _protected_payload(section: Any, session_key: bytes, session_aad: bytes, schedule: str) -> str:
    """The payload a profile carries beside itself, when it has one."""
    secret = section.get("d") if isinstance(section, dict) else None
    if not isinstance(secret, dict):
        return ""
    name = _text(section.get("a"))
    nonce = _unhex(secret.get("a"))
    ciphertext = _unhex(secret.get("b"))
    if nonce is None or ciphertext is None:
        return ""
    aad = session_aad + b"\x00" + f"{name}:x".encode()
    opened = _open(_section_key(session_key, schedule, aad), nonce, ciphertext, aad)
    if opened is None:
        return ""
    return opened.decode("utf-8", errors="replace")


def _config_from_profile(profile: dict[str, Any], payload: str) -> dict[str, Any]:
    """The same label set the legacy decoder produces, so one builder reads both.

    HTTP Custom's own fields are kept under their own names in ``modern``; the
    flat labels are what the profile builder in the app understands.
    """
    host = str(profile.get("host") or "").strip()
    port = profile.get("port") if isinstance(profile.get("port"), int) else 0
    username = str(profile.get("username") or "")
    password = str(profile.get("password") or "")
    config_json: dict[str, Any] = {}
    raw_json = profile.get("config_json")
    if isinstance(raw_json, str) and raw_json.strip():
        with contextlib.suppress(json.JSONDecodeError):
            parsed = json.loads(raw_json)
            if isinstance(parsed, dict):
                config_json = parsed

    proxy = str(config_json.get("proxy") or "").strip()
    custom_payload = str(config_json.get("customPayload") or "")
    return {
        "name": str(profile.get("name") or "") or f"HTTP Custom · {host}",
        # "host:port@user:pass", which is the shape the builder already parses.
        "sshField": f"{host}:{port}@{username}:{password}" if host else "",
        "proxy": proxy,
        "payload": payload or custom_payload,
        "sni": str(profile.get("sni") or ""),
        "modern": profile,
        "connection_settings": config_json,
    }


def decode(data: bytes) -> DecodedConfig | None:
    """Decode a modern-container .hc file, or return None when this is not one."""
    manifest_data = manifest(data)
    if manifest_data is None:
        return None

    session_key, session_aad, schedule, container = _session(manifest_data)
    main_section = manifest_data.get("i")
    main_plaintext = _open_section(main_section, session_key, session_aad, schedule)
    if main_plaintext is None:
        raise DecodingError(
            "The HTTP Custom manifest opened, but its main section did not authenticate.",
            format_name="http_custom",
        )
    config_document: Any = None
    with contextlib.suppress(json.JSONDecodeError, UnicodeDecodeError):
        config_document = json.loads(main_plaintext)

    warnings: list[str] = []
    sections = manifest_data.get("j")
    sections = sections if isinstance(sections, list) else []
    configs: list[dict[str, Any]] = []
    raw_profiles: list[dict[str, Any]] = []
    for section in sections:
        profile = _profile_from_section(section, session_key, session_aad, schedule)
        if profile is None:
            warnings.append("A profile in this config did not decode and was left out.")
            continue
        payload = _protected_payload(section, session_key, session_aad, schedule)
        raw_profiles.append(profile)
        configs.append(_config_from_profile(profile, payload))

    if not configs:
        raise DecodingError(
            "The HTTP Custom config opened, but it carries no profile this app can use.",
            format_name="http_custom",
        )

    protections: dict[str, Any] = {}
    if isinstance(config_document, dict):
        guard = config_document.get("g")
        if isinstance(guard, dict) and any(value not in (None, False, "", [], 0) for value in guard.values()):
            protections = guard

    return DecodedConfig(
        format_id="http_custom",
        format_label="HTTP Custom",
        data={
            "protections": protections,
            "config": configs[0],
            "extra_profiles": configs[1:],
            "container": {
                "generation": "modern",
                "container_version": container,
                "key_scheme": schedule,
                "reader_build": manifest_data.get("n"),
                "parts": manifest_data.get("f"),
                "profiles": raw_profiles,
                "document": config_document,
            },
        },
        warnings=tuple(warnings),
    )
