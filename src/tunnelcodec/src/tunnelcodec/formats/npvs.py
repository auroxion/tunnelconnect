"""Decoder for NPV Tunnel (.npvs / .npv4) configuration containers.

NPV Tunnel (Vonmatrix, Android package ``com.napsternetlabs.napsternetv``,
formerly NapsternetV) exports its configs in four different containers, all
under the same file extensions. This module recognises each of them from the
content, because the extension says nothing:

``NPVO1``
    Open export: the marker, a newline, then a plain JSON document
    ``{"configs": [...]}``. No key material at all. Individual values are
    wrapped in ``npvs1:<base64url>`` sentinels that decode to the real text.

``NPVT1`` / ``NPVTSUB1``
    The legacy text container (three comma-separated base64 sections). It is
    not handled here; the ``npvt`` decoder owns it and this module hands the
    file over unchanged.

``NPVS`` version 0/1 (generation 1)
    Binary envelope: magic, version byte, big-endian header length, a JSON
    header, then a ChaCha20-Poly1305 body sealed with the header as AAD and a
    64-byte trailing signature field. The content key (DEK) arrives in a
    60-byte wrap inside the header, unlocked either by a creator passphrase
    (PBKDF2-HMAC-SHA256) or by the app's white-box key derivation
    (``wbaes-ctr-sha256``, generation 1). The white-box tables are the same
    protocol constants the ``npvt`` decoder already ships.

``NPVS`` version 5 (generation 2, "compact" envelope)
    Binary header with a fixed layout, a length-prefixed sealed metadata
    block, and an ``NPF\\x01`` body of individually authenticated field
    records whose keys are HKDF-derived from the DEK. Only the
    creator-passphrase unlock method is decoded here: the AppKey method needs
    the generation-2 white-box table, which this library does not carry.

Passphrase-protected files cannot be opened without the passphrase, which
only the person who shared the config has. Like the other formats in this
package, decoding fails with a reason rather than guessing.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import hmac
import json
from typing import Any

from Crypto.Cipher import ChaCha20_Poly1305

from tunnelcodec.exceptions import DecodingError, PassphraseRequired, WrongPassphrase
from tunnelcodec.formats import npvt as _npvt
from tunnelcodec.formats.base import DecodedConfig, FormatDecoder

_OPEN_MARKER = b"NPVO1"
_LEGACY_MARKERS = (b"NPVT1", b"NPVTSUB1")
_MAGIC = b"NPVS"

#: The older .npv4 export is not a container at all: it is one line of five
#: fields separated by ``]``, each base64. The first field is a small JSON
#: header (an id, the root/store flags, and whether a password was set), the
#: second and fourth are 16-character salts, and the third and fifth are the
#: payload. Every public sample found so far was exported with a password, so
#: the payload cannot be opened without it.
_LEGACY_SEPARATOR = b"]"
_LEGACY_PART_COUNT = 5

_GEN1_VERSIONS = (0, 1)
_GEN2_VERSION = 5

#: Compact (generation 2) header offsets and sizes.
_GEN2_HEADER_REVISION = 1
_GEN2_HEADER_FIXED = 135
_GEN2_KEY_BLOCK_OFFSET = 53
_GEN2_CONFIG_ID_SIZE = 16
_GEN2_CREATOR_SIZE = 33
_GEN2_RECIPIENT_PK_SIZE = 32
_GEN2_RECIPIENT_WRAP_SIZE = 0x5D
_GEN2_PASS_BLOCK_SIZE = 80
_GEN2_APPKEY_BLOCK_SIZE = 78
_GEN2_SALT_SIZE = 16
_GEN2_NONCE_SIZE = 12
_GEN2_KEY_SIZE = 32
_GEN2_SIGNATURE_SIZE = 64
_GEN2_BODY_MAGIC = b"NPF\x01"
_GEN2_SENTINEL_SEQ = 0xFFFF
_GEN2_METADATA_INFO = b"NPVS-v5/metadata"
_GEN2_FIELD_KEY_INFO = b"NPV-fields-v1/field/"
_GEN2_RECORD_AAD_INFO = b"NPV-fields-v1/record/"

_METHOD_RECIPIENT = 0
_METHOD_PASSPHRASE = 1
_METHOD_APPKEY = 2

_GEN1_WRAP_SIZE = 60
_GEN1_KEY_SIZE = 32
_GEN1_SALT_SIZE = 16
_GEN1_SIGNATURE_SIZE = 64
_GEN1_KDF_APPKEY = "wbaes-ctr-sha256"
_GEN1_KDF_PASSPHRASE = "pbkdf2-hmac-sha256"
_GEN1_APPKEY_PREFIX = b"npvtunnel/appkey/v1 "
_GEN1_MAX_ITERATIONS = 10_000_000

_SENTINEL_PREFIX = "npvs1:"
_SENTINEL_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-")

_MAX_CONTAINER_SIZE = 8 << 20


# ---------------------------------------------------------------------------
# Small shared helpers
# ---------------------------------------------------------------------------


def _b64url(value: str) -> bytes:
    """Decode base64url that may or may not be padded."""
    text = value.strip()
    padding = "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(text + padding)
    except (binascii.Error, ValueError) as exc:
        raise DecodingError(f"Invalid base64url field in the NPVS container: {exc}", format_name="npvs") from exc


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = _GEN2_KEY_SIZE) -> bytes:
    """HKDF-SHA256 (RFC 5869) with a single output block count."""
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    output = b""
    block = b""
    counter = 1
    while len(output) < length:
        block = hmac.new(prk, block + info + bytes((counter,)), hashlib.sha256).digest()
        output += block
        counter += 1
    return output[:length]


def _open_aead(key: bytes, nonce: bytes, sealed: bytes, aad: bytes) -> bytes:
    """Open a ChaCha20-Poly1305 message (ciphertext followed by its tag)."""
    if len(sealed) < 16:
        raise DecodingError("Sealed block is shorter than its authentication tag.", format_name="npvs")
    cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
    cipher.update(aad)
    try:
        return cipher.decrypt_and_verify(sealed[:-16], sealed[-16:])
    except ValueError as exc:
        raise DecodingError(
            "The container's authentication tag did not verify, so its contents cannot be trusted.",
            format_name="npvs",
        ) from exc


def _sentinel_text(token: str) -> str:
    """Decode one ``npvs1:<base64url>`` sentinel to the text it carries."""
    raw = _b64url(token)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def _decode_sentinels_in_text(text: str) -> str:
    """Replace every ``npvs1:`` sentinel inside a JSON document with its text.

    The sentinel can wrap either a bare value (``uuid-…``) or a whole JSON
    fragment including its own quoting and separators, so the substitution
    happens on the document text rather than on parsed values.
    """
    if _SENTINEL_PREFIX not in text:
        return text
    out: list[str] = []
    index = 0
    while True:
        start = text.find(_SENTINEL_PREFIX, index)
        if start < 0:
            out.append(text[index:])
            return "".join(out)
        out.append(text[index:start])
        cursor = start + len(_SENTINEL_PREFIX)
        while cursor < len(text) and text[cursor] in _SENTINEL_ALPHABET:
            cursor += 1
        token = text[start + len(_SENTINEL_PREFIX) : cursor]
        if not token:
            out.append(_SENTINEL_PREFIX)
            index = start + len(_SENTINEL_PREFIX)
            continue
        try:
            out.append(_sentinel_text(token))
        except DecodingError:
            out.append(text[start:cursor])
        index = cursor


def _decode_sentinels_in_value(value: Any) -> Any:
    """Fallback sentinel decoding for an already-parsed document."""
    if isinstance(value, str):
        if not value.startswith(_SENTINEL_PREFIX):
            return value
        try:
            decoded = _sentinel_text(value[len(_SENTINEL_PREFIX) :])
        except DecodingError:
            return value
        if len(decoded) >= 2 and decoded.startswith('"') and decoded.endswith('"'):
            return decoded[1:-1]
        return decoded
    if isinstance(value, dict):
        return {key: _decode_sentinels_in_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_decode_sentinels_in_value(item) for item in value]
    return value


def _text_payload(payload: bytes) -> dict[str, Any]:
    """Interpret a decrypted NPV payload as config JSON or as a link list."""
    text = payload.decode("utf-8", errors="replace").strip()
    if not text:
        raise DecodingError("The container decrypted to an empty payload.", format_name="npvs")

    for candidate in (_decode_sentinels_in_text(text), text):
        try:
            parsed = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            configs = parsed.get("configs")
            if isinstance(configs, list):
                return {"configs": [_decode_sentinels_in_value(item) for item in configs]}
            return {"configs": [_decode_sentinels_in_value(parsed)]}
        if isinstance(parsed, list):
            return {"configs": [_decode_sentinels_in_value(item) for item in parsed]}

    if "://" in text:
        return {"links": [line.strip() for line in text.splitlines() if "://" in line]}

    raise DecodingError(
        "The container decrypted, but its payload is neither a config list nor a share-link list.",
        format_name="npvs",
    )


def _policy_summary(policy: Any) -> dict[str, Any]:
    """Keep the creator-set policy fields worth showing to a user."""
    if not isinstance(policy, dict):
        return {}
    keep = ("displayMessage", "customServerMessage", "expiresAt", "configVersion", "attestationLevel")
    return {key: policy[key] for key in keep if policy.get(key) not in (None, "", False)}


# ---------------------------------------------------------------------------
# Container parsers
# ---------------------------------------------------------------------------


def _parse_open(data: bytes) -> dict[str, Any]:
    """NPVO1: plain JSON behind a marker line."""
    text = data.decode("utf-8", errors="replace").lstrip()
    if text.startswith("NPVO1"):
        text = text[len("NPVO1") :].lstrip("\r\n")
    try:
        parsed = json.loads(_decode_sentinels_in_text(text))
    except json.JSONDecodeError as exc:
        raise DecodingError(f"NPVO1 payload is not valid JSON: {exc}", format_name="npvs") from exc
    if not isinstance(parsed, dict) or not isinstance(parsed.get("configs"), list):
        raise DecodingError("NPVO1 payload has no 'configs' list.", format_name="npvs")
    return {
        "container": "open",
        "configs": [_decode_sentinels_in_value(item) for item in parsed["configs"]],
    }


def _gen1_unlock(header: dict[str, Any], passphrase: str | None = None) -> tuple[bytes, str]:
    """Return the content key and a one-word unlock method for a gen-1 header."""
    app_key = header.get("appKey")
    if isinstance(app_key, dict):
        if app_key.get("kdf") != _GEN1_KDF_APPKEY:
            raise DecodingError(
                f"This .npvs uses the unknown app-key derivation {app_key.get('kdf')!r}.",
                format_name="npvs",
            )
        if int(app_key.get("keyId", 0) or 0) != 1:
            raise DecodingError(
                f"This .npvs was locked with app-key generation {app_key.get('keyId')!r}, "
                "which this decoder does not carry.",
                format_name="npvs",
            )
        salt = _b64url(str(app_key.get("salt", "")))
        wrap = _b64url(str(app_key.get("wrap", "")))
        if len(salt) != _GEN1_SALT_SIZE or len(wrap) != _GEN1_WRAP_SIZE:
            raise DecodingError("This .npvs has a malformed app-key block.", format_name="npvs")
        for key in _whitebox_appkeys(salt):
            try:
                return _open_aead(key, wrap[:12], wrap[12:], salt), "appkey"
            except DecodingError:
                continue
        raise DecodingError(
            "The app-key wrap in this .npvs did not open with the white-box tables this build carries; "
            "it was written by a newer NPV Tunnel generation.",
            format_name="npvs",
        )

    passphrase_block = header.get("passphrase")
    if isinstance(passphrase_block, dict):
        if not passphrase:
            raise PassphraseRequired(
                "This .npvs is passphrase-protected. Whoever shared the config has the passphrase; "
                "it cannot be recovered from the file.",
                format_name="npvs",
            )
        if passphrase_block.get("kdf") != _GEN1_KDF_PASSPHRASE:
            raise DecodingError(
                f"This .npvs uses the unknown passphrase derivation {passphrase_block.get('kdf')!r}.",
                format_name="npvs",
            )
        iterations = int(passphrase_block.get("iters", 0) or 0)
        if iterations <= 0 or iterations > _GEN1_MAX_ITERATIONS:
            raise DecodingError(
                f"This .npvs declares an implausible KDF iteration count ({iterations}).", format_name="npvs"
            )
        salt = _b64url(str(passphrase_block.get("salt", "")))
        wrap = _b64url(str(passphrase_block.get("wrap", "")))
        if len(wrap) != _GEN1_WRAP_SIZE:
            raise DecodingError("This .npvs has a malformed passphrase block.", format_name="npvs")
        derived = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iterations, _GEN1_KEY_SIZE)
        try:
            return _open_aead(derived, wrap[:12], wrap[12:], salt), "passphrase"
        except DecodingError as exc:
            raise WrongPassphrase(
                "The passphrase did not open this .npvs (wrong passphrase, or a tampered wrap).",
                format_name="npvs",
            ) from exc

    recipients = header.get("recipients")
    if isinstance(recipients, list) and recipients:
        raise DecodingError(
            "This .npvs is sealed to specific recipients; opening it needs that recipient's private key.",
            format_name="npvs",
        )

    raise DecodingError("This .npvs has no unlock block this decoder understands.", format_name="npvs")


def _whitebox_appkeys(salt: bytes) -> list[bytes]:
    """The candidate content keys NPV Tunnel's white-box derivation produces.

    The derivation is a white-box keystream over the salt, hashed together
    with a fixed label. The tables come from the ``npvt`` module, because it
    is the same cipher the legacy container uses.
    """
    try:
        p2, p3, p4, p5 = _npvt._load_tables()
    except Exception:  # pragma: no cover - only if the bundled data is missing
        return []

    material = salt[:16] + b"\x00" * 16
    keystream = _whitebox_ctr(material[:16], material[16:], p2, p3, p4, p5)
    digest = hashlib.sha256(_GEN1_APPKEY_PREFIX + keystream).digest()
    return [digest]


def _whitebox_ctr(nonce: bytes, payload: bytes, p2: Any, p3: Any, p4: Any, p5: Any) -> bytes:
    """Counter-mode XOR over the legacy white-box block function."""
    counter = bytearray(nonce[:16])
    output = bytearray(len(payload))
    keystream: bytes | None = None
    for index, byte in enumerate(payload):
        offset = index % 16
        if offset == 0:
            keystream = _npvt._whitebox_encrypt_block(bytes(counter), p2, p3, p4, p5)
            for position in range(15, -1, -1):
                counter[position] = (counter[position] + 1) & 0xFF
                if counter[position]:
                    break
        assert keystream is not None
        output[index] = byte ^ keystream[offset]
    return bytes(output)


def _parse_gen1(data: bytes, passphrase: str | None = None) -> dict[str, Any]:
    """NPVS version 0/1: JSON header plus a sealed body."""
    if len(data) < 9 + _GEN1_SIGNATURE_SIZE:
        raise DecodingError("This .npvs is too short to be a complete container.", format_name="npvs")
    header_length = int.from_bytes(data[5:9], "big")
    if header_length <= 0 or 9 + header_length + 16 > len(data):
        raise DecodingError(f"This .npvs declares an impossible header length ({header_length}).", format_name="npvs")
    header_bytes = data[9 : 9 + header_length]
    try:
        header = json.loads(header_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DecodingError(f"This .npvs has an unreadable JSON header: {exc}", format_name="npvs") from exc
    if not isinstance(header, dict):
        raise DecodingError("This .npvs has a header that is not a JSON object.", format_name="npvs")

    offset = 9 + header_length
    nonce = data[offset : offset + 12]
    body_length = int.from_bytes(data[offset + 12 : offset + 16], "big")
    body_start = offset + 16
    if body_length < 16 or body_start + body_length + _GEN1_SIGNATURE_SIZE > len(data):
        raise DecodingError(f"This .npvs declares an impossible body length ({body_length}).", format_name="npvs")
    body = data[body_start : body_start + body_length]

    content_key, method = _gen1_unlock(header, passphrase)
    plaintext = _open_aead(content_key, nonce, body, header_bytes)
    payload = _text_payload(plaintext)

    creator = header.get("creator") if isinstance(header.get("creator"), dict) else {}
    result: dict[str, Any] = {
        "container": "gen1",
        "unlock": method,
        "config_id": str(header.get("configId", "")),
        "issued_at": str(header.get("issuedAt", "")),
        "creator": {key: creator[key] for key in ("fp", "pk") if creator.get(key)},
        "policy": _policy_summary(header.get("policy")),
    }
    result.update(payload)
    return result


def _gen2_parse_header(data: bytes) -> dict[str, Any]:
    """Parse the fixed-layout generation-2 header without unlocking it."""
    header_length = int.from_bytes(data[5:9], "big")
    if header_length < _GEN2_HEADER_FIXED or 9 + header_length > len(data):
        raise DecodingError(
            f"This .npvs declares an impossible v5 header length ({header_length}).", format_name="npvs"
        )
    header = data[9 : 9 + header_length]
    if header[0] != _GEN2_HEADER_REVISION:
        raise DecodingError(
            f"This .npvs uses v5 header revision {header[0]}, which this decoder does not know.",
            format_name="npvs",
        )

    method = header[50]
    recipients = int.from_bytes(header[51:53], "big")
    if method not in (_METHOD_RECIPIENT, _METHOD_PASSPHRASE, _METHOD_APPKEY):
        raise DecodingError(f"This .npvs uses unknown unlock method {method}.", format_name="npvs")
    if recipients > 0x400:
        raise DecodingError(f"This .npvs declares an implausible {recipients} recipients.", format_name="npvs")

    offset = _GEN2_KEY_BLOCK_OFFSET + recipients * (_GEN2_RECIPIENT_PK_SIZE + _GEN2_RECIPIENT_WRAP_SIZE)
    block: dict[str, Any] = {"method": method, "recipients": recipients}
    if method == _METHOD_PASSPHRASE:
        if offset + _GEN2_PASS_BLOCK_SIZE + 4 > len(header):
            raise DecodingError("This .npvs has a truncated passphrase block.", format_name="npvs")
        block["iterations"] = int.from_bytes(header[offset : offset + 4], "big")
        block["salt"] = header[offset + 4 : offset + _GEN2_SALT_SIZE + 4]
        block["wrap"] = header[offset + 20 : offset + _GEN2_PASS_BLOCK_SIZE]
        offset += _GEN2_PASS_BLOCK_SIZE
    elif method == _METHOD_APPKEY:
        if offset + _GEN2_APPKEY_BLOCK_SIZE + 4 > len(header):
            raise DecodingError("This .npvs has a truncated app-key block.", format_name="npvs")
        block["salt"] = header[offset + 2 : offset + 2 + _GEN2_SALT_SIZE]
        block["wrap"] = header[offset + 18 : offset + _GEN2_APPKEY_BLOCK_SIZE]
        offset += _GEN2_APPKEY_BLOCK_SIZE

    if offset + 4 > len(header):
        raise DecodingError("This .npvs has a truncated sealed-metadata block.", format_name="npvs")
    metadata_length = int.from_bytes(header[offset : offset + 4], "big")
    if metadata_length < 16 or offset + 4 + metadata_length > len(header):
        raise DecodingError(
            f"This .npvs declares an impossible metadata length ({metadata_length}).", format_name="npvs"
        )
    block["prefix"] = header[:offset]
    block["metadata"] = header[offset + 4 : offset + 4 + metadata_length]
    block["config_id"] = header[1:17].hex()
    block["creator"] = header[17:50]

    body_offset = 9 + header_length
    if body_offset + 16 > len(data):
        raise DecodingError("This .npvs has a truncated body header.", format_name="npvs")
    block["nonce"] = data[body_offset : body_offset + _GEN2_NONCE_SIZE]
    body_length = int.from_bytes(data[body_offset + 12 : body_offset + 16], "big")
    body_start = body_offset + 16
    if body_length < 32 or body_start + body_length + _GEN2_SIGNATURE_SIZE > len(data):
        raise DecodingError(f"This .npvs declares an impossible body length ({body_length}).", format_name="npvs")
    block["body"] = data[body_start : body_start + body_length]
    return block


def _gen2_parse_body(body: bytes) -> tuple[bytes, list[tuple[int, bytes]]]:
    """Split the NPF body into its content id and per-field sealed records."""
    if len(body) < 38 or body[:4] != _GEN2_BODY_MAGIC:
        raise DecodingError("This .npvs has a body that is not an NPF record stream.", format_name="npvs")
    content_id = body[4:36]
    count = int.from_bytes(body[36:38], "big")
    offset = 38
    records: list[tuple[int, bytes]] = []
    for _ in range(count):
        if offset + 6 > len(body):
            raise DecodingError("This .npvs has a truncated field record.", format_name="npvs")
        sequence = int.from_bytes(body[offset : offset + 2], "big")
        blob_length = int.from_bytes(body[offset + 4 : offset + 6], "big")
        if offset + 6 + blob_length > len(body):
            raise DecodingError("This .npvs has a field record longer than its body.", format_name="npvs")
        records.append((sequence, body[offset + 6 : offset + 6 + blob_length]))
        offset += 6 + blob_length
    return content_id, records


def _parse_gen2(data: bytes) -> dict[str, Any]:
    """NPVS version 5: compact envelope with HKDF-sealed field records."""
    block = _gen2_parse_header(data)
    method = block["method"]

    if method == _METHOD_APPKEY:
        raise DecodingError(
            "This .npvs is a v5 container locked with NPV Tunnel's app-key table. Opening it needs that "
            "table, which is not part of this decoder.",
            format_name="npvs",
        )
    if method == _METHOD_RECIPIENT:
        raise DecodingError(
            "This .npvs is sealed to a recipient key pair; opening it needs that recipient's private key.",
            format_name="npvs",
        )

    iterations = block["iterations"]
    if iterations <= 0 or iterations > _GEN1_MAX_ITERATIONS:
        raise DecodingError(
            f"This .npvs declares an implausible KDF iteration count ({iterations}).", format_name="npvs"
        )
    raise PassphraseRequired(
        "This .npvs is passphrase-protected. Whoever shared the config has the passphrase; "
        "it cannot be recovered from the file.",
        format_name="npvs",
    )


def _parse_gen2_with_passphrase(data: bytes, passphrase: str) -> dict[str, Any]:
    """Open a generation-2 container with a creator passphrase."""
    block = _gen2_parse_header(data)
    if block["method"] != _METHOD_PASSPHRASE:
        return _parse_gen2(data)

    key_encryption_key = hashlib.pbkdf2_hmac(
        "sha256", passphrase.encode("utf-8"), block["salt"], block["iterations"], _GEN2_KEY_SIZE
    )
    wrap = block["wrap"]
    try:
        content_key = _open_aead(key_encryption_key, wrap[:12], wrap[12:], block["salt"])
    except DecodingError as exc:
        # A wrong passphrase fails the wrap's tag, which is otherwise the same
        # error as a damaged file. Here it is the passphrase that is in question.
        raise WrongPassphrase(
            "The passphrase did not open this .npvs (wrong passphrase, or a tampered file).",
            format_name="npvs",
        ) from exc

    metadata_key = _hkdf_sha256(content_key, block["nonce"], _GEN2_METADATA_INFO)
    metadata_bytes = _open_aead(metadata_key, block["nonce"], block["metadata"], block["prefix"])

    content_id, records = _gen2_parse_body(block["body"])
    fields: dict[int, bytes] = {}
    for sequence, sealed in records:
        key = _hkdf_sha256(content_key, content_id, _GEN2_FIELD_KEY_INFO + sequence.to_bytes(2, "big"))
        plain_length = len(sealed) - 16
        if plain_length < 0:
            continue
        aad = (
            _GEN2_RECORD_AAD_INFO
            + content_id
            + sequence.to_bytes(2, "big")
            + plain_length.to_bytes(4, "big")
        )
        try:
            fields[sequence] = _open_aead(key, b"\x00" * 12, sealed, aad)
        except DecodingError:
            continue

    table = fields.get(_GEN2_SENTINEL_SEQ)
    if table is None:
        raise DecodingError("This .npvs carries no config table inside its body.", format_name="npvs")

    configs = _gen2_configs(table, fields)

    metadata: dict[str, Any] = {}
    try:
        parsed_metadata = json.loads(metadata_bytes.decode("utf-8"))
        if isinstance(parsed_metadata, dict):
            metadata = parsed_metadata
    except (UnicodeDecodeError, json.JSONDecodeError):
        metadata = {}

    return {
        "container": "gen2",
        "unlock": "passphrase",
        "config_id": block["config_id"],
        "issued_at": str(metadata.get("issuedAt", "")),
        "policy": _policy_summary(metadata.get("policy")),
        "configs": configs,
    }


def _gen2_configs(table: bytes, fields: dict[int, bytes]) -> list[Any]:
    """Rebuild the config list: the table names field numbers, not values."""
    try:
        parsed = json.loads(_decode_sentinels_in_text(table.decode("utf-8", errors="replace")))
    except json.JSONDecodeError as exc:
        raise DecodingError(f"This .npvs has an unreadable config table: {exc}", format_name="npvs") from exc

    def value_for(item: Any) -> Any:
        # The table stores a field number wherever a value belongs, so any
        # integer here is an index into the decrypted records.
        if isinstance(item, int) and not isinstance(item, bool):
            raw = fields.get(item)
            if raw is None:
                return ""
            return _field_text(raw)
        if isinstance(item, dict):
            return {key: value_for(inner) for key, inner in item.items()}
        if isinstance(item, list):
            return [value_for(inner) for inner in item]
        return item

    if isinstance(parsed, dict) and isinstance(parsed.get("configs"), list):
        return [value_for(item) for item in parsed["configs"]]
    if isinstance(parsed, list):
        return [value_for(item) for item in parsed]
    return []


def _field_text(raw: bytes) -> Any:
    """One decrypted field record: JSON-encoded string, number or bare text."""
    text = raw.decode("utf-8", errors="replace").strip()
    if len(text) >= 2 and text.startswith('"') and text.endswith('"'):
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return text[1:-1]
    return text


def _legacy_container_message(data: bytes) -> str | None:
    """Say what the ``]``-delimited legacy .npv4 export is, or None if it is not one.

    Reading the header is enough to say whether the payload needs a password,
    which is the difference between a file this decoder could open later and
    one it never can without the exporter's password. The payload itself is
    not decrypted here: the samples that exist are all password-protected.
    """
    parts = data.strip().split(_LEGACY_SEPARATOR)
    if len(parts) != _LEGACY_PART_COUNT:
        return None
    header_text = parts[0].strip()
    if len(header_text) % 4:
        header_text += b"=" * (4 - len(header_text) % 4)
    with contextlib.suppress(Exception):
        header = json.loads(base64.b64decode(header_text).decode("utf-8"))
        if isinstance(header, dict) and {"id", "usePassword"} <= set(header):
            if header.get("usePassword"):
                return (
                    "This is a legacy NPV Tunnel .npv4 export, and it was saved with a password: "
                    "the payload is encrypted with that password, which the file does not carry."
                )
            return (
                "This is a legacy NPV Tunnel .npv4 export without a password. Its payload "
                "encryption is not implemented here, so the container is recognised but not opened."
            )
    return None


# ---------------------------------------------------------------------------
# Public decoder
# ---------------------------------------------------------------------------


class NpvsFormat(FormatDecoder):
    """Decoder for NPV Tunnel (.npvs / .npv4) export containers."""

    format_id = "npvs"
    format_label = "NPV Tunnel (NPVS)"
    extensions = (".npvs", ".npv4")

    def sniff(self, data: bytes) -> bool:
        head = data.lstrip()
        return head.startswith((_MAGIC, _OPEN_MARKER))

    def decode(self, data: bytes) -> DecodedConfig:
        if not data:
            raise DecodingError("Empty file.", format_name=self.format_id)
        if len(data) > _MAX_CONTAINER_SIZE:
            raise DecodingError(
                f"File is {len(data)} bytes, larger than any NPV Tunnel export this decoder accepts.",
                format_name=self.format_id,
            )

        head = data.lstrip()
        # The legacy text container shares the extensions but not the format.
        if head.startswith(_LEGACY_MARKERS):
            return _npvt.FORMAT.decode(data)

        if head.startswith(_OPEN_MARKER):
            result = _parse_open(data)
            return DecodedConfig(
                format_id=self.format_id,
                format_label=self.format_label,
                data=result,
                warnings=() if result["configs"] else ("The open export lists no configs.",),
            )

        if not head.startswith(_MAGIC):
            legacy = _legacy_container_message(data)
            if legacy is not None:
                raise DecodingError(legacy, format_name=self.format_id)
            raise DecodingError(
                "Not an NPV Tunnel container: the file starts with neither NPVS nor NPVO1.",
                format_name=self.format_id,
            )
        if len(data) < 9:
            raise DecodingError("Truncated NPVS header.", format_name=self.format_id)

        version = data[4]
        if version in _GEN1_VERSIONS:
            result = _parse_gen1(data)
        elif version == _GEN2_VERSION:
            result = _parse_gen2(data)
        else:
            raise DecodingError(
                f"This .npvs uses NPVS container version {version}, which this decoder does not know.",
                format_name=self.format_id,
            )

        warnings: list[str] = []
        if result.get("policy", {}).get("expiresAt"):
            warnings.append(f"The creator set an expiry of {result['policy']['expiresAt']}.")
        return DecodedConfig(
            format_id=self.format_id,
            format_label=self.format_label,
            data=result,
            warnings=tuple(warnings),
        )

    def decode_with_passphrase(self, data: bytes, passphrase: str) -> DecodedConfig:
        """Open a passphrase-protected container of either generation.

        ``decode()`` still refuses a locked container with
        :class:`PassphraseRequired`; this is the door the window comes back
        through once somebody has typed the passphrase.
        """
        if not data.lstrip().startswith(_MAGIC):
            # An open export, or the legacy text container: nothing in it is
            # locked, so the passphrase has nothing to do and the plain decode
            # is what reads it.
            return self.decode(data)
        if len(data) < 9:
            raise DecodingError("Truncated NPVS header.", format_name=self.format_id)
        version = data[4]
        if version in _GEN1_VERSIONS:
            result = _parse_gen1(data, passphrase)
        elif version == _GEN2_VERSION:
            result = _parse_gen2_with_passphrase(data, passphrase)
        else:
            raise DecodingError(
                f"This .npvs uses NPVS container version {version}, which this decoder does not know.",
                format_name=self.format_id,
            )
        return DecodedConfig(format_id=self.format_id, format_label=self.format_label, data=result)


FORMAT = NpvsFormat()
