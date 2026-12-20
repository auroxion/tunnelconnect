"""Decoder for HA Tunnel Plus (.hat / .ha) configuration exports.

HA Tunnel Plus (Art Of Tunnel, Android package ``com.hatunnel.plus``) exports
its profiles as base64 text: standard base64 over an AES-128-ECB ciphertext
with PKCS#7 padding. The key is the first 16 bytes of the SHA-1 digest of the
app's fixed import key, which is a protocol constant rather than a user
secret, the same arrangement the .ssc decoder uses.

Inside is JSON, and what it holds depends on how the profile was made: some
carry an Xray/V2Ray configuration (``outbounds``), some carry the app's own
SSH and payload fields, and a few carry neither. This decoder always returns
the decrypted document; the profile layer maps only the shapes it can read
without guessing.

Encryption here is unauthenticated, so a successful decrypt proves the key fit,
not who wrote the file. Anything that does not decrypt to valid padding is
reported as "not a HA Tunnel export" rather than half-read.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json

from Crypto.Cipher import AES

from tunnelcodec.exceptions import DecodingError
from tunnelcodec.formats.base import DecodedConfig, FormatDecoder

#: The app's fixed import key. Its SHA-1 digest, first 16 bytes, is the AES key.
_IMPORT_KEY = b"8515D40BD04D8C97"
_BLOCK_SIZE = 16
_MAX_SIZE = 8 << 20

#: One message for every way the key can fail to fit, because from the outside
#: they are indistinguishable.
_WRONG_KEY = (
    "This .hat did not decrypt with HA Tunnel's import key, so it is either not a HA Tunnel "
    "export or one saved with a passphrase."
)


def _aes_key() -> bytes:
    return hashlib.sha1(_IMPORT_KEY).digest()[:_BLOCK_SIZE]


def _base64_bytes(text: str) -> bytes:
    """Decode the base64 body, tolerating line breaks and either alphabet."""
    cleaned = "".join(text.split())
    if not cleaned:
        raise DecodingError("The .hat file is empty.", format_name="hat")
    padded = cleaned + "=" * (-len(cleaned) % 4)
    for altchars in (None, b"-_"):
        try:
            return base64.b64decode(padded, altchars=altchars, validate=False)
        except (binascii.Error, ValueError):
            continue
    raise DecodingError("The .hat file is not base64 text.", format_name="hat")


def _unpad(data: bytes) -> bytes:
    """Strip PKCS#7 padding, refusing anything that is not valid padding."""
    if not data or len(data) % _BLOCK_SIZE:
        raise DecodingError("The .hat ciphertext is not a whole number of AES blocks.", format_name="hat")
    pad = data[-1]
    if pad < 1 or pad > _BLOCK_SIZE or data[-pad:] != bytes([pad]) * pad:
        raise DecodingError(_WRONG_KEY, format_name="hat")
    return data[:-pad]


def decrypt_export(data: bytes) -> bytes:
    """Decrypt a .hat export to its plaintext document."""
    text = data.decode("utf-8", errors="replace")
    ciphertext = _base64_bytes(text)
    if len(ciphertext) < _BLOCK_SIZE or len(ciphertext) % _BLOCK_SIZE:
        raise DecodingError("The .hat body is not a whole number of AES blocks.", format_name="hat")
    plaintext = AES.new(_aes_key(), AES.MODE_ECB).decrypt(ciphertext)
    return _unpad(plaintext)


class HaTunnelFormat(FormatDecoder):
    """Decoder for HA Tunnel Plus (.hat / .ha) exports."""

    format_id = "hat"
    format_label = "HA Tunnel Plus"
    extensions = (".hat", ".ha")

    def sniff(self, data: bytes) -> bool:
        # A .hat body is plain base64 with no marker of its own, and plenty of
        # other files are base64 too, so detection stays on the extension.
        return False

    def decode(self, data: bytes) -> DecodedConfig:
        if not data:
            raise DecodingError("Empty file.", format_name=self.format_id)
        if len(data) > _MAX_SIZE:
            raise DecodingError(
                f"File is {len(data)} bytes, larger than any HA Tunnel export this decoder accepts.",
                format_name=self.format_id,
            )

        plaintext = decrypt_export(data)
        # AES-ECB carries no authentication, so a wrong key shows itself only in
        # the padding - and about one block in 256 unpads cleanly by accident. A
        # decrypt that is not readable text afterwards is a wrong key, not an
        # export, and it is refused with the same message rather than half-read.
        try:
            text = plaintext.decode("utf-8").strip()
        except UnicodeDecodeError as exc:
            raise DecodingError(_WRONG_KEY, format_name=self.format_id) from exc
        if text:
            readable = sum(1 for char in text if char.isprintable() or char in "\r\n\t") / len(text)
            if readable < 0.95:
                raise DecodingError(_WRONG_KEY, format_name=self.format_id)
        if not text:
            raise DecodingError("The .hat decrypted to an empty document.", format_name=self.format_id)

        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            return DecodedConfig(
                format_id=self.format_id,
                format_label=self.format_label,
                data={"text": text},
                warnings=("The .hat decrypted to text rather than JSON; returned as it is.",),
            )

        if isinstance(parsed, dict):
            return DecodedConfig(format_id=self.format_id, format_label=self.format_label, data={"config": parsed})
        return DecodedConfig(
            format_id=self.format_id,
            format_label=self.format_label,
            data={"config": {"value": parsed}},
        )


FORMAT = HaTunnelFormat()
