"""Decoder for TLS Tunnel (.tls) configuration files.

The container is a text file: the base64 of a binary blob, reversed character by
character, with the literal trailer ``:::::`` appended. The blob hides an
AES-256-GCM ciphertext behind four reversed slices, so that a reader has to
reassemble it in the right order before it can even try a key:

    12-byte random prefix
    reversed(first half of the ciphertext)
    reversed(first 18 bytes of the nonce)
    reversed(second half of the ciphertext)
    reversed(last 18 bytes of the nonce)
    84-byte random suffix

The cipher is AES-256-GCM with a 36-byte nonce, a 16-byte tag appended to the
ciphertext, no additional authenticated data and no key derivation. The app
ships five fixed 32-byte keys and tries each until the tag authenticates; the
same five are here.

Where this knowledge comes from: the format was reimplemented from a written
description of FrontierTM/Pantegnos (``internal/modules/impl/tls.go``, AGPL-3.0)
and checked against that project's published test fixture, which is used as a
test vector only. No code from that project is used or copied here; the five
keys are protocol constants (data, not code) without which no .tls file can be
decrypted at all.

The decrypted payload is a colon-separated record. Field 0 is an integer tag -
506 and 507 are the documented layouts, anything else is decoded positionally
and labelled as such rather than being given meanings it may not have. Text
fields are individually base64-encoded without padding, booleans are the
literal words ``true`` and ``false``, and the port field is an index into the
app's own port choices. Real exports carry trailing empty fields.
"""

from __future__ import annotations

import base64
import binascii

from tunnelcodec.exceptions import DecodingError
from tunnelcodec.formats.base import DecodedConfig, FormatDecoder

#: The trailer every real file ends with.
TRAILER = ":::::"

#: Prefix and suffix that surround the reassembled ciphertext in the blob.
_PREFIX_SIZE = 12
_SUFFIX_SIZE = 84
_IV_SIZE = 36
_IV_HALF = _IV_SIZE // 2
_TAG_SIZE = 16

#: The tags whose field layout is documented.
TAG_V4 = 506
TAG_V5 = 507

#: The port field's choices, by index.
PORT_CHOICES: tuple[str, ...] = ("AUTO", "T 80", "T 443", "CUSTOM")

#: The five fixed keys, in the order the app tries them. These are protocol
#: constants, not secrets: they are the same in every copy of the client.
_KEYS: tuple[bytes, ...] = (
    b"3\xcf\x82\xce\xb7\xcf\x84\xe1\xba\xa15Vn\xc6\xb0hn3\xd8\xb6a\xd0\xbe\xd0\xbd\xd0\xb1%xtV0",
    b"#\xe4\xbc\x9a\xcf\x82\xce\xb7\xcf\x84\xe1\xba\xa15gn\xc6\xb0hn32\xd8\xb6a\xd0\xbe\xd0\xbd\xd0\xb1%",
    b"#\xe4\xbc\x9a\xe6\x85\xa2F\xe1\xba\xa1B5gn\xc6\xb0hn32\xd8\xb6a\xd0\xbe\xd0\xbd\xd0\xb1%4",
    b"#FsHn\xe1\xba\xa1BF5\\32\xd8\xb6a%4@|fd3e2GF(G\xc3\x8b",
    b"k00h\xc2\xac\xc2\xb9\xc2\xb2!5$s\xc2\xb0\xc2\xb7%\xc2\xa8$aKgD3\xc2\xb0FxV",
)

#: Field name, display label and kind, in wire order, for tags 506 and 507.
#: The names are the app's own; the labels are what a reader sees.
FIELDS: tuple[tuple[str, str, str], ...] = (
    ("tag", "Config tag", "raw"),
    ("server", "Server index", "raw"),
    ("port", "Port", "port"),
    ("sshServer", "Private Server", "bool"),
    ("sshUser", "SSH user", "text"),
    ("sshPassword", "SSH password", "text"),
    ("sshHost", "SSH host", "text"),
    ("portSpec", "Port text", "text"),
    ("customPort", "Custom port", "text"),
    ("sshPort", "SSH port", "text"),
    ("reserved10", "Field 10", "raw"),
    ("usePayload", "Use Payload", "bool"),
    ("payload", "Payload", "text"),
    ("useSni", "Use SNI Host", "bool"),
    ("sniHost", "SNI Host", "text"),
    ("usePayloadAt", "Use Payload after TLS", "bool"),
    ("payloadAt", "Payload after TLS", "text"),
    ("useProxy", "Use Proxy", "bool"),
    ("proxyHost", "Proxy Host", "text"),
    ("proxyPort", "Proxy Port", "text"),
    ("ipv6", "IPv6", "bool"),
    ("tcpFastOpen", "TCP Fast Open", "bool"),
    ("tlsChannelOff", "Obfuscated TLSCH", "bool"),
    ("tcpProto", "TCP Method", "bool"),
    ("reserved24", "Field 24", "raw"),
    ("blockMethod", "Block Method", "bool"),
    ("blockTorrent", "Block Torrent", "bool"),
    ("message", "Message", "text"),
    ("blockRootDevice", "Block Root and DevMode", "bool"),
)


def _clean_text(data: bytes) -> str:
    """The file's text, without a byte-order mark, padding or NULs."""
    text = data.decode("utf-8", errors="replace")
    if text.startswith("\ufeff"):
        text = text[1:]
    return text.strip().strip("\x00").strip()


def unwrap(data: bytes) -> bytes:
    """Reassemble the binary blob from the file's text.

    Raises:
        DecodingError: The text is not this container's shape.
    """
    text = _clean_text(data)
    if not text:
        raise DecodingError("The file is empty.", format_name="tls")
    if text.endswith(TRAILER):
        text = text[: -len(TRAILER)]
    text = text.strip()
    if not text:
        raise DecodingError("The file holds nothing but the trailer.", format_name="tls")

    reversed_body = text[::-1]
    padded = reversed_body + "=" * (-len(reversed_body) % 4)
    try:
        blob = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise DecodingError(
            "The body is not base64 once the text is reversed, so this is not a .tls file.",
            format_name="tls",
        ) from exc
    if len(blob) < _PREFIX_SIZE + _IV_SIZE + _SUFFIX_SIZE + _TAG_SIZE:
        raise DecodingError("The decoded body is too short to hold a config.", format_name="tls")
    return blob


def split(blob: bytes) -> tuple[bytes, bytes]:
    """The ciphertext and the 36-byte nonce, out of the shuffled blob."""
    payload_size = len(blob) - _PREFIX_SIZE - _IV_SIZE - _SUFFIX_SIZE
    first_half = payload_size // 2
    second_half = payload_size - first_half

    start = _PREFIX_SIZE
    first = blob[start:start + first_half]
    start += first_half
    nonce_head = blob[start:start + _IV_HALF]
    start += _IV_HALF
    second = blob[start:start + second_half]
    start += second_half
    nonce_tail = blob[start:start + _IV_HALF]

    ciphertext = first[::-1] + second[::-1]
    nonce = nonce_head[::-1] + nonce_tail[::-1]
    return ciphertext, nonce


def decrypt(data: bytes) -> tuple[bytes, int]:
    """Decrypt a .tls payload. Returns the plaintext and which key opened it.

    Raises:
        DecodingError: No key authenticates the payload.
        MissingDependencyError: pycryptodome is not installed.
    """
    ciphertext, nonce = split(unwrap(data))
    body, tag = ciphertext[:-_TAG_SIZE], ciphertext[-_TAG_SIZE:]
    if len(body) == 0:
        raise DecodingError("The payload holds no ciphertext.", format_name="tls")

    try:
        from Crypto.Cipher import AES  # noqa: PLC0415 - the codec's only crypto use
    except ImportError as exc:  # pragma: no cover - pycryptodome is a hard dependency
        from tunnelcodec.exceptions import MissingDependencyError  # noqa: PLC0415

        raise MissingDependencyError(
            "Decoding .tls files needs pycryptodome.", package="pycryptodome", extra="all"
        ) from exc

    for index, key in enumerate(_KEYS):
        try:
            cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=_TAG_SIZE)
            plaintext = cipher.decrypt_and_verify(body, tag)
        except ValueError:
            # Wrong key: the tag does not authenticate. Try the next one.
            continue
        return plaintext, index

    raise DecodingError(
        "No known key authenticates this .tls payload: it is corrupt, or from a build "
        "with different keys.",
        format_name="tls",
    )


def _decode_text(value: str) -> str | None:
    """A text field: base64 without padding. None when it is not base64."""
    if not value:
        return ""
    padded = value + "=" * (-len(value) % 4)
    try:
        return base64.b64decode(padded, validate=True).decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None


def _decode_port(value: str) -> str:
    """The port field is an index into the app's choices, not a port number."""
    if value.isdigit():
        index = int(value)
        if 0 <= index < len(PORT_CHOICES):
            return PORT_CHOICES[index]
    return value


def parse(plaintext: bytes) -> dict:
    """Turn the decrypted record into named values, positionally.

    Raises:
        DecodingError: The record has no fields at all.
    """
    text = plaintext.decode("utf-8", errors="replace")
    if text.startswith("\ufeff"):
        text = text[1:]
    text = text.strip("\x00").strip()
    fields = text.split(":")
    if not fields or not fields[0].strip():
        raise DecodingError("The decrypted record is empty.", format_name="tls")

    try:
        tag = int(fields[0].strip())
    except ValueError as exc:
        raise DecodingError(
            f"The first field of a .tls record must be a config tag, not {fields[0]!r}.",
            format_name="tls",
        ) from exc

    documented = tag in (TAG_V4, TAG_V5)
    warnings: list[str] = []
    values: dict[str, object] = {}

    for index, value in enumerate(fields):
        if index >= len(FIELDS):
            break
        name, _label, kind = FIELDS[index]
        if kind == "raw":
            values[name] = value
        elif kind == "bool":
            lowered = value.strip().lower()
            if lowered in ("true", "false"):
                values[name] = lowered == "true"
            else:
                values[name] = value
                if value:
                    warnings.append(f"Field {index} ({name}) should be true or false, not {value!r}.")
        elif kind == "port":
            values[name] = _decode_port(value)
        else:
            decoded = _decode_text(value)
            if decoded is None:
                values[name] = value
                warnings.append(
                    f"Field {index} ({name}) is not base64 text, so it is kept as it arrived."
                )
            else:
                values[name] = decoded

    if not documented:
        warnings.append(
            f"Config tag {tag} is not one of the documented layouts (506, 507); the fields are "
            "decoded positionally and carry no meaning this app can vouch for."
        )

    extras: dict[str, str] = {
        str(index): value
        for index, value in enumerate(fields[len(FIELDS):], start=len(FIELDS))
        if value
    }
    if extras:
        warnings.append(
            "The record carries fields beyond the documented layout, kept as they arrived: "
            + ", ".join(sorted(extras, key=int))
        )

    return {
        "tag": tag,
        "tag_label": {TAG_V4: "v4", TAG_V5: "v5"}.get(tag, f"unknown ({tag})"),
        "documented": documented,
        "values": values,
        "fields": fields,
        "extra_fields": extras,
        "warnings": warnings,
    }


class TlsFormat(FormatDecoder):
    """Decoder for TLS Tunnel (.tls) configuration files."""

    format_id = "tls"
    format_label = "TLS Tunnel"
    extensions = (".tls",)

    def sniff(self, data: bytes) -> bool:
        """Exact, because a wrong guess here means a garbage profile.

        Three things have to hold: the file ends in the trailer, the body is
        base64 once the text is reversed, and a known key authenticates the
        ciphertext. A text file that merely looks like this fails the last one.
        """
        if not data or not _clean_text(data).endswith(TRAILER):
            return False
        try:
            decrypt(data)
        except Exception:  # noqa: BLE001 - sniffing never raises
            return False
        return True

    def decode(self, data: bytes) -> DecodedConfig:
        plaintext, key_index = decrypt(data)
        parsed = parse(plaintext)
        warnings = tuple(parsed.pop("warnings"))
        return DecodedConfig(
            format_id=self.format_id,
            format_label=self.format_label,
            data={"key_index": key_index, **parsed},
            warnings=warnings,
        )


FORMAT = TlsFormat()
