"""Decoder for SlipNet (.slip) profiles and profile links.

SlipNet (anonvector, Android package ``app.slipnet``) exports a profile three
ways, and the scheme in the text says which:

``slipnet://``
    Plain: standard base64 over a pipe-delimited field list. Anyone can read
    it. The first field is the schema version; this decoder knows the field
    layout the app writes today (version 30) and the older layouts back to 1,
    because every version only appends fields.

``slipnet-bundle-enc://``
    A password backup of several profiles: version byte, 16-byte salt, 12-byte
    IV, then AES-256-GCM ciphertext with its tag, keyed by PBKDF2-HMAC-SHA256
    over the password (600000 iterations, 32-byte key). Decoded here when a
    passphrase is supplied.

``slipnet-enc://``
    A single locked profile: version byte, 12-byte IV, then AES-256-GCM
    ciphertext. Its key is produced by a native function inside SlipNet's
    ``libslipstream`` library, so it is the vendor's secret, not something this
    decoder carries. Those files are refused with that reason, after their
    envelope is checked the way the app checks it, so a link that was cut off
    is reported as damaged rather than as merely locked.

Everything here was established from the app's own open-source exporter and
lock utility, not from a third-party decoder, so the field layout is the one
the app actually writes, including the fields added after version 28.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from typing import Any

from Crypto.Cipher import AES

from tunnelcodec.exceptions import DecodingError, WrongPassphrase
from tunnelcodec.formats.base import DecodedConfig, FormatDecoder

_PLAIN_SCHEME = "slipnet://"
_ENCRYPTED_SCHEME = "slipnet-enc://"
_BUNDLE_SCHEME = "slipnet-bundle-enc://"

_FIELD_DELIMITER = "|"
_RESOLVER_DELIMITER = ","
_RESOLVER_PART_DELIMITER = ":"

_ENCRYPTED_VERSION = 0x01
_BUNDLE_VERSION = 0x01
_BUNDLE_SALT_SIZE = 16
_BUNDLE_IV_SIZE = 12
_BUNDLE_ITERATIONS = 600_000
_KEY_SIZE = 32
_TAG_SIZE = 16
_MAX_SIZE = 4 << 20

#: Tunnel modes the app writes in field 1.
MODES = {
    "ss": "slipstream",
    "slipstream_ssh": "slipstream over SSH",
    "dnstt": "DNSTT",
    "dnstt_ssh": "DNSTT over SSH",
    "sayedns": "NoizDNS",
    "sayedns_ssh": "NoizDNS over SSH",
    "ssh": "SSH",
    "doh": "DNS over HTTPS",
    "snowflake": "Snowflake",
    "naive_ssh": "Naive over SSH",
    "naive": "Naive",
    "socks5": "SOCKS5",
    "vaydns": "VayDNS",
    "vaydns_ssh": "VayDNS over SSH",
    "vless": "VLESS",
    "soar": "Soar",
    "soar_ssh": "Soar over SSH",
}

#: Field names in the order the app writes them (schema 30). Every older
#: schema is a prefix of this list, so a short list just stops early.
FIELDS: tuple[str, ...] = (
    "version",
    "mode",
    "name",
    "domain",
    "resolvers",
    "authoritativeMode",
    "keepAliveInterval",
    "congestionControl",
    "tcpListenPort",
    "tcpListenHost",
    "gsoEnabled",
    "dnsttPublicKey",
    "socksUsername",
    "socksPassword",
    "sshEnabled",
    "sshUsername",
    "sshPassword",
    "sshPort",
    "legacyForwardDns",
    "sshHost",
    "legacyUseServerDns",
    "dohUrl",
    "dnsTransport",
    "sshAuthType",
    "sshPrivateKey",
    "sshKeyPassphrase",
    "torBridgeLines",
    "dnsttAuthoritative",
    "naivePort",
    "naiveUsername",
    "naivePassword",
    "isLocked",
    "lockPasswordHash",
    "expirationDate",
    "allowSharing",
    "boundDeviceId",
    "resolversHidden",
    "hiddenResolvers",
    "noizdnsStealth",
    "dnsPayloadSize",
    "socks5ServerPort",
    "vaydnsDnsttCompat",
    "vaydnsRecordType",
    "vaydnsMaxQnameLen",
    "vaydnsRps",
    "vaydnsIdleTimeout",
    "vaydnsKeepalive",
    "vaydnsUdpTimeout",
    "vaydnsMaxNumLabels",
    "vaydnsClientIdSize",
    "sshTlsEnabled",
    "sshTlsSni",
    "sshHttpProxyHost",
    "sshHttpProxyPort",
    "sshHttpProxyCustomHost",
    "sshWsEnabled",
    "sshWsPath",
    "sshWsUseTls",
    "sshWsCustomHost",
    "sshPayload",
    "resolverMode",
    "rrSpreadCount",
    "vlessUuid",
    "vlessSecurity",
    "vlessTransport",
    "vlessWsPath",
    "cdnIp",
    "cdnPort",
    "sniFragmentEnabled",
    "sniFragmentStrategy",
    "sniFragmentDelayMs",
    "legacySni",
    "chPaddingEnabled",
    "wsHeaderObfuscation",
    "wsPaddingEnabled",
    "sniSpoofTtl",
    "fakeDecoyHost",
    "tcpMaxSeg",
    "vlessSni",
    "soarDiscovery",
    "soarCountry",
    "soarTcpMode",
    "soarDiscoveryList",
    "soarDiscoveryCustom",
)

#: Modes whose SSH hop is carried inside SlipNet's own DNS tunnel, so a direct
#: SSH connection to the server will not work.
TUNNELLED_SSH_MODES = ("slipstream_ssh", "dnstt_ssh", "sayedns_ssh", "vaydns_ssh", "soar_ssh")

#: Fields the app stores base64-encoded because they are free text.
_BASE64_FIELDS = ("sshPrivateKey", "sshKeyPassphrase", "torBridgeLines", "naivePassword", "sshPayload")


def _b64(text: str) -> bytes:
    cleaned = "".join(text.split())
    padded = cleaned + "=" * (-len(cleaned) % 4)
    try:
        return base64.b64decode(padded, validate=False)
    except (binascii.Error, ValueError) as exc:
        raise DecodingError(f"Invalid base64 in the SlipNet profile: {exc}", format_name="slipnet") from exc


def _decode_text_field(value: str) -> str:
    if not value:
        return ""
    try:
        return _b64(value).decode("utf-8")
    except (DecodingError, UnicodeDecodeError):
        return ""


def _resolvers(value: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for entry in value.split(_RESOLVER_DELIMITER):
        if not entry.strip():
            continue
        parts = entry.split(_RESOLVER_PART_DELIMITER)
        if len(parts) < 2:
            continue
        out.append(
            {
                "host": parts[0],
                "port": parts[1],
                "authoritative": len(parts) > 2 and parts[2] == "1",
            }
        )
    return out


def _profile_from_fields(fields: list[str]) -> dict[str, Any]:
    """Turn one pipe-split field list into a named profile dictionary."""
    values: dict[str, str] = {}
    for index, name in enumerate(FIELDS):
        if index >= len(fields):
            break
        values[name] = fields[index]

    for name in _BASE64_FIELDS:
        if name in values:
            values[name] = _decode_text_field(values[name])

    mode = values.get("mode", "")
    profile: dict[str, Any] = {
        "version": values.get("version", ""),
        "mode": mode,
        "mode_label": MODES.get(mode, mode or "unknown"),
        "name": values.get("name", ""),
        "domain": values.get("domain", ""),
        "resolvers": _resolvers(values.get("resolvers", "")),
        "locked": values.get("isLocked") == "1",
        "expires": values.get("expirationDate", ""),
        "ssh": {
            "enabled": values.get("sshEnabled") == "1",
            "host": values.get("sshHost", ""),
            "port": values.get("sshPort", ""),
            "username": values.get("sshUsername", ""),
            "password": values.get("sshPassword", ""),
            "payload": values.get("sshPayload", ""),
            "authType": values.get("sshAuthType", ""),
            "hasPrivateKey": bool(values.get("sshPrivateKey")),
            "tls": values.get("sshTlsEnabled") == "1",
            "tlsSni": values.get("sshTlsSni", ""),
            "ws": values.get("sshWsEnabled") == "1",
            "wsPath": values.get("sshWsPath", ""),
            "wsTls": values.get("sshWsUseTls") == "1",
            "httpProxyHost": values.get("sshHttpProxyHost", ""),
            "httpProxyPort": values.get("sshHttpProxyPort", ""),
        },
        "socks": {
            "username": values.get("socksUsername", ""),
            "password": values.get("socksPassword", ""),
            "port": values.get("socks5ServerPort", ""),
        },
        "vless": {
            "uuid": values.get("vlessUuid", ""),
            "security": values.get("vlessSecurity", ""),
            "transport": values.get("vlessTransport", ""),
            "wsPath": values.get("vlessWsPath", ""),
            "cdnIp": values.get("cdnIp", ""),
            "cdnPort": values.get("cdnPort", ""),
            "sni": values.get("vlessSni", ""),
        },
        "raw": values,
    }
    return profile


def _split_profiles(text: str) -> list[dict[str, Any]]:
    profiles: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        fields = line.split(_FIELD_DELIMITER)
        if len(fields) < 4:
            continue
        profiles.append(_profile_from_fields(fields))
    return profiles


def _decode_plain(payload: str) -> list[dict[str, Any]]:
    text = _b64(payload).decode("utf-8", errors="replace").strip()
    profiles = _split_profiles(text)
    if not profiles:
        raise DecodingError("The slipnet:// link decoded to no profile.", format_name="slipnet")
    return profiles


def _check_locked(payload: str) -> int:
    """Validate a slipnet-enc:// envelope and return its format version.

    The app's own LockPasswordUtil.decryptConfig rejects a payload that is
    empty, too short for the IV and GCM tag, or carries an unknown version
    before it ever reaches the key. Doing the same here keeps a link that a
    chat app elided or a copy that lost its tail from being reported as merely
    locked: those files are damaged, and no key would open them.
    """
    cleaned = "".join(payload.split())
    if not cleaned:
        raise DecodingError(
            "This slipnet-enc:// link carries no payload after the scheme, so it was cut off before "
            "it was saved.",
            format_name="slipnet",
        )
    padded = cleaned + "=" * (-len(cleaned) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError) as exc:
        # The app writes standard base64, but its own link parser falls back to
        # the URL-safe alphabet, so a re-encoded link is not treated as damage.
        if not re.fullmatch(r"[A-Za-z0-9_-]+=*", cleaned):
            raise DecodingError(
                "This locked SlipNet link is not clean base64 after the scheme, so it was elided or "
                f"re-wrapped in transit and the profile cannot be recovered from it ({exc}).",
                format_name="slipnet",
            ) from exc
        try:
            raw = base64.urlsafe_b64decode(padded)
        except (binascii.Error, ValueError) as exc2:
            raise DecodingError(
                "This locked SlipNet link is not clean base64 after the scheme, so it was elided or "
                f"re-wrapped in transit and the profile cannot be recovered from it ({exc2}).",
                format_name="slipnet",
            ) from exc2

    minimum = 1 + _BUNDLE_IV_SIZE + _TAG_SIZE
    if len(raw) < minimum:
        raise DecodingError(
            f"This locked SlipNet link holds {len(raw)} bytes once decoded, but a locked profile is at "
            f"least {minimum} (version, IV and tag), so it was cut off in transit.",
            format_name="slipnet",
        )
    if raw[0] != _ENCRYPTED_VERSION:
        raise DecodingError(
            f"This locked SlipNet link says format version {raw[0]}; the app writes version "
            f"{_ENCRYPTED_VERSION}, so the link is damaged or came from a newer exporter.",
            format_name="slipnet",
        )
    return raw[0]


def _decode_bundle(payload: str, passphrase: str) -> list[dict[str, Any]]:
    raw = _b64(payload)
    minimum = 1 + _BUNDLE_SALT_SIZE + _BUNDLE_IV_SIZE + _TAG_SIZE
    if len(raw) < minimum:
        raise DecodingError("This SlipNet bundle is truncated.", format_name="slipnet")
    if raw[0] != _BUNDLE_VERSION:
        raise DecodingError(
            f"This SlipNet bundle uses format version {raw[0]}, which this decoder does not know.",
            format_name="slipnet",
        )
    salt = raw[1 : 1 + _BUNDLE_SALT_SIZE]
    iv = raw[1 + _BUNDLE_SALT_SIZE : 1 + _BUNDLE_SALT_SIZE + _BUNDLE_IV_SIZE]
    sealed = raw[1 + _BUNDLE_SALT_SIZE + _BUNDLE_IV_SIZE :]

    key = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, _BUNDLE_ITERATIONS, _KEY_SIZE)
    try:
        plaintext = AES.new(key, AES.MODE_GCM, nonce=iv).decrypt_and_verify(
            sealed[:-_TAG_SIZE], sealed[-_TAG_SIZE:]
        )
    except ValueError as exc:
        raise WrongPassphrase(
            "The passphrase did not open this SlipNet bundle (wrong passphrase, or a damaged file).",
            format_name="slipnet",
        ) from exc

    profiles = _split_profiles(plaintext.decode("utf-8", errors="replace"))
    if not profiles:
        raise DecodingError("This SlipNet bundle holds no profiles.", format_name="slipnet")
    return profiles


class SlipNetFormat(FormatDecoder):
    """Decoder for SlipNet (.slip) profiles, bundles and links."""

    format_id = "slipnet"
    format_label = "SlipNet"
    extensions = (".slip",)

    def sniff(self, data: bytes) -> bool:
        head = data.lstrip()[:32].lower()
        return head.startswith((b"slipnet://", b"slipnet-enc://", b"slipnet-bundle-enc://"))

    def decode(self, data: bytes) -> DecodedConfig:
        if not data:
            raise DecodingError("Empty file.", format_name=self.format_id)
        if len(data) > _MAX_SIZE:
            raise DecodingError(
                f"File is {len(data)} bytes, larger than any SlipNet export this decoder accepts.",
                format_name=self.format_id,
            )

        text = data.decode("utf-8", errors="replace").strip()
        lowered = text.lower()

        if lowered.startswith(_ENCRYPTED_SCHEME):
            version = _check_locked(text[len(_ENCRYPTED_SCHEME) :])
            raise DecodingError(
                "This is a locked SlipNet profile (slipnet-enc://, format version "
                f"{version}). Its contents are encrypted with a key built into SlipNet's own native "
                "library, which this decoder does not carry, so it cannot be opened here. A plain "
                "slipnet:// link or a password bundle can.",
                format_name=self.format_id,
            )

        if lowered.startswith(_BUNDLE_SCHEME):
            raise DecodingError(
                "This is a password-protected SlipNet backup (slipnet-bundle-enc://). It opens with the "
                "password it was exported with, which is not stored in the file, and this build has no "
                "prompt for it yet.",
                format_name=self.format_id,
            )

        if lowered.startswith(_PLAIN_SCHEME):
            profiles = _decode_plain(text[len(_PLAIN_SCHEME) :])
            return self._result(profiles, "plain")

        raise DecodingError(
            "Not a SlipNet export: the file starts with none of slipnet://, slipnet-enc:// or "
            "slipnet-bundle-enc://.",
            format_name=self.format_id,
        )

    def decode_with_passphrase(self, data: bytes, passphrase: str) -> DecodedConfig:
        """Open a password-protected SlipNet backup bundle."""
        text = data.decode("utf-8", errors="replace").strip()
        if not text.lower().startswith(_BUNDLE_SCHEME):
            # Every other SlipNet export carries no passphrase; the passphrase
            # given here has nothing to open, so decode it as it is.
            return self.decode(data)
        profiles = _decode_bundle(text[len(_BUNDLE_SCHEME) :], passphrase)
        return self._result(profiles, "bundle")

    def _result(self, profiles: list[dict[str, Any]], container: str) -> DecodedConfig:
        warnings: list[str] = []
        locked = [profile["name"] or "unnamed" for profile in profiles if profile.get("locked")]
        if locked:
            warnings.append(
                "The exporter locked "
                + ", ".join(locked)
                + "; the app enforces that lock, this import does not."
            )
        tunnelled = [
            profile["name"] or "unnamed"
            for profile in profiles
            if profile.get("mode") in TUNNELLED_SSH_MODES
        ]
        if tunnelled:
            # The connector cannot run SlipNet's tunnel, so say it where the app
            # shows warnings rather than only in the profile's extra fields.
            warnings.append(
                "SlipNet carries the SSH hop for "
                + ", ".join(tunnelled)
                + " inside its own DNS tunnel; connecting to that server directly will not work."
            )
        return DecodedConfig(
            format_id=self.format_id,
            format_label=self.format_label,
            data={"container": container, "profiles": profiles},
            warnings=tuple(warnings),
        )


FORMAT = SlipNetFormat()
