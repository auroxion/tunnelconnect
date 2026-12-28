"""Turns a `tunnelcodec` DecodedConfig into one or more concrete,
protocol-typed ConnectionProfile objects that the connectors in
tunnelconnect.connectors know how to act on.

The five formats tunnelcodec supports were never designed around a single
shared schema -- each client app invented its own field names, and some
(HTTP Custom, HTTP Injector) additionally embed a full VMess/VLESS/Trojan
share-link inside one field when V2Ray mode is enabled. This module maps
what each format is known to produce (from tunnelcodec's own source) onto
a canonical shape, and falls back to a best-effort recursive key scan for
fields it cannot map with certainty. The scanner is intentionally
conservative: when it cannot find enough fields to build a working profile,
it raises ProfileError rather than guessing, and the raw decoded JSON is
always available in the UI's log/details view so the user can see exactly
what was decrypted even when auto-mapping falls short.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import dataclasses
import enum
import json
import re
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from tunnelcodec import DecodedConfig
from tunnelconnect.exceptions import ProfileError


class ConnectionKind(enum.Enum):
    """The connection mechanism a profile should be run through."""

    SSH_PAYLOAD = "ssh_payload"
    VMESS = "vmess"
    VLESS = "vless"
    TROJAN = "trojan"
    SOCKS_PROXY = "socks_proxy"
    HTTP_PROXY = "http_proxy"


_DNS_KEYS = ("dns", "dns1", "dns2", "dnsserver", "dns_server", "resolver", "nameserver", "name_server")


def _dns_server_from(config: object) -> str:
    """The resolver a config names, as "host" or "host:port", or ""."""
    if not isinstance(config, dict):
        return ""
    for key, value in config.items():
        name = str(key).strip().lower().replace("-", "_").replace(" ", "_")
        if name not in _DNS_KEYS:
            continue
        text = str(value or "").strip()
        if not text:
            continue
        host, _, port = text.partition(":")
        if host.count(".") == 3 and all(part.isdigit() for part in host.split(".")):
            return text if port.isdigit() else host
    return ""


def _split_embedded_port(host: str, port: int) -> tuple[str, int]:
    """Split a host field that kept its port inside it ("1.2.3.4:443").

    Some exports store the two together. Splitting here means every consumer
    (the probe, the connectors, the generated core config) sees a bare host and
    a port, so the port cannot be appended a second time. The port inside the
    host wins only when the profile has none or the two already agree; a real
    disagreement is left alone rather than guessed at.
    """
    text = (host or "").strip()
    if text.count(":") != 1:
        return host, port
    name, _, tail = text.partition(":")
    if not name or not tail.isdigit():
        return host, port
    value = int(tail)
    if port and int(port) != value:
        return host, port
    return name, value


@dataclasses.dataclass
class ConnectionProfile:
    """A normalized, connector-ready description of one server/route.

    Attributes:
        name: Display name for the UI dropdown.
        kind: Which connector should handle this profile.
        source_format: The tunnelcodec format_id this was extracted from.
        connect_host: The host to open the initial TCP connection to. For
            SSH-with-payload profiles this may be a different, whitelisted
            "front" host than ``ssh_host``; for everything else it's the
            real server.
        connect_port: Port to pair with ``connect_host``.
        payload: Raw injector payload text (SSH_PAYLOAD only), with
            placeholder tokens already substituted. Empty string if this
            profile connects directly with no injection trick.
        username: SSH username (SSH_PAYLOAD only).
        password: SSH password (SSH_PAYLOAD only). ``None`` means "try
            keyboard-interactive/none auth", which some free SSH servers
            accept.
        ssh_host: The real SSH endpoint (SSH_PAYLOAD only); informational
            when it matches ``connect_host``, meaningful when a payload
            trick is used to reach it via a different front host.
        ssh_port: Port to pair with ``ssh_host``.
        uuid: Client ID (VMESS/VLESS).
        alter_id: VMess legacy alterId (0 for VMessAEAD-only servers).
        network: Transport: "tcp", "ws", "grpc", "kcp", ... (VMESS/VLESS/TROJAN).
        path: WebSocket path or gRPC service name.
        host_header: HTTP Host header to send for the transport (VMESS/VLESS ws).
        tls: Whether to wrap the transport in TLS.
        sni: TLS SNI override.
        security: VMess cipher (e.g. "auto", "aes-128-gcm", "chacha20-poly1305").
        password_trojan: Trojan password (TROJAN only).
        extra: Anything else pulled from the source config, kept for
            display/debugging; never required for connecting.
        raw: The full decoded config this profile was built from.
    """

    name: str
    kind: ConnectionKind
    source_format: str

    connect_host: str = ""
    connect_port: int = 0

    payload: str = ""
    username: str = ""
    password: str | None = None
    private_key: str = ""
    private_key_passphrase: str | None = None
    use_ssh_agent: bool = False
    ssh_host: str = ""
    ssh_port: int = 0
    jump_hosts: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    local_forwards: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    remote_forwards: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    enable_udp_forwarding: bool = True

    uuid: str = ""
    alter_id: int = 0
    network: str = "tcp"
    path: str = ""
    host_header: str = ""
    tls: bool = False
    sni: str = ""
    security: str = "auto"

    password_trojan: str = ""

    proxy_username: str = ""
    proxy_password: str = ""

    #: A resolver the config itself names. Tried before any built-in one, so a
    #: config written for one server keeps resolving when that server is all the
    #: far end can reach.
    dns_server: str = ""

    outbound: dict[str, Any] = dataclasses.field(default_factory=dict)
    core_config: dict[str, Any] = dataclasses.field(default_factory=dict)
    extra: dict[str, Any] = dataclasses.field(default_factory=dict)
    raw: dict[str, Any] = dataclasses.field(default_factory=dict)

    def __post_init__(self) -> None:
        self.connect_host, self.connect_port = _split_embedded_port(self.connect_host, self.connect_port)
        self.ssh_host, self.ssh_port = _split_embedded_port(self.ssh_host, self.ssh_port)
        # A port is 16 bits on the wire and in every socket call. A config that
        # names 99999 used to import happily and then either wrap around to a
        # different port inside getaddrinfo or raise struct.error out of the
        # connector, so it is refused here, where the file is read.
        for label, value in (("port", self.connect_port), ("SSH port", self.ssh_port)):
            if not 0 <= int(value) <= 65535:
                raise ProfileError(
                    f"This config names {label} {value}, which no connection can use: a port is "
                    "between 1 and 65535."
                )


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

_PLACEHOLDER_MAP = {
    "[crlf]": "\r\n",
    "[cr]": "\r",
    "[lf]": "\n",
    "[ud]": "\r\n",  # some HTTP Injector variants use this for the blank line
    "[split]": "",
}


def _substitute_payload(payload: str, *, target_host: str, target_port: int) -> str:
    """Replace an injector payload's placeholder tokens with real values."""
    if not payload:
        return ""
    result = payload
    result = result.replace("[host_port]", f"{target_host}:{target_port}")
    result = result.replace("[host]", target_host)
    result = result.replace("[port]", str(target_port))
    for token, replacement in _PLACEHOLDER_MAP.items():
        result = result.replace(token, replacement)
    return result


def substitute_placeholders(text: str, *, target_host: str, target_port: int) -> str:
    """Replace an injector's placeholder tokens with real values.

    The same tokens appear in a payload and in the fields beside it: a config can
    put [host] in its SNI as readily as in a request line. Exposed so the
    connector can resolve a name it was handed rather than sending the token.
    """
    return _substitute_payload(text, target_host=target_host, target_port=target_port)


def _ssh_auth_fields(source: dict[str, Any]) -> dict[str, Any]:
    private_key = source.get("privateKey") or source.get("private_key") or source.get("identityFile") or ""
    passphrase = source.get("privateKeyPassphrase") or source.get("keyPassphrase") or None
    use_agent = source.get("useSshAgent") or source.get("sshAgent") or source.get("agent") or False
    return {
        "private_key": str(private_key),
        "private_key_passphrase": str(passphrase) if passphrase else None,
        "use_ssh_agent": _to_bool(use_agent),
    }


def _ssh_forward_fields(source: dict[str, Any]) -> dict[str, Any]:
    return {
        "jump_hosts": list(source.get("jumpHosts") or source.get("jump_hosts") or source.get("proxyJump") or []),
        "local_forwards": list(source.get("localForwards") or source.get("local_forwards") or []),
        "remote_forwards": list(
            source.get("remoteForwards") or source.get("remote_forwards") or source.get("bindForwards") or []
        ),
        "enable_udp_forwarding": _to_bool(source.get("enableUdpForwarding", True)),
    }


def _to_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return default


def _to_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on", "tls"}
    if isinstance(value, int):
        return bool(value)
    return False


def _split_host_port(value: str, default_port: int = 0) -> tuple[str, int]:
    value = value.strip()
    if not value:
        return "", default_port
    if ":" in value:
        host, _, port_str = value.rpartition(":")
        return host, _to_int(port_str, default_port)
    return value, default_port


_SSH_FIELD_RE = re.compile(r"^\s*([\w.\-]+)\s*:\s*(\d+)\s*@\s*(.+?)\s*:\s*(.+?)\s*$")


def _parse_ssh_field(value: str) -> tuple[str, int, str, str] | None:
    """Parse HTTP Custom's ``sshField``: "host:port@user:pass"."""
    match = _SSH_FIELD_RE.match(value or "")
    if not match:
        return None
    host, port, user, password = match.groups()
    return host, int(port), user, password


# ---------------------------------------------------------------------------
# V2Ray-family share-link parsing (vmess:// vless:// trojan://)
# ---------------------------------------------------------------------------


def _parse_vmess_link(link: str, *, source_format: str, raw: dict[str, Any]) -> ConnectionProfile | None:
    body = link[len("vmess://") :].strip()
    try:
        padded = body + "=" * (-len(body) % 4)
        decoded = base64.b64decode(padded).decode("utf-8", errors="ignore")
        obj = json.loads(decoded)
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    if not isinstance(obj, dict):
        return None

    host = str(obj.get("add", ""))
    port = _to_int(obj.get("port"), 443)
    if not host or not port:
        return None

    return ConnectionProfile(
        name=str(obj.get("ps") or f"{host}:{port} (vmess)"),
        kind=ConnectionKind.VMESS,
        source_format=source_format,
        connect_host=host,
        connect_port=port,
        uuid=str(obj.get("id", "")),
        alter_id=_to_int(obj.get("aid"), 0),
        network=str(obj.get("net") or "tcp"),
        path=str(obj.get("path") or ""),
        host_header=str(obj.get("host") or ""),
        tls=_to_bool(obj.get("tls")),
        sni=str(obj.get("sni") or obj.get("host") or ""),
        security=str(obj.get("scy") or obj.get("security") or "auto"),
        extra={"vmess": obj},
        raw=raw,
    )


def _parse_vless_or_trojan_link(link: str, *, source_format: str, raw: dict[str, Any]) -> ConnectionProfile | None:
    try:
        parsed = urlparse(link)
    except ValueError:
        return None
    if parsed.scheme not in {"vless", "trojan"} or not parsed.hostname:
        return None

    query = {k: v[0] for k, v in parse_qs(parsed.query).items()}
    host = parsed.hostname
    try:
        port = parsed.port
    except ValueError:
        # "443abc", "-1", 99999: urlsplit refuses these, and the refusal used to
        # escape as a bare ValueError with Python's wording in the user's face.
        return None
    if port is None:
        port = 443
    elif port == 0:
        # "example.com:0" is a port nobody can dial; 443 was a guess, not the
        # config's port, and a guess that connects somewhere the link did not ask.
        return None
    name = unquote(parsed.fragment) if parsed.fragment else f"{host}:{port} ({parsed.scheme})"

    if parsed.scheme == "vless":
        return ConnectionProfile(
            name=name,
            kind=ConnectionKind.VLESS,
            source_format=source_format,
            connect_host=host,
            connect_port=port,
            uuid=unquote(parsed.username or ""),
            network=query.get("type", "tcp"),
            path=unquote(query.get("path", "")),
            host_header=query.get("host", ""),
            tls=query.get("security", "") in {"tls", "reality"},
            sni=query.get("sni", host),
            security=query.get("encryption", "none"),
            extra={"share_query": query},
            raw=raw,
        )

    return ConnectionProfile(
        name=name,
        kind=ConnectionKind.TROJAN,
        source_format=source_format,
        connect_host=host,
        connect_port=port,
        password_trojan=unquote(parsed.username or ""),
        network=query.get("type", "tcp"),
        path=unquote(query.get("path", "")),
        host_header=query.get("host", ""),
        tls=query.get("security", "tls") != "none",
        sni=query.get("sni", host),
        extra={"share_query": query},
        raw=raw,
    )


def _parse_v2ray_share_link(link: str, *, source_format: str, raw: dict[str, Any]) -> ConnectionProfile | None:
    link = link.strip()
    if link.startswith("vmess://"):
        return _parse_vmess_link(link, source_format=source_format, raw=raw)
    if link.startswith(("vless://", "trojan://")):
        return _parse_vless_or_trojan_link(link, source_format=source_format, raw=raw)
    return None


_UUID_PATTERN = re.compile(r"^[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}$")


def _looks_like_uuid(value: str) -> bool:
    return bool(_UUID_PATTERN.match(value.strip()))


def _parse_v2ray_json(obj: dict[str, Any], *, source_format: str, raw: dict[str, Any]) -> ConnectionProfile | None:
    """Parse a raw (non share-link) v2ray outbound-style JSON object.

    A VMess/VLESS identity is a UUID. Anything else that merely carries a host,
    a port and a password is not an outbound: an HTTP Custom config's SSH block
    looks exactly like that, and reading it as VMess used to produce a phantom
    profile with an empty id that xray then refused.
    """
    host = str(obj.get("add") or obj.get("address") or obj.get("host") or "")
    port = _to_int(obj.get("port"), 0)
    identity = str(obj.get("id") or obj.get("uuid") or "")
    if not host or not port or not _looks_like_uuid(identity):
        return None
    return ConnectionProfile(
        name=str(obj.get("ps") or obj.get("remarks") or f"{host}:{port} (v2ray)"),
        kind=ConnectionKind.VMESS,
        source_format=source_format,
        connect_host=host,
        connect_port=port,
        uuid=str(obj.get("id") or obj.get("uuid") or ""),
        alter_id=_to_int(obj.get("aid") or obj.get("alterId"), 0),
        network=str(obj.get("net") or obj.get("network") or "tcp"),
        path=str(obj.get("path") or ""),
        host_header=str(obj.get("host") or ""),
        tls=_to_bool(obj.get("tls")),
        sni=str(obj.get("sni") or obj.get("host") or ""),
        security=str(obj.get("scy") or obj.get("security") or "auto"),
        extra={"vmess": obj},
        raw=raw,
    )


def _try_parse_embedded_v2ray(value: Any, *, source_format: str, raw: dict[str, Any]) -> ConnectionProfile | None:
    if isinstance(value, dict):
        outbounds = value.get("outbounds")
        if isinstance(outbounds, list):
            for outbound in outbounds:
                if isinstance(outbound, dict):
                    profile = _profile_from_core_outbound(outbound)
                    if profile is not None:
                        profile.source_format = source_format
                        profile.core_config = {key: item for key, item in value.items()}
                        profile.raw = raw
                        return profile
        return _parse_v2ray_json(value, source_format=source_format, raw=raw)
    if not isinstance(value, str) or not value.strip():
        return None
    stripped = value.strip()
    profile = _parse_v2ray_share_link(stripped, source_format=source_format, raw=raw)
    if profile is not None:
        return profile
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
        except ValueError:
            return None
        if isinstance(obj, dict):
            return _try_parse_embedded_v2ray(obj, source_format=source_format, raw=raw)
    return None


def _find_embedded_v2ray(
    value: Any, *, source_format: str, raw: dict[str, Any], depth: int = 0
) -> ConnectionProfile | None:
    """Find a supported Xray/V2Ray object inside format-specific wrappers."""
    if depth > 6:
        return None
    profile = _try_parse_embedded_v2ray(value, source_format=source_format, raw=raw)
    if profile is not None:
        return profile
    if isinstance(value, dict):
        for child in value.values():
            profile = _find_embedded_v2ray(child, source_format=source_format, raw=raw, depth=depth + 1)
            if profile is not None:
                return profile
    elif isinstance(value, list):
        for child in value:
            profile = _find_embedded_v2ray(child, source_format=source_format, raw=raw, depth=depth + 1)
            if profile is not None:
                return profile
    return None


# ---------------------------------------------------------------------------
# Format-specific builders
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# SlipNet (.slip)
# ---------------------------------------------------------------------------

#: SlipNet modes whose SSH hop travels through the app's own DNS tunnel.
_SLIPNET_TUNNELLED_SSH = {
    "slipstream_ssh",
    "dnstt_ssh",
    "sayedns_ssh",
    "vaydns_ssh",
    "soar_ssh",
}


def _slipnet_vless_profile(entry: dict[str, Any], decoded: DecodedConfig, name: str) -> ConnectionProfile | None:
    vless = entry.get("vless") if isinstance(entry.get("vless"), dict) else {}
    uuid = str(vless.get("uuid") or "")
    host = str(vless.get("cdnIp") or entry.get("domain") or "")
    port = _to_int(vless.get("cdnPort"), 0) or 443
    if not uuid or not host:
        return None

    transport = str(vless.get("transport") or "ws").lower()
    security = str(vless.get("security") or "tls").lower()
    stream: dict[str, Any] = {"network": transport, "security": security}
    if transport == "ws":
        stream["wsSettings"] = {
            "path": str(vless.get("wsPath") or "/"),
            "headers": {"Host": str(entry.get("domain") or host)},
        }
    elif transport == "grpc":
        stream["grpcSettings"] = {"serviceName": str(vless.get("wsPath") or "")}
    sni = str(vless.get("sni") or entry.get("domain") or "")
    if security == "tls" and sni:
        stream["tlsSettings"] = {"serverName": sni}

    outbound = {
        "protocol": "vless",
        "settings": {"vnext": [{"address": host, "port": port, "users": [{"id": uuid, "encryption": "none"}]}]},
        "streamSettings": stream,
    }
    profile = _profile_from_core_outbound(outbound)
    if profile is None:
        return None
    profile.name = name
    profile.source_format = decoded.format_id
    profile.sni = sni
    profile.raw = entry
    return profile


def _slipnet_ssh_profile(entry: dict[str, Any], decoded: DecodedConfig, name: str) -> ConnectionProfile | None:
    ssh = entry.get("ssh") if isinstance(entry.get("ssh"), dict) else {}
    host = str(ssh.get("host") or entry.get("domain") or "")
    port = _to_int(ssh.get("port"), 22)
    if not host:
        return None
    mode = str(entry.get("mode") or "")
    extra: dict[str, Any] = {"source_entry": entry, "slipnet_mode": mode}
    if mode in _SLIPNET_TUNNELLED_SSH:
        extra["note"] = (
            "SlipNet carries this SSH hop through its own DNS tunnel; connecting directly will not work."
        )
    payload = _substitute_payload(str(ssh.get("payload") or ""), target_host=host, target_port=port)
    return ConnectionProfile(
        name=name,
        kind=ConnectionKind.SSH_PAYLOAD,
        source_format=decoded.format_id,
        connect_host=host,
        connect_port=port,
        payload=payload,
        username=str(ssh.get("username") or ""),
        password=str(ssh.get("password") or "") or None,
        ssh_host=host,
        ssh_port=port,
        sni=str(ssh.get("tlsSni") or ""),
        extra=extra,
        raw=entry,
    )


def _slipnet_socks_profile(entry: dict[str, Any], decoded: DecodedConfig, name: str) -> ConnectionProfile | None:
    socks = entry.get("socks") if isinstance(entry.get("socks"), dict) else {}
    raw = entry.get("raw") if isinstance(entry.get("raw"), dict) else {}
    host = str(entry.get("domain") or "")
    port = _to_int(socks.get("port"), 0) or _to_int(raw.get("tcpListenPort"), 0)
    if not host or not port:
        return None
    return ConnectionProfile(
        name=name,
        kind=ConnectionKind.SOCKS_PROXY,
        source_format=decoded.format_id,
        connect_host=host,
        connect_port=port,
        proxy_username=str(socks.get("username") or ""),
        proxy_password=str(socks.get("password") or ""),
        extra={"source_entry": entry, "slipnet_mode": entry.get("mode")},
        raw=entry,
    )


def _from_slipnet(decoded: DecodedConfig) -> list[ConnectionProfile]:
    data = decoded.data if isinstance(decoded.data, dict) else {}
    entries = data.get("profiles")
    if not isinstance(entries, list) or not entries:
        raise ProfileError("This SlipNet file holds no profiles.")

    profiles: list[ConnectionProfile] = []
    unsupported: list[str] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            continue
        mode = str(entry.get("mode") or "")
        label = str(entry.get("mode_label") or mode or "unknown")
        name = str(entry.get("name") or entry.get("domain") or f"SlipNet profile {index + 1}")

        profile: ConnectionProfile | None = None
        if mode == "vless":
            profile = _slipnet_vless_profile(entry, decoded, name)
        elif mode == "socks5":
            profile = _slipnet_socks_profile(entry, decoded, name)
        elif mode == "ssh" or mode == "naive_ssh" or mode in _SLIPNET_TUNNELLED_SSH:
            profile = _slipnet_ssh_profile(entry, decoded, name)

        if profile is None:
            unsupported.append(label)
            continue
        profiles.append(profile)

    if not profiles:
        if unsupported:
            raise ProfileError(
                "This SlipNet profile uses "
                + ", ".join(sorted(set(unsupported)))
                + ", which TunnelConnect has no way to run. It imports VLESS, SOCKS5 and SSH profiles."
            )
        raise ProfileError("This SlipNet profile has no server fields TunnelConnect can use.")
    return profiles


# ---------------------------------------------------------------------------
# HA Tunnel Plus (.hat / .ha)
# ---------------------------------------------------------------------------


def _from_hat(decoded: DecodedConfig) -> list[ConnectionProfile]:
    data = decoded.data if isinstance(decoded.data, dict) else {}
    text = data.get("text")
    if isinstance(text, str) and text.strip():
        # A .hat that decrypted to text is either a share link or a raw
        # V2Ray config; the plain-text importer already understands both.
        return build_profiles_from_text(text)

    config = data.get("config") if isinstance(data.get("config"), dict) else {}
    profiles: list[ConnectionProfile] = []

    outbounds = config.get("outbounds")
    if isinstance(outbounds, list):
        for outbound in outbounds:
            if not isinstance(outbound, dict):
                continue
            protocol = str(outbound.get("protocol", "")).lower()
            if protocol not in {"vmess", "vless", "trojan"}:
                continue
            profile = _profile_from_core_outbound(outbound)
            if profile is None:
                continue
            profile.source_format = decoded.format_id
            profile.raw = config
            name = str(config.get("remarks") or outbound.get("tag") or "").strip()
            if name:
                profile.name = name
            profiles.append(profile)

    if not profiles:
        embedded = _find_embedded_v2ray(config, source_format=decoded.format_id, raw=config)
        if embedded is not None:
            profiles.append(embedded)

    if not profiles:
        v5 = config.get("profilev5")
        if isinstance(v5, dict) and v5:
            # The newer app shape: a server, SNI fields and a payload in an
            # encoding this build does not know, and no SSH login anywhere in
            # it. HA Tunnel Plus writes its own warning into such a file,
            # saying a newer version of that app is needed to read it.
            raise ProfileError(
                "This HA Tunnel Plus file is in the app's newer v5 profile shape. It names a server "
                "and carries a payload in an encoding TunnelConnect does not know, and it holds no "
                "SSH login to connect with, so there is nothing here it can use yet. HA Tunnel Plus "
                "itself warns that a file in this shape needs a newer version of that app. Only .hat "
                "files that hold an Xray or V2Ray configuration can be used so far."
            )
        ssh_like = any(key in config for key in ("sshHost", "host", "server", "payload", "sshUser", "username"))
        if ssh_like:
            raise ProfileError(
                "This HA Tunnel Plus file decrypted, but it carries the app's own SSH and payload "
                "fields, which TunnelConnect cannot map without guessing at what each one means. "
                "Only .hat files that hold an Xray or V2Ray configuration can be used so far."
            )
        raise ProfileError(
            "This HA Tunnel Plus file decrypted, but it holds no server settings TunnelConnect can use."
        )
    return profiles


# ---------------------------------------------------------------------------
# NPV Tunnel (.npvs / .npv4)
# ---------------------------------------------------------------------------

#: NPV Tunnel's own protocol numbering inside ``v2rayProfile.configType``.
_NPV_CONFIG_TYPES = {1: "vmess", 5: "vless", 6: "trojan", 3: "shadowsocks"}


def _npv_stream_settings(profile: dict[str, Any]) -> dict[str, Any]:
    """Translate an NPV ``v2rayProfile`` transport block into xray streamSettings."""
    network = str(profile.get("network") or "tcp").strip().lower()
    security = str(profile.get("security") or "none").strip().lower()
    stream: dict[str, Any] = {"network": network, "security": security}

    sni = str(profile.get("sni") or "")
    fingerprint = str(profile.get("fingerPrint") or "")
    allow_insecure = _to_bool(profile.get("tlsAllowInsecure")) or _to_bool(profile.get("insecure"))

    if security == "tls":
        tls_settings: dict[str, Any] = {}
        if sni:
            tls_settings["serverName"] = sni
        if fingerprint:
            tls_settings["fingerprint"] = fingerprint
        alpn = profile.get("alpn")
        if isinstance(alpn, str) and alpn:
            tls_settings["alpn"] = [item.strip() for item in alpn.split(",") if item.strip()]
        if allow_insecure:
            tls_settings["allowInsecure"] = True
        if tls_settings:
            stream["tlsSettings"] = tls_settings
    elif security == "reality":
        reality: dict[str, Any] = {}
        for source, target in (
            ("sni", "serverName"),
            ("publicKey", "publicKey"),
            ("shortId", "shortId"),
            ("spiderX", "spiderX"),
            ("fingerPrint", "fingerprint"),
        ):
            value = str(profile.get(source) or "")
            if value:
                reality[target] = value
        if reality:
            stream["realitySettings"] = reality

    path = str(profile.get("path") or "")
    host = str(profile.get("host") or "")
    if network == "ws":
        ws_settings: dict[str, Any] = {}
        if path:
            ws_settings["path"] = path
        if host:
            ws_settings["headers"] = {"Host": host}
        stream["wsSettings"] = ws_settings
    elif network == "grpc":
        service = str(profile.get("serviceName") or path or "")
        grpc_settings: dict[str, Any] = {}
        if service:
            grpc_settings["serviceName"] = service
        mode = str(profile.get("mode") or "")
        if mode in {"multi", "gun", "guna"}:
            grpc_settings["multiMode"] = mode == "multi"
        stream["grpcSettings"] = grpc_settings
    elif network in {"xhttp", "httpupgrade"}:
        xhttp: dict[str, Any] = {}
        if path:
            xhttp["path"] = path
        if host:
            xhttp["host"] = host
        mode = str(profile.get("xhttpMode") or profile.get("mode") or "")
        if mode:
            xhttp["mode"] = mode
        extra = profile.get("xhttpExtra")
        if isinstance(extra, str) and extra.strip():
            with contextlib.suppress(json.JSONDecodeError):
                xhttp["extra"] = json.loads(extra)
        stream["xhttpSettings" if network == "xhttp" else "httpupgradeSettings"] = xhttp
    elif network == "kcp":
        kcp: dict[str, Any] = {}
        header_type = str(profile.get("headerType") or "")
        if header_type and header_type != "none":
            kcp["header"] = {"type": header_type}
        seed = str(profile.get("seed") or "")
        if seed:
            kcp["seed"] = seed
        if kcp:
            stream["kcpSettings"] = kcp
    elif network in {"tcp", "raw"}:
        header_type = str(profile.get("headerType") or "")
        if header_type and header_type != "none":
            header: dict[str, Any] = {"type": header_type}
            request: dict[str, Any] = {}
            if path:
                request["path"] = [path]
            if host:
                request["headers"] = {"Host": [host]}
            if request:
                header["request"] = request
            stream["tcpSettings"] = {"header": header}

    return stream


def _npv_outbound(config: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    """Turn one NPV config entry into an xray outbound, plus its protocol name."""
    profile = config.get("v2rayProfile")
    if not isinstance(profile, dict):
        return None, ""

    protocol = _NPV_CONFIG_TYPES.get(_to_int(profile.get("configType"), 0), "")
    address = str(profile.get("server") or config.get("address") or "")
    port = _to_int(profile.get("serverPort") or profile.get("port"), 0)
    if ":" in address and not port:
        address, port = _split_host_port(address)
    if not address or not port:
        return None, protocol

    stream = _npv_stream_settings(profile)
    password = str(profile.get("password") or "")

    if protocol == "vmess":
        user = {"id": password, "alterId": _to_int(profile.get("alterId"), 0)}
        security = str(profile.get("method") or "")
        if security and security != "none":
            user["security"] = security
        outbound = {
            "protocol": "vmess",
            "settings": {"vnext": [{"address": address, "port": port, "users": [user]}]},
            "streamSettings": stream,
        }
        return outbound, protocol
    if protocol == "vless":
        user = {"id": password, "encryption": str(profile.get("method") or "none")}
        flow = str(profile.get("flow") or "")
        if flow:
            user["flow"] = flow
        outbound = {
            "protocol": "vless",
            "settings": {"vnext": [{"address": address, "port": port, "users": [user]}]},
            "streamSettings": stream,
        }
        return outbound, protocol
    if protocol == "trojan":
        outbound = {
            "protocol": "trojan",
            "settings": {"servers": [{"address": address, "port": port, "password": password}]},
            "streamSettings": stream,
        }
        return outbound, protocol
    return None, protocol


def _npv_ssh_profile(config: dict[str, Any], decoded: DecodedConfig, name: str) -> ConnectionProfile | None:
    """The SSH-through-payload profile an NPV ``sshConfig`` entry describes."""
    ssh = config.get("sshConfig")
    if not isinstance(ssh, dict):
        return None
    ssh_host = str(ssh.get("sshHost") or "")
    ssh_port = _to_int(ssh.get("sshPort"), 0)
    if not ssh_host:
        return None

    proxy_host, proxy_port = _split_host_port(str(ssh.get("httpProxy") or ""))
    connect_host, connect_port = (proxy_host, proxy_port) if proxy_host else (ssh_host, ssh_port)
    payload = _substitute_payload(str(ssh.get("payload") or ""), target_host=ssh_host, target_port=ssh_port)
    password = str(ssh.get("sshPassword") or "")
    return ConnectionProfile(
        name=name,
        kind=ConnectionKind.SSH_PAYLOAD,
        source_format=decoded.format_id,
        connect_host=connect_host,
        connect_port=connect_port,
        payload=payload,
        username=str(ssh.get("sshUsername") or ""),
        password=password or None,
        ssh_host=ssh_host,
        ssh_port=ssh_port,
        sni=str(ssh.get("sni") or ""),
        extra={
            "source_entry": config,
            "sshConfigType": ssh.get("sshConfigType"),
            "httpProxy": ssh.get("httpProxy"),
        },
        raw=config,
    )


def _npv_proxy_profile(config: dict[str, Any], decoded: DecodedConfig, name: str) -> ConnectionProfile | None:
    """The plain SOCKS/HTTP proxy entry an NPV config can carry instead."""
    for key, kind in (("socksConfig", ConnectionKind.SOCKS_PROXY), ("httpConfig", ConnectionKind.HTTP_PROXY)):
        proxy = config.get(key)
        if not isinstance(proxy, dict):
            continue
        host = str(proxy.get("server") or proxy.get("host") or config.get("address") or "")
        port = _to_int(proxy.get("serverPort") or proxy.get("port"), 0)
        if ":" in host and not port:
            host, port = _split_host_port(host)
        if not host or not port:
            return None
        return ConnectionProfile(
            name=name,
            kind=kind,
            source_format=decoded.format_id,
            connect_host=host,
            connect_port=port,
            proxy_username=str(proxy.get("username") or ""),
            proxy_password=str(proxy.get("password") or ""),
            extra={"source_entry": config},
            raw=config,
        )
    return None


def _from_npvs(decoded: DecodedConfig) -> list[ConnectionProfile]:
    data = decoded.data if isinstance(decoded.data, dict) else {}
    configs = data.get("configs")
    profiles: list[ConnectionProfile] = []
    unsupported: list[str] = []
    untyped = 0

    if isinstance(configs, list):
        for index, config in enumerate(configs):
            if not isinstance(config, dict):
                continue
            name = str(config.get("name") or config.get("address") or f"NPV Tunnel profile {index + 1}")

            ssh_profile = _npv_ssh_profile(config, decoded, name)
            if ssh_profile is not None:
                profiles.append(ssh_profile)
                continue

            proxy_profile = _npv_proxy_profile(config, decoded, name)
            if proxy_profile is not None:
                profiles.append(proxy_profile)
                continue

            outbound, protocol = _npv_outbound(config)
            if outbound is None:
                if protocol:
                    unsupported.append(protocol)
                elif isinstance(config.get("v2rayProfile"), dict):
                    untyped += 1
                continue
            profile = _profile_from_core_outbound(outbound)
            if profile is None:
                unsupported.append(protocol or "unknown")
                continue
            profile.name = name
            profile.source_format = decoded.format_id
            profile.raw = config
            # REALITY keeps its server name outside tlsSettings, where the
            # reverse-mapper does not look, so the source entry's SNI wins.
            source_sni = str(config.get("v2rayProfile", {}).get("sni") or "")
            if source_sni:
                profile.sni = source_sni
            profiles.append(profile)

    if not profiles and isinstance(data.get("links"), list):
        profiles = build_profiles_from_text("\n".join(str(link) for link in data["links"]))

    if not profiles:
        if unsupported:
            raise ProfileError(
                "This NPV Tunnel config only carries "
                + ", ".join(sorted(set(unsupported)))
                + " entries, which TunnelConnect cannot run yet."
            )
        if untyped:
            raise ProfileError(
                "This NPV Tunnel config carries a V2Ray profile without the protocol number "
                "(configType) that says whether it is VMess, VLESS, Trojan or Shadowsocks, so it "
                "cannot be mapped without guessing."
            )
        raise ProfileError("This NPV Tunnel config has no server fields TunnelConnect can use.")
    return profiles



def _from_http_custom(decoded: DecodedConfig) -> list[ConnectionProfile]:
    data = decoded.data if isinstance(decoded.data, dict) else {}
    main = data.get("config") if isinstance(data.get("config"), dict) else {}
    extra = [item for item in (data.get("extra_profiles") or []) if isinstance(item, dict)]
    profiles: list[ConnectionProfile] = []
    name = str(main.get("name") or "HTTP Custom profile")

    v2ray_profile = None
    if _to_bool(main.get("v2rayEnabled")):
        v2ray_profile = _try_parse_embedded_v2ray(
            main.get("v2rayConfig"), source_format=decoded.format_id, raw=decoded.data
        )
    if v2ray_profile is None:
        v2ray_profile = _find_embedded_v2ray(decoded.data, source_format=decoded.format_id, raw=decoded.data)
    if v2ray_profile is not None:
        v2ray_profile.name = name if name != "HTTP Custom profile" else v2ray_profile.name
        profiles.append(v2ray_profile)

    # One config per profile in the file: a newer .hc can carry several, and
    # dropping all but the first would lose servers the file asks for. The
    # first one keeps the older rule exactly - a config with a proxy but no SSH
    # fields only becomes a proxy profile when nothing else was found - so a
    # file that produced a profile before produces the same one now.
    for index, config in enumerate([main, *extra]):
        profile = _http_custom_connection(config, decoded, proxy_only=index > 0 or not profiles)
        if profile is not None:
            profiles.append(profile)

    if not profiles:
        if data.get("text_shape"):
            raise ProfileError(
                "This .hc is a text config. It carries a payload but no server, port and login "
                "together, so there is nothing in it to connect to."
            )
        raise ProfileError("HTTP Custom config has no usable SSH, proxy, or V2Ray fields.")
    return profiles


def _transport_tls(config: dict[str, Any], *, target_host: str = "", target_port: int = 0) -> tuple[bool, str, bool]:
    """Whether this config asks for TLS, and the name to ask for it with.

    HTTP Custom keeps this in ``connection_settings``: ``methods`` lists what the
    client may use, and ``SSL`` in that list means the payload and the SSH
    handshake both travel inside a TLS session. The app ignored it and wrote the
    payload in the clear, which a TLS endpoint answers with "the plain HTTP
    request was sent to HTTPS port".
    """
    settings = config.get("connection_settings")
    settings = settings if isinstance(settings, dict) else {}
    modern = config.get("modern")
    modern = modern if isinstance(modern, dict) else {}
    methods = [str(method).strip().lower() for method in (settings.get("methods") or [])]
    tls = (
        "ssl" in methods
        or "tls" in methods
        or bool(settings.get("tls"))
        or bool(modern.get("tls"))
        or str(settings.get("sshTransport", "")).lower() in {"ssl", "tls"}
    )
    raw_sni = config.get("sni") or settings.get("sni") or modern.get("sni") or ""
    if isinstance(raw_sni, str) and "[" in raw_sni:
        # These fields use the same placeholders as the payload: one of his
        # configs carries the literal text [host], which is the front host's
        # name once substituted and looks like a broken JSON array until then.
        raw_sni = _substitute_payload(raw_sni, target_host=target_host, target_port=target_port)
    if isinstance(raw_sni, dict):
        # A parsed field can carry the name inside it.
        raw_sni = raw_sni.get("sni") or raw_sni.get("host") or raw_sni.get("name") or ""
    sni = _clean_sni(raw_sni)
    bypass = bool(settings.get("sslBypass") or config.get("sslBypass"))
    return tls, sni, bypass


def _clean_sni(value: object) -> str:
    """A name, not a blob.

    A field that arrived as unparsed JSON is text beginning with a brace, and
    handing that to a TLS session as the server name asks for a name no server
    answers for. Empty is the honest answer: the connector then asks for the
    host instead, which is a name that exists.
    """
    text = str(value or "").strip()
    if not text or len(text) > 253:
        return ""
    for character in '{}[]"\',; \t\r\n':
        if character in text:
            return ""
    return text


def _http_custom_connection(
    config: dict[str, Any], decoded: DecodedConfig, *, proxy_only: bool = True
) -> ConnectionProfile | None:
    """The SSH-through-payload profile a single HTTP Custom config describes."""
    name = str(config.get("name") or "HTTP Custom profile")
    ssh_field = config.get("sshField", "")
    parsed_ssh = _parse_ssh_field(str(ssh_field)) if ssh_field else None
    proxy_field = str(config.get("proxy", ""))
    proxy_host, proxy_port = _split_host_port(proxy_field)

    if parsed_ssh is not None:
        ssh_host, ssh_port, username, password = parsed_ssh
        connect_host, connect_port = (proxy_host, proxy_port) if proxy_host else (ssh_host, ssh_port)
        payload = _substitute_payload(str(config.get("payload", "")), target_host=ssh_host, target_port=ssh_port)
        tls, sni, ssl_bypass = _transport_tls(config, target_host=ssh_host, target_port=ssh_port)
        return ConnectionProfile(
            name=name,
            kind=ConnectionKind.SSH_PAYLOAD,
            source_format=decoded.format_id,
            connect_host=connect_host,
            connect_port=connect_port,
            payload=payload,
            username=username,
            password=password,
            **_ssh_auth_fields(config),
            **_ssh_forward_fields(config),
            ssh_host=ssh_host,
            ssh_port=ssh_port,
            tls=tls,
            sni=sni,
            extra={
                "source_config": config,
                "ssl_bypass": ssl_bypass,
                "dnsResolver": config.get("dnsResolver"),
                "slowDnsEnabled": config.get("slowDnsEnabled"),
                "slowDnsServer": config.get("slowDnsServer"),
                "slowDnsPublicKey": config.get("slowDnsPublicKey"),
                "connectionMode": config.get("connectionMode"),
                "udp_helper_command": config.get("udp_helper_command") or config.get("udpHelperCommand"),
            },
            raw=decoded.data,
        )

    if proxy_host and proxy_only:
        return ConnectionProfile(
            name=name,
            kind=ConnectionKind.SOCKS_PROXY,
            source_format=decoded.format_id,
            connect_host=proxy_host,
            connect_port=proxy_port,
            extra={"source_config": config, "connectionMode": config.get("connectionMode")},
            raw=decoded.data,
        )
    return None


def _ssc_item_to_outbound(item: dict[str, Any], kind: ConnectionKind) -> dict[str, Any]:
    """Convert an SSC entry into a lossless-enough Xray outbound shape."""
    address = str(item.get("address", ""))
    port = _to_int(item.get("port"), 0)
    stream: dict[str, Any] = {}
    network = str(item.get("network") or item.get("net") or item.get("protocol") or "tcp")
    stream["network"] = network
    if item.get("tls") or item.get("security") in {"tls", "reality"}:
        stream["security"] = str(item.get("security") or "tls")
    if item.get("sni") or item.get("serverName"):
        stream.setdefault("tlsSettings", {})["serverName"] = str(item.get("sni") or item.get("serverName"))
    if network == "ws":
        stream["wsSettings"] = {
            "path": str(item.get("path") or "/"),
            "headers": dict(item.get("headers") or {}) if isinstance(item.get("headers"), dict) else {},
        }
    elif network == "grpc":
        stream["grpcSettings"] = {"serviceName": str(item.get("serviceName") or item.get("path") or "")}

    if kind is ConnectionKind.VMESS:
        user = {
            "id": str(item.get("uuid") or item.get("username") or ""),
            "alterId": _to_int(item.get("alterId"), 0),
            "security": str(item.get("security") or item.get("encryption") or "auto"),
        }
        outbound = {"protocol": "vmess", "settings": {"vnext": [{"address": address, "port": port, "users": [user]}]}}
    elif kind is ConnectionKind.VLESS:
        user = {
            "id": str(item.get("uuid") or item.get("username") or ""),
            "encryption": str(item.get("encryption") or "none"),
        }
        if item.get("flow"):
            user["flow"] = item["flow"]
        outbound = {"protocol": "vless", "settings": {"vnext": [{"address": address, "port": port, "users": [user]}]}}
    else:
        outbound = {
            "protocol": "trojan",
            "settings": {"servers": [{"address": address, "port": port, "password": str(item.get("password") or "")}]},
        }
    outbound["streamSettings"] = stream
    return outbound


def _from_ssc(decoded: DecodedConfig) -> list[ConnectionProfile]:
    data = decoded.data if isinstance(decoded.data, dict) else {}
    items = data.get("configs")
    if not isinstance(items, list) or not items:
        raise ProfileError("SSC config has no 'configs' entries.")

    kind_map = {
        "ssh": ConnectionKind.SSH_PAYLOAD,
        "vmess": ConnectionKind.VMESS,
        "vless": ConnectionKind.VLESS,
        "trojan": ConnectionKind.TROJAN,
        "socks": ConnectionKind.SOCKS_PROXY,
        "http": ConnectionKind.HTTP_PROXY,
    }

    profiles: list[ConnectionProfile] = []
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        item_type = str(item.get("type", "")).strip().lower()
        kind = kind_map.get(item_type)
        name = str(item.get("configName") or f"SSC profile {index + 1}")
        address = str(item.get("address", ""))
        port = _to_int(item.get("port"), 0)
        proxy_host = str(item.get("proxy", ""))
        proxy_port = _to_int(item.get("proxyPort"), 0)

        if kind == ConnectionKind.SSH_PAYLOAD and address:
            connect_host, connect_port = (proxy_host, proxy_port) if proxy_host else (address, port)
            payload = _substitute_payload(str(item.get("payload", "")), target_host=address, target_port=port)
            profiles.append(
                ConnectionProfile(
                    name=name,
                    kind=kind,
                    source_format=decoded.format_id,
                    connect_host=connect_host,
                    connect_port=connect_port,
                    payload=payload,
                    username=str(item.get("username", "")),
                    password=item.get("password") if item.get("password") else None,
                    **_ssh_auth_fields(item),
                    **_ssh_forward_fields(item),
                    ssh_host=address,
                    ssh_port=port,
                    sni=str(item.get("dns") or item.get("nsServer") or ""),
                    extra={
                        "source_entry": item,
                        "timeout": item.get("timeout"),
                        "dns": item.get("dns"),
                        "nsServer": item.get("nsServer"),
                        "pubKey": item.get("pubKey"),
                    },
                    raw=item,
                )
            )
        elif kind in {ConnectionKind.VMESS, ConnectionKind.VLESS, ConnectionKind.TROJAN} and address:
            outbound = _ssc_item_to_outbound(item, kind)
            profiles.append(
                ConnectionProfile(
                    name=name,
                    kind=kind,
                    source_format=decoded.format_id,
                    connect_host=address,
                    connect_port=port,
                    uuid=str(item.get("username", "") or item.get("pubKey", "")),
                    password_trojan=str(item.get("password", "")),
                    security=str(item.get("encryption", "auto")),
                    tls=item_type in {"vless", "trojan"},
                    sni=str(item.get("dns") or ""),
                    outbound=outbound,
                    extra={
                        "source_entry": item,
                        "dns": item.get("dns"),
                        "nsServer": item.get("nsServer"),
                        "pubKey": item.get("pubKey"),
                    },
                    raw=item,
                )
            )
        elif kind in {ConnectionKind.SOCKS_PROXY, ConnectionKind.HTTP_PROXY} and address:
            profiles.append(
                ConnectionProfile(
                    name=name,
                    kind=kind,
                    source_format=decoded.format_id,
                    connect_host=address,
                    connect_port=port,
                    proxy_username=str(item.get("proxyUsername") or item.get("username") or ""),
                    proxy_password=str(item.get("proxyPassword") or item.get("password") or ""),
                    extra={"source_entry": item, "timeout": item.get("timeout")},
                    raw=item,
                )
            )

    if not profiles:
        raise ProfileError("None of the SSC config's entries could be mapped to a supported connection kind.")
    return profiles


def _from_dark_tunnel(decoded: DecodedConfig) -> list[ConnectionProfile]:
    data = decoded.data if isinstance(decoded.data, dict) else {}
    name = str(data.get("name", "Dark Tunnel profile"))

    locked_outer = data.get("encryptedLockedConfig")
    locked = locked_outer.get("EncryptedLockedConfig") if isinstance(locked_outer, dict) else None
    if not isinstance(locked, dict):
        top_level = ", ".join(sorted(str(key) for key in data)) or "none"
        raise ProfileError(
            "Dark Tunnel config is missing its decrypted 'EncryptedLockedConfig' section "
            f"(top-level fields: {top_level})."
        )

    ssh_section_raw = locked.get("SshConfig")
    ssh_section: dict[str, Any] = ssh_section_raw if isinstance(ssh_section_raw, dict) else {}
    inject_section_raw = locked.get("InjectConfig")
    inject_section: dict[str, Any] = inject_section_raw if isinstance(inject_section_raw, dict) else {}

    def _clean(value: Any) -> str:
        # Empty decrypted fields arrive as "" (or legacy "[]" from older saves).
        text = str(value).strip()
        return "" if text in {"", "[]"} else text

    ssh_host, ssh_port = _split_host_port(_clean(ssh_section.get("EncryptedHost")), 22)
    ssh_port = _to_int(ssh_section.get("EncryptedPort"), ssh_port)
    username = _clean(ssh_section.get("EncryptedUsername"))
    password = _clean(ssh_section.get("EncryptedPassword")) or None

    proxy_host, proxy_port = _split_host_port(_clean(inject_section.get("EncryptedProxyHost")), 80)
    proxy_port = _to_int(inject_section.get("EncryptedProxyPort"), proxy_port)
    payload = _substitute_payload(
        _clean(inject_section.get("EncryptedPayload")), target_host=ssh_host, target_port=ssh_port
    )

    v2ray_section = locked.get("V2RayConfig")
    v2ray_config = v2ray_section.get("EncryptedConfig") if isinstance(v2ray_section, dict) else None
    if isinstance(v2ray_config, dict):
        v2ray_config = _sanitize_dark_tunnel_v2ray(v2ray_config)
    v2ray_profile = (
        _find_embedded_v2ray(v2ray_config, source_format=decoded.format_id, raw=locked) if v2ray_config else None
    )

    if not ssh_host:
        # SSH fields empty => this is a V2Ray-only config (the official Dark
        # Tunnel app routes everything through its embedded VLESS core),
        # so fall back to that instead of producing a broken SSH profile.
        if v2ray_profile is not None:
            v2ray_profile.name = name if name else v2ray_profile.name
            return [v2ray_profile]
        raise ProfileError(
            "Dark Tunnel config has neither an SSH host nor a usable embedded V2Ray config. "
            f"decrypted sections: {_describe_dark_tunnel_sections(locked)}"
        )

    connect_host, connect_port = (proxy_host, proxy_port) if proxy_host else (ssh_host, ssh_port)
    profiles = [
        ConnectionProfile(
            name=name,
            kind=ConnectionKind.SSH_PAYLOAD,
            source_format=decoded.format_id,
            connect_host=connect_host,
            connect_port=connect_port,
            payload=payload,
            username=username,
            password=password,
            ssh_host=ssh_host,
            ssh_port=ssh_port,
            raw=locked,
            extra={"source_config": locked},
        )
    ]

    inject_mode = _to_bool(inject_section.get("IsInjectModeEnabled"))
    if v2ray_profile is not None and inject_mode:
        # "Inject mode": the app chains the embedded VLESS core behind the
        # SSH payload connection (the SSH tunnel carries the VLESS stream,
        # typically because the carrier can't reach the VLESS endpoint
        # directly). The SSH connector detects extra["embedded_v2ray"] and
        # spawns the core behind its local SOCKS listener. The standalone
        # VLESS profile stays in the list for direct-connect fallback.
        profiles[0].extra["embedded_v2ray"] = v2ray_config
        profiles.append(v2ray_profile)
        v2ray_profile.name = f"{name} (via SSH)" if name else v2ray_profile.name
    return profiles


def _describe_dark_tunnel_sections(locked: dict[str, Any]) -> str:
    """One-line summary of which Dark Tunnel sections are present and which
    of their fields are non-empty, so a failed mapping is self-explanatory
    in the log panel. Sensitive values are never rendered (passwords show
    as set/unset, payloads as a byte length).
    """
    summarized: dict[str, tuple[tuple[str, str], ...]] = {
        "SshConfig": (
            ("Host", "EncryptedHost"),
            ("Port", "EncryptedPort"),
            ("User", "EncryptedUsername"),
        ),
        "InjectConfig": (
            ("Mode", "EncryptedMode"),
            ("ProxyHost", "EncryptedProxyHost"),
            ("ProxyPort", "EncryptedProxyPort"),
        ),
    }

    def _render(value: Any) -> str:
        if isinstance(value, (bytes, bytearray)):
            return f"{len(value)}B" if value else "-"
        text = str(value).strip() if value is not None else ""
        return "-" if text in {"", "[]"} else text

    parts: list[str] = []
    for section_name, fields in summarized.items():
        section = locked.get(section_name)
        if not isinstance(section, dict):
            parts.append(f"{section_name}=missing")
            continue
        rendered = [f"{label}={_render(section.get(key))}" for label, key in fields]
        if "EncryptedPassword" in section:
            rendered.append(f"Pass={'set' if _render(section.get('EncryptedPassword')) != '-' else '-'}")
        if "EncryptedPayload" in section:
            payload_value = section.get("EncryptedPayload")
            if isinstance(payload_value, (bytes, bytearray)):
                rendered.append(f"Payload={len(payload_value)}B" if payload_value else "Payload=-")
            else:
                text = str(payload_value).strip() if payload_value is not None else ""
                rendered.append("Payload=-" if text in {"", "[]"} else f"Payload={len(str(payload_value))}B")
        parts.append(f"{section_name}({', '.join(rendered)})")

    v2ray_section = locked.get("V2RayConfig")
    if not isinstance(v2ray_section, dict):
        parts.append("V2RayConfig=missing")
    else:
        config = v2ray_section.get("EncryptedConfig")
        outbounds = config.get("outbounds") if isinstance(config, dict) else None
        if isinstance(outbounds, list) and outbounds:
            protocols = ",".join(
                sorted({str(outbound.get("protocol", "?")) for outbound in outbounds if isinstance(outbound, dict)})
            )
            parts.append(
                f"V2RayConfig(inject={v2ray_section.get('IsInjectModeEnabled', False)}, outbounds={protocols})"
            )
        else:
            parts.append(f"V2RayConfig(inject={v2ray_section.get('IsInjectModeEnabled', False)}, outbounds=-)")
    return "; ".join(parts)


def _sanitize_dark_tunnel_v2ray(config: dict[str, Any]) -> dict[str, Any]:
    """Replace Dark Tunnel's unsubstituted template placeholders ("$MUX_ENABLED"
    and friends) with values xray-core will accept. Inbound listen/port
    placeholders don't need this: build_core_config replaces the inbounds
    wholesale with our own local SOCKS listener.
    """
    sanitized = json.loads(json.dumps(config))
    for outbound in sanitized.get("outbounds", []):
        if isinstance(outbound, dict):
            mux = outbound.get("mux")
            if isinstance(mux, dict) and not isinstance(mux.get("enabled"), bool):
                mux["enabled"] = False
    return sanitized


# ---------------------------------------------------------------------------
# HTTP Injector (.ehi)
# ---------------------------------------------------------------------------

#: HTTP Injector's V2Ray field names, with the two it spells "Tle" for TLS.
#: The app's own typo is what real exports carry, and a build that fixed the
#: spelling would export the other one, so both are read.
_EHI_TLS_SECURITY = ("v2rTleSecurityType", "v2rTlsSecurityType")
_EHI_TLS_FINGERPRINT = ("v2rTleFingerprintType", "v2rTlsFingerprintType")


def _ehi_field(data: dict[str, Any], *names: str) -> str:
    """The first of ``names`` that carries a non-empty scalar, as text."""
    for name in names:
        value = data.get(name)
        if isinstance(value, bool):
            continue
        if isinstance(value, (str, int)) and str(value).strip():
            return str(value).strip()
    return ""


def _ehi_v2ray_outbound(data: dict[str, Any]) -> dict[str, Any] | None:
    """The xray outbound an HTTP Injector V2Ray-mode export describes.

    In V2Ray mode the app keeps the connection in flat ``v2r*`` fields rather
    than in an xray config: server, transport and TLS are separate keys. Read
    back together they describe exactly one outbound, which is the shape the
    rest of this module already runs.

    This is what an imported .ehi was missing. The generic scan looks for a key
    named ``host``, and in these files the server is ``v2rHost``, so a config
    that works in HTTP Injector imported here as "could not identify a usable
    host/port/credentials" even though every field it needed was in the
    decrypted JSON.
    """
    protocol = _ehi_field(data, "v2rProtocol").lower()
    host = _ehi_field(data, "v2rHost")
    port = _to_int(_ehi_field(data, "v2rPort"), 0)
    identity = _ehi_field(data, "v2rUserId")
    if protocol not in {"vless", "vmess", "trojan"} or not host or not port:
        return None
    # VLESS and VMess identify the user by UUID, Trojan by password; either way
    # the field is v2rUserId, and without it there is no usable connection.
    if not identity:
        return None

    network = _ehi_field(data, "v2rNetwork").lower() or "tcp"
    host_header = _ehi_field(data, "v2rHttpHost")
    path = _ehi_field(data, "v2rHttpPath")
    security = _ehi_field(data, *_EHI_TLS_SECURITY).lower()
    sni = _ehi_field(data, "v2rTlsSni") or host_header

    stream: dict[str, Any] = {"network": network}
    if security in {"tls", "xtls", "reality"}:
        stream["security"] = "reality" if security == "reality" else "tls"
        tls_settings: dict[str, Any] = {"serverName": sni or host}
        if _to_bool(data.get("v2rTlsAllowInsecure")):
            # The config asks for the certificate not to be checked, which these
            # CDN-fronted configs do: the name in SNI is not the name on the
            # certificate. Carried over rather than quietly tightened.
            tls_settings["allowInsecure"] = True
        fingerprint = _ehi_field(data, *_EHI_TLS_FINGERPRINT)
        if fingerprint:
            tls_settings["fingerprint"] = fingerprint
        stream["tlsSettings"] = tls_settings
    else:
        stream["security"] = "none"

    if network == "ws":
        ws: dict[str, Any] = {"path": path or "/"}
        if host_header:
            ws["host"] = host_header
        stream["wsSettings"] = ws
    elif network == "grpc":
        service = _ehi_field(data, "v2rGrpcServiceName") or path
        if service:
            stream["grpcSettings"] = {"serviceName": service}
    elif network in {"h2", "http"}:
        http_settings: dict[str, Any] = {"path": path or "/"}
        if host_header:
            http_settings["host"] = [host_header]
        stream["httpSettings"] = http_settings
    elif network == "tcp":
        header_type = _ehi_field(data, "v2rTcpHeaderType").lower()
        if header_type and header_type != "none":
            stream["tcpSettings"] = {"header": {"type": header_type}}
    elif network == "kcp":
        header_type = _ehi_field(data, "v2rKcpHeaderType").lower()
        if header_type and header_type != "none":
            stream["kcpSettings"] = {"header": {"type": header_type}}
    elif network == "quic":
        stream["quicSettings"] = {
            "security": _ehi_field(data, "v2rQuicSecurity") or "none",
            "header": {"type": _ehi_field(data, "v2rQuicHeaderType") or "none"},
        }

    if protocol == "trojan":
        settings: dict[str, Any] = {"servers": [{"address": host, "port": port, "password": identity}]}
    else:
        user: dict[str, Any] = {"id": identity}
        if protocol == "vmess":
            user["alterId"] = _to_int(_ehi_field(data, "v2rAlterId"), 0)
            user["security"] = "auto"
        else:
            user["encryption"] = _ehi_field(data, "v2rVlessSecurity") or "none"
        settings = {"vnext": [{"address": host, "port": port, "users": [user]}]}

    return {"protocol": protocol, "settings": settings, "streamSettings": stream}


def _from_ehi(decoded: DecodedConfig) -> list[ConnectionProfile]:
    """One profile from an .ehi, whether it is a V2Ray export or an SSH one.

    HTTP Injector exports two very different things under one extension: an
    SSH/payload config (sshHost, sshPort, a payload) and a V2Ray one held in the
    flat v2r* fields above. The SSH kind has always imported through the generic
    scan below; the V2Ray kind never did, and the scan's "no usable host/port"
    error was the result. A config that carries a full xray JSON in one of its
    fields still wins over the flat fields, as it does for the other formats.
    """
    data = decoded.data if isinstance(decoded.data, dict) else {}

    embedded = _find_embedded_v2ray(data, source_format=decoded.format_id, raw=data)
    if embedded is not None:
        return [embedded]

    outbound = _ehi_v2ray_outbound(data)
    if outbound is not None:
        profile = _profile_from_core_outbound(outbound)
        if profile is not None:
            profile.source_format = decoded.format_id
            profile.name = f"{profile.connect_host}:{profile.connect_port} ({outbound['protocol']})"
            profile.raw = data
            return [profile]

    return _from_generic_scan(decoded)


# ---------------------------------------------------------------------------
# Generic fallback scanner (NPVT, and anything unmapped)
# ---------------------------------------------------------------------------

_ALIASES: dict[str, tuple[str, ...]] = {
    "host": ("sshhost", "host", "hostname", "address", "server", "addr"),
    "port": ("sshport", "port", "serverport"),
    # HTTP Injector calls the front host "remoteProxy", and it is a host:port
    # pair in one string; the split happens where the profile is built.
    "proxy_host": ("proxyhost", "frontinghost", "remoteproxy"),
    "proxy_port": ("proxyport", "remoteproxyport"),
    "username": ("sshusername", "username", "user"),
    "password": ("sshpassword", "password", "pass"),
    "payload": ("payload", "injectpayload", "httppayload", "sshpayload"),
    # "sniHostname" is the same decoy name the other formats call sni.
    "sni": ("sni", "servername", "snihostname"),
}


def _normalize_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def _scan(obj: Any, found: dict[str, Any], *, depth: int = 0) -> None:
    if depth > 6 or not isinstance(obj, dict):
        return
    for key, value in obj.items():
        normalized = _normalize_key(str(key))
        for field, aliases in _ALIASES.items():
            if field not in found and normalized in aliases and isinstance(value, (str, int)) and str(value).strip():
                found[field] = value
        if isinstance(value, dict):
            _scan(value, found, depth=depth + 1)


def _from_generic_scan(decoded: DecodedConfig) -> list[ConnectionProfile]:
    data = decoded.data if isinstance(decoded.data, dict) else {}

    profile = _find_embedded_v2ray(data, source_format=decoded.format_id, raw=data)
    if profile is not None:
        return [profile]

    found: dict[str, Any] = {}
    _scan(data, found)

    host = str(found.get("host", ""))
    port = _to_int(found.get("port"), 22)
    if not host:
        raise ProfileError(
            f"Could not identify a usable host/port/credentials in this {decoded.format_label} config. "
            "Open the logs panel to inspect the raw decrypted JSON."
        )

    proxy_host = str(found.get("proxy_host", ""))
    proxy_port = _to_int(found.get("proxy_port"), 0)
    if proxy_host and ":" in proxy_host and not proxy_port:
        # "front.example:80" in one field, which is how HTTP Injector writes it.
        head, _, tail = proxy_host.partition(":")
        if tail.isdigit():
            proxy_host, proxy_port = head, int(tail)
    connect_host, connect_port = (proxy_host, proxy_port) if proxy_host else (host, port)
    payload = _substitute_payload(str(found.get("payload", "")), target_host=host, target_port=port)

    return [
        ConnectionProfile(
            name=f"{decoded.format_label} profile",
            kind=ConnectionKind.SSH_PAYLOAD,
            source_format=decoded.format_id,
            connect_host=connect_host,
            connect_port=connect_port,
            payload=payload,
            username=str(found.get("username", "")),
            password=found.get("password") if found.get("password") else None,
            ssh_host=host,
            ssh_port=port,
            dns_server=_dns_server_from(data),
            sni=str(found.get("sni", "")),
            raw=data,
            extra={"source_config": data},
        )
    ]


def _from_tls(decoded: DecodedConfig) -> list[ConnectionProfile]:
    """A TLS Tunnel record: an SSH server with a payload, optionally via a proxy.

    The record names a "private server" (the SSH endpoint the payload reaches)
    and, when the proxy switch is on, a front host to connect to instead. The
    fields this mapping does not use are kept in ``extra["unmapped_fields"]``
    rather than dropped, so the details view shows what the file asked for even
    when the connector cannot act on it yet.
    """
    values = decoded.data.get("values")
    if not isinstance(values, dict):
        raise ProfileError("TLS Tunnel config has no fields this app can read.")

    def text(name: str) -> str:
        return str(values.get(name) or "").strip()

    def flag(name: str) -> bool:
        return values.get(name) is True

    ssh_host = text("sshHost")
    ssh_port = _to_int(text("sshPort"), 22)
    proxy_host = text("proxyHost")
    proxy_port = _to_int(text("proxyPort"), 0)
    payload = text("payload") if flag("usePayload") else ""

    used = {
        "tag", "server", "port", "sshServer", "sshUser", "sshPassword", "sshHost",
        "portSpec", "customPort", "sshPort", "usePayload", "payload", "useSni",
        "sniHost", "useProxy", "proxyHost", "proxyPort",
    }
    unmapped = {name: value for name, value in values.items() if name not in used}

    if ssh_host:
        behind_proxy = flag("useProxy") and bool(proxy_host)
        connect_host = proxy_host if behind_proxy else ssh_host
        connect_port = proxy_port if behind_proxy else ssh_port
        return [
            ConnectionProfile(
                name=f"TLS · {connect_host}:{connect_port}",
                kind=ConnectionKind.SSH_PAYLOAD,
                source_format=decoded.format_id,
                connect_host=connect_host,
                connect_port=connect_port,
                payload=_substitute_payload(payload, target_host=ssh_host, target_port=ssh_port),
                username=text("sshUser"),
                password=text("sshPassword") or None,
                ssh_host=ssh_host,
                ssh_port=ssh_port,
                sni=text("sniHost") if flag("useSni") else "",
                extra={
                    "source_config": values,
                    "unmapped_fields": unmapped,
                    "tls_tag": decoded.data.get("tag"),
                    "tls_tag_label": decoded.data.get("tag_label"),
                    "extra_fields": decoded.data.get("extra_fields") or {},
                    "key_index": decoded.data.get("key_index"),
                    "behind_proxy": behind_proxy,
                },
                raw=decoded.data,
            )
        ]

    if proxy_host and proxy_port:
        return [
            ConnectionProfile(
                name=f"TLS · proxy {proxy_host}:{proxy_port}",
                kind=ConnectionKind.SOCKS_PROXY,
                source_format=decoded.format_id,
                connect_host=proxy_host,
                connect_port=proxy_port,
                extra={
                    "source_config": values,
                    "unmapped_fields": unmapped,
                    "tls_tag": decoded.data.get("tag"),
                    "key_index": decoded.data.get("key_index"),
                },
                raw=decoded.data,
            )
        ]

    raise ProfileError(
        "TLS Tunnel config has no SSH host or proxy to connect through; "
        "the decoded fields are shown in the log."
    )


def _from_netmod(decoded: DecodedConfig) -> list[ConnectionProfile]:
    """NetMod keeps the entry it uses at an index, not at a fixed key.

    ``config["SSH"]`` is a list of entries and ``config["SSH Index"]`` says which
    one the app last selected; the same goes for ``Proxy``. Reading the list as a
    dictionary found nothing, which is why a config that works in NetMod imported
    here with no credentials at all. A v2ray config carried inside the file still
    wins, so a config that imported before keeps importing the same way.
    """
    data = decoded.data if isinstance(decoded.data, dict) else {}
    embedded = _find_embedded_v2ray(data, source_format=decoded.format_id, raw=data)
    if embedded is not None:
        return [embedded]

    config = data.get("config")
    if not isinstance(config, dict):
        config = data

    ssh_entries = config.get("SSH")
    if not isinstance(ssh_entries, list) or not ssh_entries:
        raise ProfileError(
            "This NetMod config carries no SSH entry to connect with. "
            "Open the logs panel to inspect the raw decrypted JSON."
        )
    ssh_index = _to_int(config.get("SSH Index"), 0)
    if not 0 <= ssh_index < len(ssh_entries):
        ssh_index = 0
    ssh = ssh_entries[ssh_index]
    if not isinstance(ssh, dict):
        raise ProfileError("This NetMod config's SSH entry is not readable.")

    host = str(_pick(ssh, "Host") or "").strip()
    if not host:
        raise ProfileError("This NetMod config's SSH entry names no server.")
    port = _to_int(_pick(ssh, "Port"), 22) or 22
    username = str(_pick(ssh, "User") or "").strip()
    password = str(_pick(ssh, "Pass") or "")
    remark = str(_pick(ssh, "Remark") or "").strip()

    # The Proxy list works the same way: an index of -1 means "no proxy".
    connect_host, connect_port = host, port
    proxy_entries = config.get("Proxy")
    proxy_index = _to_int(config.get("Proxy Index"), -1)
    if isinstance(proxy_entries, list) and 0 <= proxy_index < len(proxy_entries):
        proxy = proxy_entries[proxy_index]
        if isinstance(proxy, dict):
            proxy_host = str(_pick(proxy, "Host") or "").strip()
            if proxy_host:
                connect_host = proxy_host
                connect_port = _to_int(_pick(proxy, "Port"), 443) or 443

    payload = _substitute_payload(_payload_value(config.get("Payload")), target_host=host, target_port=port)
    sni = _payload_value(config.get("SNI")).strip()

    return [
        ConnectionProfile(
            name=remark or f"{decoded.format_label} profile",
            kind=ConnectionKind.SSH_PAYLOAD,
            source_format=decoded.format_id,
            connect_host=connect_host,
            connect_port=connect_port,
            payload=payload,
            username=username,
            password=password or None,
            ssh_host=host,
            ssh_port=port,
            sni=sni,
            dns_server=_dns_server_from(config),
            extra={"netmod_ssh_index": ssh_index, "netmod_proxy_index": proxy_index},
            raw=data,
        )
    ]


def _pick(entry: dict[str, Any], name: str) -> Any:
    """A NetMod field, matched without regard to the case it was written in."""
    wanted = name.lower()
    for key, value in entry.items():
        if str(key).strip().lower() == wanted:
            return value
    return None


def _payload_value(field: Any) -> str:
    """NetMod wraps payload and SNI in {"Value": ..., "Locked": ...}."""
    if isinstance(field, dict):
        value = field.get("Value")
        return "" if value is None else str(value)
    return "" if field is None else str(field)


_BUILDERS = {
    "ehi": _from_ehi,
    "http_custom": _from_http_custom,
    "netmod": _from_netmod,
    "hat": _from_hat,
    "npvs": _from_npvs,
    "slipnet": _from_slipnet,
    "ssc": _from_ssc,
    "dark_tunnel": _from_dark_tunnel,
    "tls": _from_tls,
}


#: Formats the codec can read that this app does not import. Soar is WhiteDNS's
#: own DNS tunnel: nothing here speaks it, so a profile built from one could only
#: ever fail at connect time. The decoder stays in tunnelcodec, where the codec's
#: own tools can read it; this app behaves as if the file were not a config.
NOT_IMPORTED_FORMATS = frozenset({"soar"})


def _refuse_unusable(profiles: list[ConnectionProfile]) -> list[ConnectionProfile]:
    """Refuse an imported profile that no core could ever connect with.

    A vless or vmess profile with no user id is the one that matters: it imports,
    it looks like every other profile, and the core then refuses the config with
    "invalid UUID" at connect time. Saying so at import is the difference between
    "this file cannot be used" and a mystery later.
    """
    for profile in profiles:
        if profile.kind in {ConnectionKind.VLESS, ConnectionKind.VMESS} and not str(profile.uuid).strip():
            raise ProfileError(
                f"This config is a {profile.kind.value} profile with no user id, and a core cannot "
                "connect without one."
            )
    return profiles


def build_profiles(decoded: DecodedConfig) -> list[ConnectionProfile]:
    """Normalize a tunnelcodec ``DecodedConfig`` into one or more connection profiles.

    Args:
        decoded: The result of ``tunnelcodec.decode()``.

    Returns:
        At least one profile. Order is preserved from the source config
        where the format provides multiple (e.g. SSC's ``configs`` list).

    Raises:
        ProfileError: No connection-relevant fields could be identified.
    """
    if decoded.format_id in NOT_IMPORTED_FORMATS:
        # Refused before any builder or scan sees it, and without naming a format
        # the app does not offer.
        raise ProfileError("TunnelConnect does not import this kind of config file.")

    builder = _BUILDERS.get(decoded.format_id, _from_generic_scan)
    return _refuse_unusable(builder(decoded))


# ---------------------------------------------------------------------------
# Plain-text import: vmess/vless/trojan share links, raw V2Ray-core JSON
# outbounds, or a full exported client config -- used for both "paste from
# clipboard" and for opening a file tunnelcodec itself doesn't recognize
# (e.g. a .json export from another V2Ray client, or a .txt list of links).
# ---------------------------------------------------------------------------


def _profile_from_core_outbound(outbound: dict[str, Any]) -> ConnectionProfile | None:
    """Reverse-map an xray/v2ray-core outbound object (protocol/settings/
    streamSettings) back into a ConnectionProfile -- the same shape
    ``tunnelconnect.connectors.v2ray_core.build_core_config`` produces, so a
    config exported from this app (or any compatible client) round-trips.
    """
    protocol = str(outbound.get("protocol", "")).lower()
    settings_raw = outbound.get("settings")
    settings: dict[str, Any] = settings_raw if isinstance(settings_raw, dict) else {}
    stream_raw = outbound.get("streamSettings")
    stream: dict[str, Any] = stream_raw if isinstance(stream_raw, dict) else {}

    network = str(stream.get("network", "tcp"))
    tls = stream.get("security") == "tls"
    sni = ""
    tls_settings = stream.get("tlsSettings")
    if isinstance(tls_settings, dict):
        sni = str(tls_settings.get("serverName", ""))

    path, host_header = "", ""
    ws_settings_raw = stream.get("wsSettings")
    if network == "ws" and isinstance(ws_settings_raw, dict):
        path = str(ws_settings_raw.get("path", ""))
        headers_raw = ws_settings_raw.get("headers")
        headers: dict[str, Any] = headers_raw if isinstance(headers_raw, dict) else {}
        # xray's new top-level spelling wins over the deprecated headers.Host.
        host_header = str(ws_settings_raw.get("host") or "") or str(headers.get("Host", ""))
    else:
        grpc_settings_raw = stream.get("grpcSettings")
        if network == "grpc" and isinstance(grpc_settings_raw, dict):
            path = str(grpc_settings_raw.get("serviceName", ""))

    if protocol == "vmess":
        vnext_raw = settings.get("vnext")
        vnext_list = vnext_raw if isinstance(vnext_raw, list) else []
        if not vnext_list or not isinstance(vnext_list[0], dict):
            return None
        vnext: dict[str, Any] = vnext_list[0]
        users_raw = vnext.get("users")
        users = users_raw if isinstance(users_raw, list) else []
        user: dict[str, Any] = users[0] if users and isinstance(users[0], dict) else {}
        host, port = str(vnext.get("address", "")), _to_int(vnext.get("port"), 0)
        if not host or not port:
            return None
        return ConnectionProfile(
            name=f"{host}:{port} (vmess)",
            kind=ConnectionKind.VMESS,
            source_format="v2ray_json",
            connect_host=host,
            connect_port=port,
            uuid=str(user.get("id", "")),
            alter_id=_to_int(user.get("alterId"), 0),
            security=str(user.get("security", "auto")),
            network=network,
            path=path,
            host_header=host_header,
            tls=tls,
            sni=sni or host_header,
            outbound=outbound,
            raw=outbound,
        )

    if protocol == "vless":
        vnext_raw = settings.get("vnext")
        vnext_list = vnext_raw if isinstance(vnext_raw, list) else []
        if not vnext_list or not isinstance(vnext_list[0], dict):
            return None
        vnext = vnext_list[0]
        users_raw = vnext.get("users")
        users = users_raw if isinstance(users_raw, list) else []
        user = users[0] if users and isinstance(users[0], dict) else {}
        host, port = str(vnext.get("address", "")), _to_int(vnext.get("port"), 0)
        if not host or not port:
            return None
        return ConnectionProfile(
            name=f"{host}:{port} (vless)",
            kind=ConnectionKind.VLESS,
            source_format="v2ray_json",
            connect_host=host,
            connect_port=port,
            uuid=str(user.get("id", "")),
            security=str(user.get("encryption", "none")),
            network=network,
            path=path,
            host_header=host_header,
            tls=tls,
            sni=sni or host_header,
            outbound=outbound,
            raw=outbound,
        )

    if protocol == "trojan":
        servers_raw = settings.get("servers")
        servers = servers_raw if isinstance(servers_raw, list) else []
        if not servers or not isinstance(servers[0], dict):
            return None
        server: dict[str, Any] = servers[0]
        host, port = str(server.get("address", "")), _to_int(server.get("port"), 0)
        if not host or not port:
            return None
        return ConnectionProfile(
            name=f"{host}:{port} (trojan)",
            kind=ConnectionKind.TROJAN,
            source_format="v2ray_json",
            connect_host=host,
            connect_port=port,
            password_trojan=str(server.get("password", "")),
            network=network,
            path=path,
            host_header=host_header,
            tls=stream.get("security") != "none",
            sni=sni or host,
            outbound=outbound,
            raw=outbound,
        )

    return None


def build_profiles_from_text(text: str) -> list[ConnectionProfile]:
    """Build profiles from arbitrary pasted/opened text.

    Accepts, in order of precedence:

    1. One or more ``vmess://`` / ``vless://`` / ``trojan://`` share links,
       one per line (as produced by "copy link" in most V2Ray clients, or a
       whole subscription list).
    2. A raw V2Ray-core/Xray outbound JSON object, or a list of them.
    3. A full exported client config JSON with an ``"outbounds"`` array
       (only VMess/VLESS/Trojan outbounds are extracted; direct/block/freedom
       outbounds are ignored).

    Args:
        text: The pasted or file text to parse.

    Returns:
        At least one profile.

    Raises:
        ProfileError: Nothing recognizable was found.
    """
    text = text.strip()
    if not text:
        raise ProfileError("There is no text to import.")

    link_lines = [
        line.strip() for line in text.splitlines() if line.strip().startswith(("vmess://", "vless://", "trojan://"))
    ]
    if link_lines:
        profiles = []
        for link in link_lines:
            profile = _parse_v2ray_share_link(link, source_format="v2ray_link", raw={"link": link})
            if profile is not None:
                profiles.append(profile)
        if not profiles:
            raise ProfileError("Found vmess/vless/trojan links, but none of them could be parsed.")
        return _refuse_unusable(profiles)

    try:
        obj = json.loads(text)
    except ValueError as exc:
        raise ProfileError(
            "This text isn't a vmess/vless/trojan link or valid JSON. "
            "Paste a share link, a V2Ray outbound JSON object, or a full client config export."
        ) from exc

    profiles = []
    if isinstance(obj, dict) and isinstance(obj.get("outbounds"), list):
        core_config = {key: value for key, value in obj.items()}
        for outbound in obj["outbounds"]:
            if isinstance(outbound, dict) and str(outbound.get("protocol", "")).lower() in {"vmess", "vless", "trojan"}:
                profile = _profile_from_core_outbound(outbound)
                if profile is not None:
                    profile.core_config = core_config
                    profiles.append(profile)
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, dict):
                profile = _parse_v2ray_json(item, source_format="v2ray_json", raw=item) or _profile_from_core_outbound(
                    item
                )
                if profile is not None:
                    profiles.append(profile)
    elif isinstance(obj, dict):
        profile = _parse_v2ray_json(obj, source_format="v2ray_json", raw=obj) or _profile_from_core_outbound(obj)
        if profile is not None:
            profiles.append(profile)

    if not profiles:
        raise ProfileError("The JSON didn't contain any recognizable VMess/VLESS/Trojan server entries.")
    return profiles
