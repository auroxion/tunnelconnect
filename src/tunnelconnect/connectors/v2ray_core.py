"""Connector for VMess/VLESS/Trojan profiles.

These are AEAD-based proxy protocols with their own framing, padding, and
(for VLESS) flow-control conventions on top of TLS/WebSocket/gRPC
transports. Reimplementing them from scratch would mean re-deriving and
maintaining a second, unaudited copy of a security protocol -- exactly the
kind of thing that should instead reuse the reference implementation. Every
mainstream V2Ray-family client (V2RayN, V2RayNG, NekoBox, the very apps
tunnelcodec's formats come from) does the same thing: they embed or shell
out to ``xray-core`` (or the older ``v2ray-core``) rather than
reimplementing the protocol.

This connector generates a minimal xray/v2ray JSON config from a
``ConnectionProfile``, runs the ``xray`` (preferred) or ``v2ray`` binary
against it, and exposes the SOCKS5 inbound it configures as the app's local
proxy port. If neither binary is on ``PATH``, it raises
``MissingRuntimeError`` with install guidance instead of silently failing.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import ipaddress
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

from tunnelconnect import doh_bootstrap, winproc
from tunnelconnect.connectors.base import BaseConnector, ConnectorStatus
from tunnelconnect.core_config import (
    outbound_tags,
    rule_problem,
    validate_config,
)
from tunnelconnect.dns_chain import _socks_connect as socks_connect
from tunnelconnect.exceptions import ConnectorError, MissingRuntimeError, PermanentConnectorError
from tunnelconnect import bundled
from tunnelconnect.profile import ConnectionKind, ConnectionProfile

#: The log levels xray and v2ray accept. A config's own choice is kept when it
#: names one of these, and only the paths are replaced.
_LOG_LEVELS = frozenset({"debug", "info", "warning", "error", "none"})

#: sing-box spells two of xray's levels differently.
_SINGBOX_LOG_LEVELS = {"debug": "debug", "info": "info", "warning": "warn",
                       "error": "error", "none": "fatal"}

#: The transports sing-box can carry, by the name the profile uses. ``None``
#: means the plain connection. A transport that is not here cannot be expressed
#: for sing-box at all, and the profile is refused by name rather than run with
#: the transport silently dropped - that would be a different connection from
#: the one the config describes.
_SINGBOX_TRANSPORTS = {"tcp": None, "raw": None, "ws": "ws", "grpc": "grpc",
                       "http": "http", "h2": "http", "httpupgrade": "httpupgrade"}

_STARTUP_GRACE_SECONDS = 1.5
_PREFLIGHT_TIMEOUT_SECONDS = 30.0
_PROCESS_STOP_TIMEOUT_SECONDS = 5.0


def _blackhole_tags(config: dict[str, Any]) -> set[str]:
    """Tags of outbounds that send traffic nowhere.

    A rule that blocks something (an ad list, a tracker) is part of these
    configs and leaks nothing, so it keeps working. The tag is not trusted for
    that: the outbound it names has to be a blackhole, whatever it is called.
    """
    tags: set[str] = set()
    for outbound in config.get("outbounds") or []:
        if not isinstance(outbound, dict):
            continue
        tag = outbound.get("tag")
        if isinstance(tag, str) and tag and outbound.get("protocol") == "blackhole":
            tags.add(tag)
    return tags


def _truthy(value: object) -> bool:
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _stream_settings(profile: ConnectionProfile) -> dict[str, Any]:
    outbound = _build_outbound(profile)
    stream = outbound.get("streamSettings")
    return stream if isinstance(stream, dict) else {}


def wants_no_verification(profile: ConnectionProfile) -> bool:
    """Whether the profile itself asks the core not to verify the certificate.

    Three places can carry it, because three formats do: the generated
    ``tlsSettings``, a share link's query string, and the vmess block of an
    imported config. Any of them is the config's own request.
    """
    tls = _stream_settings(profile).get("tlsSettings")
    if isinstance(tls, dict) and _truthy(tls.get("allowInsecure", False)):
        return True
    extra = profile.extra if isinstance(profile.extra, dict) else {}
    for source in (extra.get("share_query"), extra.get("vmess")):
        if isinstance(source, dict) and _truthy(source.get("allowInsecure", False)):
            return True
    return False


#: The handshake gets its own budget. A connect timeout is about reaching the
#: proxy's listener; a handshake is about reaching the server, and on mobile data
#: where this app is used one round trip can be 2-3 seconds, so a TLS 1.2
#: handshake alone can take longer than a connect timeout allows.
_PROBE_HANDSHAKE_SECONDS = 12.0

#: What a server that accepted none of the offered protocols is asked for on a
#: second try, before the refusal is believed.
_WIDENED_ALPN = ("h2", "http/1.1")

#: Transports carried over h2, so the handshake has to offer it.
_H2_TRANSPORTS = frozenset({"h2", "http", "grpc"})


@dataclasses.dataclass(frozen=True)
class _TlsLayer:
    """The TLS a config asks for, read from the block its core is handed."""

    name: str
    alpn: tuple[str, ...]
    verify: bool
    #: The certificate the config pins (base64 SHA-256), when it pins one. A
    #: decoy name cannot be checked against the certificate - that is the point
    #: of a decoy - so the pin is what the core checks instead.
    pin: str = ""
    #: The name the config says its certificate is for, when it names one. The
    #: handshake still carries ``name``; this is only what the certificate is
    #: checked against.
    verify_name: str = ""
    #: Whether the config named its own ALPN or the transport defaulted it. The
    #: core sends what the config wrote, so a defaulted list is ours to widen and
    #: a written one is not.
    alpn_from_config: bool = False
    reality: bool = False
    #: The config's own uTLS fingerprint, or "" when it names none. The core
    #: presents it; Python's OpenSSL ClientHello does not, so a server or
    #: middlebox that only completes for a known fingerprint would refuse this
    #: probe and accept the core.
    fingerprint: str = ""

    @property
    def own_handshake(self) -> bool:
        """Whether the core presents something this probe cannot."""
        return self.reality or bool(self.fingerprint)

    def described(self) -> str:
        if self.reality:
            return "reality's handshake"
        if self.fingerprint:
            return f"the {self.fingerprint} uTLS fingerprint"
        return "TLS"


def _tls_layer(profile: ConnectionProfile) -> _TlsLayer | None:
    """The TLS this config asks for, or None when it asks for none.

    Read from the same stream block the core is handed, so the probe asks for
    exactly the handshake the config claims: its server name, its ALPN, and the
    certificate check it asked for. Reality and a uTLS fingerprint are recorded
    rather than reproduced: this probe cannot present either, and a refusal of
    something the core would not have sent is not evidence about the config.

    An ALPN the config wrote is kept as written: the core sends that list and
    nothing else, so a probe that widened it would pass a config the core fails.
    A list defaulted from the transport is ours, and is widened when a server
    accepts nothing in it.
    """
    try:
        stream = _build_stream_settings(profile)
        no_verification = wants_no_verification(profile)
    except Exception:  # a probe must not fail a connect over its own reading
        stream = {}
        no_verification = False
    security = str(stream.get("security") or "").strip().lower()
    if not security:
        security = "tls" if profile.tls else "none"
    tls_settings = stream.get("tlsSettings") if isinstance(stream.get("tlsSettings"), dict) else {}
    reality_settings = (
        stream.get("realitySettings") if isinstance(stream.get("realitySettings"), dict) else {}
    )
    if security not in {"tls", "xtls", "reality"} and not tls_settings and not reality_settings:
        return None
    name = str(
        tls_settings.get("serverName")
        or reality_settings.get("serverName")
        or profile.sni
        or profile.connect_host
        or ""
    ).strip()
    alpn = [str(item) for item in (tls_settings.get("alpn") or []) if str(item).strip()]
    named_alpn = bool(alpn)
    network = str(stream.get("network") or profile.network or "tcp").strip().lower()
    if not alpn and network in _H2_TRANSPORTS:
        alpn = ["h2"]
    reality = security == "reality"
    fingerprint = str(tls_settings.get("fingerprint") or reality_settings.get("fingerprint") or "")
    pin = str(tls_settings.get("pinnedPeerCertSha256") or "").strip()
    verify_name = str(tls_settings.get("verifyPeerCertByName") or "").strip()
    return _TlsLayer(
        name=name,
        alpn=tuple(alpn),
        verify=not reality and not no_verification and not pin,
        alpn_from_config=named_alpn,
        pin=pin,
        verify_name=verify_name,
        reality=reality,
        fingerprint=fingerprint,
    )


def _probe_context() -> ssl.SSLContext:
    """The context the probe would verify certificates with.

    A frozen build can carry CA paths that do not exist on the user's machine, so
    the context can load nothing at all - and then every certificate fails while
    the core, which carries its own store, connects fine. The store is therefore
    checked rather than assumed, and no certificates loaded means the handshake
    is completed without a certificate check instead of refused.
    """
    return ssl.create_default_context()


def _handshake(connection: socket.socket, layer: _TlsLayer, timeout: float) -> tuple[str, str]:
    """Complete, over the core's own socket, the handshake the core would do.

    Returns the protocol version and how the certificate was treated, for the
    log. Anything the handshake raises is left to the caller to judge, because
    not every refusal is evidence about the config.
    """
    context = _probe_context()
    has_store = bool(context.get_ca_certs())
    checked = layer.verify and has_store
    if not checked or layer.verify_name:
        # A config that names the certificate's own name is checked against that
        # name below, not against the decoy the handshake carries.
        context.check_hostname = False
    if not checked:
        context.verify_mode = ssl.CERT_NONE
    if layer.alpn:
        try:
            context.set_alpn_protocols(list(layer.alpn))
        except NotImplementedError:  # an OpenSSL too old to offer ALPN; the handshake still runs
            pass
    connection.settimeout(timeout)
    with context.wrap_socket(connection, server_hostname=layer.name or None) as tls:
        version = tls.version() or "TLS"
        if layer.pin:
            presented = tls.getpeercert(binary_form=True) or b""
            digest = base64.b64encode(hashlib.sha256(presented).digest()).decode("ascii")
            if digest != layer.pin:
                raise PinMismatch(
                    f"the certificate the server presented is sha256 {digest}, not the "
                    f"{layer.pin} this profile pins"
                )
        elif layer.verify_name and checked:
            covered = _certificate_names(tls.getpeercert() or {})
            if not _name_covered(layer.verify_name, covered):
                raise PinMismatch(
                    f"this profile says its certificate is for {layer.verify_name}, and the "
                    f"certificate presented covers {', '.join(covered) or 'no names'}"
                )
    if layer.pin:
        certificate = "certificate pinned by sha256, as the config asks"
    elif layer.verify_name and checked:
        certificate = f"certificate checked against {layer.verify_name}, as the config asks"
    elif checked:
        certificate = "certificate checked"
    elif layer.reality:
        certificate = "reality, proved by completion"
    elif layer.verify:
        certificate = "certificate not checked: no CA certificates are loaded here"
    else:
        certificate = "certificate not checked, as the config asks"
    return version, certificate


class PinMismatch(Exception):
    """The certificate is not the one the config pinned or named."""


def _certificate_names(certificate: dict) -> list[str]:
    names = [str(value) for kind, value in certificate.get("subjectAltName", ()) if kind in {"DNS", "IP Address"}]
    if not names:
        for part in certificate.get("subject", ()):
            for key, value in part:
                if key == "commonName":
                    names.append(str(value))
    return names


def _names_in_der(der: bytes) -> list[str]:
    """The names a certificate covers, read from its bytes.

    ``getpeercert()`` returns an empty dict when the connection was not asked to
    verify anything, which is exactly the case here: the refusal has to name the
    certificate it saw, so it is parsed from the DER instead. Without
    ``cryptography`` the answer is empty and the message says it covers no
    names, which is why this is not the only place names come from.
    """
    try:
        from cryptography import x509
    except ImportError:  # pragma: no cover - cryptography is a hard dependency
        return []
    try:
        certificate = x509.load_der_x509_certificate(der)
    except Exception:  # noqa: BLE001 - a certificate we cannot parse is not a crash
        return []
    names: list[str] = []
    try:
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        san = None
    if san is not None:
        names += [str(value) for value in san.get_values_for_type(x509.DNSName)]
        names += [str(value) for value in san.get_values_for_type(x509.IPAddress)]
    if not names:
        names += [
            str(attribute.value)
            for attribute in certificate.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        ]
    return names


def _name_covered(name: str, covered: list[str]) -> bool:
    """Whether one of the certificate's names covers ``name``, wildcards included."""
    name = name.strip().lower().rstrip(".")
    for entry in covered:
        entry = entry.strip().lower().rstrip(".")
        if entry == name:
            return True
        if entry.startswith("*.") and name.count(".") == entry.count("."):
            if name.split(".", 1)[1] == entry[2:]:
                return True
    return False


def _is_no_protocol(exc: BaseException) -> bool:
    """The server answered the handshake by refusing every protocol offered."""
    text = str(exc).lower()
    return "no_application_protocol" in text or "no application protocol" in text


def _is_timeout(exc: BaseException) -> bool:
    return isinstance(exc, TimeoutError) or "timed out" in str(exc).lower()


def _is_answer(exc: BaseException) -> bool:
    """Whether the server said no in a way that will not change on a retry.

    A TLS alert is the server's own verdict on this handshake - the name, the
    protocol version, the ciphers - so asking again only repeats it. A stream
    that ended or was reset says nothing about the config, and is retried.
    """
    if isinstance(exc, ssl.SSLCertVerificationError):
        return True
    if isinstance(exc, (ssl.SSLEOFError, ConnectionError)):
        return False
    text = str(exc).lower()
    if "timed out" in text or "reset" in text or "eof" in text:
        return False
    return isinstance(exc, ssl.SSLError) or "alert" in text


#: xray's own words, quoted rather than paraphrased: it is the reason a profile
#: that asks for this cannot run on the core the app used to hand it to.
_XRAY_REFUSES_ALLOW_INSECURE = (
    'The feature "allowInsecure" has been removed and migrated to '
    '"pinnedPeerCertSha256"(pcs) and "verifyPeerCertByName"(vcn)'
)

#: And its words for the transport it no longer has. A config using it cannot
#: start on xray at all, whatever its TLS settings say.
_XRAY_HAS_NO_H2 = (
    "The feature HTTP transport (without header padding, etc.) has been removed "
    "and migrated to XHTTP stream-one H2 & H3"
)

#: The transports xray 26 cannot carry and sing-box can. Not a preference: on
#: xray the config does not start.
_XRAY_LOST_TRANSPORTS = frozenset({"http", "h2"})

#: Nothing this app ships can run these: xray removed them and sing-box has no
#: such transport.
_NO_CORE_TRANSPORTS = frozenset({"quic"})


def _network(profile: ConnectionProfile) -> str:
    return str(_stream_settings(profile).get("network") or "tcp").lower()


def _xray_lost_the_transport(profile: ConnectionProfile) -> bool:
    """Whether this profile's transport is one xray 26 removed."""
    return _network(profile) in _XRAY_LOST_TRANSPORTS


def _singbox_reason(profile: ConnectionProfile) -> str | None:
    """Why this profile needs sing-box: the config's own request, or its transport.

    The flag comes first because it is the config's own choice about trust; the
    transport comes second because it is a fact about the core, not a request.
    """
    if wants_no_verification(profile):
        return "verification"
    if _xray_lost_the_transport(profile):
        return "transport"
    return None


def _find_binary(profile: ConnectionProfile | None = None) -> tuple[str, list[str], list[str]]:
    """Return (binary_path, run_args, test_args) for the core this profile needs.

    The choice is per profile, never per session: a config that asks to skip
    certificate checks runs on the core that honours that, and every other
    config keeps the core it had. Deciding it once for the whole session would
    change which core an unrelated config runs on.
    """
    if profile is not None:
        network = _network(profile)
        if network in _NO_CORE_TRANSPORTS:
            raise PermanentConnectorError(
                f"this config uses the {network!r} transport, which xray 26 removed and "
                "sing-box does not have, so no core this app ships can run this profile."
            )
        reason = _singbox_reason(profile)
        if reason is not None:
            # The shape is checked here, before anything is dialled, so a config
            # the core cannot carry is refused with its transport named instead
            # of failing later as a timeout.
            _singbox_outbound(profile)
            singbox = bundled.core_binary("sing-box")
            if singbox:
                return str(singbox), ["run", "-c"], ["check", "-c"]
            if reason == "transport":
                raise PermanentConnectorError(
                    f"this config uses the {network!r} transport, which xray 26 no longer has: "
                    f"{_XRAY_HAS_NO_H2}. sing-box carries it and is not installed next to the "
                    "app, so this profile cannot start as it asks; installing sing-box-core "
                    "(or a release that ships it) runs this config unchanged."
                )
            raise PermanentConnectorError(
                "this config asks to skip certificate checks (allowInsecure), and xray refuses "
                f'that setting: {_XRAY_REFUSES_ALLOW_INSECURE}. sing-box honours it and is not '
                "installed next to the app, so this profile cannot connect the way it asks; "
                "installing sing-box-core (or a release that ships it) runs this config unchanged."
            )
    xray = bundled.core_binary("xray")
    if xray:
        return str(xray), ["run", "-c"], ["run", "-test", "-c"]
    v2ray = None if bundled.frozen() else bundled.core_binary("v2ray")
    if v2ray:
        return str(v2ray), ["-config"], ["-test", "-config"]
    raise MissingRuntimeError(
        "No V2Ray-family core (xray or v2ray) was found on PATH; VMess/VLESS/Trojan "
        "profiles need one of these installed to actually speak the protocol.",
        binary_names=("xray", "v2ray"),
        install_hint=bundled.missing_core_detail(
            "xray",
            "Install xray-core (https://github.com/XTLS/Xray-core/releases) and ensure the 'xray' "
            "binary is on your PATH, then try connecting again.",
        ),
    )


def _build_outbound(profile: ConnectionProfile) -> dict[str, Any]:
    if profile.outbound:
        return json.loads(json.dumps(profile.outbound))
    query = profile.extra.get("share_query", {}) if isinstance(profile.extra, dict) else {}
    if profile.kind is ConnectionKind.VMESS:
        vmess = profile.extra.get("vmess", {}) if isinstance(profile.extra, dict) else {}
        user: dict[str, Any] = {
            "id": profile.uuid,
            "alterId": profile.alter_id,
            "security": profile.security or "auto",
        }
        if isinstance(vmess, dict):
            for key in ("level", "email", "security", "alterId"):
                if key in vmess:
                    user[key] = vmess[key]
        return {
            "protocol": "vmess",
            "settings": {
                "vnext": [
                    {
                        "address": profile.connect_host,
                        "port": profile.connect_port,
                        "users": [user],
                    }
                ]
            },
        }
    if profile.kind is ConnectionKind.VLESS:
        user = {"id": profile.uuid, "encryption": profile.security or "none"}
        if query.get("flow"):
            user["flow"] = query["flow"]
        if query.get("level"):
            user["level"] = int(query["level"])
        return {
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": profile.connect_host,
                        "port": profile.connect_port,
                        "users": [user],
                    }
                ]
            },
        }
    return {  # TROJAN
        "protocol": "trojan",
        "settings": {
            "servers": [
                {
                    "address": profile.connect_host,
                    "port": profile.connect_port,
                    "password": profile.password_trojan,
                }
            ]
        },
    }


#: The transports this app knows how to translate. Anything else is refused by
#: name: running a config's unknown transport as the default one would connect
#: differently from what the config describes and say nothing about it.
_TRANSLATED_TRANSPORTS = frozenset(
    {
        "tcp", "raw", "ws", "grpc", "http", "h2", "httpupgrade", "xhttp", "kcp", "quic",
        # The names the same two transports had before they were renamed: a
        # config written then still carries them, and the pinned core accepts
        # both spellings. Refusing them would take away a config that connects.
        "splithttp", "mkcp",
    }
)


def _build_stream_settings(profile: ConnectionProfile) -> dict[str, Any]:
    stream = json.loads(json.dumps(profile.outbound.get("streamSettings", {}))) if profile.outbound else {}
    stream.setdefault("network", profile.network or "tcp")
    network = str(stream.get("network") or "tcp").strip().lower()
    if network not in _TRANSLATED_TRANSPORTS:
        raise PermanentConnectorError(
            f"this config asks for the {network!r} transport, which this app does not translate. "
            "It is not run as a different transport, because that would connect to something other "
            "than what the config describes."
        )
    query = profile.extra.get("share_query", {}) if isinstance(profile.extra, dict) else {}
    vmess = profile.extra.get("vmess", {}) if isinstance(profile.extra, dict) else {}
    if isinstance(vmess, dict):
        if vmess.get("alpn"):
            query = {**query, "alpn": vmess["alpn"]}
        if vmess.get("fp"):
            query = {**query, "fp": vmess["fp"]}
        if "allowInsecure" in vmess:
            query = {**query, "allowInsecure": vmess["allowInsecure"]}

    if profile.tls or query.get("security") in {"tls", "reality"}:
        security = "reality" if query.get("security") == "reality" else stream.get("security", "tls")
        stream["security"] = security
        tls_settings = dict(stream.get("tlsSettings", {}))
        tls_settings.setdefault("serverName", profile.sni or profile.connect_host)
        tls_settings.setdefault(
            "allowInsecure", str(query.get("allowInsecure", "false")).lower() in {"1", "true", "yes", "on"}
        )
        if query.get("fp"):
            tls_settings.setdefault("fingerprint", query["fp"])
        if query.get("alpn"):
            tls_settings.setdefault("alpn", str(query["alpn"]).split(","))
        # A config that already decided how to trust its server keeps that
        # decision: the certificate it pins, or the name its certificate is for.
        # Pinning for a decoy-name profile is an idea taken from SNI-Tunnel by
        # Belal H Helmy (github.com/belalhushelmy2-cmyk/SNI-Tunnel); this is our
        # implementation of it.
        # Both are xray's own keys at the pinned tag, and dropping them turned a
        # config that knew what to trust into one that failed its certificate.
        for key, query_key in (("pinnedPeerCertSha256", "pcs"), ("verifyPeerCertByName", "vcn")):
            if tls_settings.get(key):
                continue
            value = query.get(query_key) or (vmess.get(query_key) if isinstance(vmess, dict) else "")
            if value:
                tls_settings[key] = str(value)
        stream["tlsSettings"] = tls_settings
        if security == "reality":
            reality = dict(stream.get("realitySettings", {}))
            for key, query_key in (("publicKey", "pbk"), ("shortId", "sid"), ("spiderX", "spx"), ("fingerprint", "fp")):
                if query.get(query_key):
                    reality.setdefault(key, query[query_key])
            reality.setdefault("serverName", profile.sni or profile.connect_host)
            stream["realitySettings"] = reality

    network = stream["network"]
    if network == "ws":
        ws = dict(stream.get("wsSettings", {}))
        ws.setdefault("path", profile.path or "/")
        if profile.host_header and not ws.get("host"):
            # xray's new spelling: host lives at the top level of wsSettings,
            # not inside headers (deprecated there, removal pending).
            ws["host"] = profile.host_header
        # A Host header is dropped only when it says the same thing as the
        # top-level host; a config that carries both, with different values, is
        # asking for the header it wrote and it stays.
        top_host = str(ws.get("host") or "")
        headers = {
            k: v
            for k, v in dict(ws.get("headers", {})).items()
            if not (str(k).lower() == "host" and str(v) == top_host)
        }
        if headers:
            ws["headers"] = headers
        else:
            ws.pop("headers", None)
        stream["wsSettings"] = ws
    elif network == "grpc":
        grpc = dict(stream.get("grpcSettings", {}))
        grpc.setdefault("serviceName", profile.path or "")
        stream["grpcSettings"] = grpc
    elif network in {"kcp", "quic", "http"} and profile.extra.get("transportSettings"):
        stream[f"{network}Settings"] = json.loads(json.dumps(profile.extra["transportSettings"]))
    source_entry = profile.extra.get("source_entry") if isinstance(profile.extra, dict) else None
    if isinstance(source_entry, dict):
        for key in ("mux", "sockopt", "packetEncoding", "headers", "realitySettings", "tlsSettings"):
            if key in source_entry and key not in stream:
                stream[key] = json.loads(json.dumps(source_entry[key]))

    return stream


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return False
    return True


def _migrate_ws_host_headers(config: dict[str, Any]) -> None:
    """Move ws ``headers.Host`` to wsSettings' top-level ``host`` everywhere.

    xray-core deprecated ``wsSettings.headers.Host`` (its startup logs warn
    it "will be removed soon") in favor of the top-level ``host`` field,
    which every xray-core 1.x and v2ray-core >= 4.28 (2020+) release already
    supports, so a one-way move is safe for both new and old cores. Runs
    over the fully assembled config so preserved/embedded outbounds are
    migrated too, and never clobbers an explicit top-level host.
    """
    for outbound in config.get("outbounds", []):
        if not isinstance(outbound, dict):
            continue
        stream = outbound.get("streamSettings")
        if not isinstance(stream, dict):
            continue
        ws = stream.get("wsSettings")
        if not isinstance(ws, dict):
            continue
        headers = ws.get("headers")
        if not isinstance(headers, dict):
            continue
        host_value = ""
        host_keys = [k for k in headers if str(k).lower() == "host"]
        for key in host_keys:
            host_value = host_value or str(headers[key])
        if not host_value:
            continue
        if not ws.get("host"):
            ws["host"] = host_value
        # The header is only removed when it now says what the top-level field
        # says. A config with host: "a" and headers.Host: "b" meant both, and
        # the second one used to disappear here.
        if str(ws.get("host")) == host_value:
            for key in host_keys:
                headers.pop(key, None)
        if headers:
            ws["headers"] = headers
        else:
            ws.pop("headers", None)


def _normalize_mux_settings_for_core(config: dict[str, Any]) -> None:
    """Coerce non-bool ``mux.enabled`` values (Dark Tunnel-style template
    placeholders like "$MUX_ENABLED") to a safe default; xray-core rejects
    the config outright otherwise."""
    for outbound in config.get("outbounds", []):
        if isinstance(outbound, dict):
            mux = outbound.get("mux")
            if isinstance(mux, dict) and not isinstance(mux.get("enabled"), bool):
                mux["enabled"] = False


def _normalize_vless_users_for_core(config: dict[str, Any]) -> None:
    """Give every VLESS user an explicit ``encryption``.

    xray 26 refuses the whole config with "please add/set encryption:none for
    every user" when the field is missing, which a profile's own config can
    easily be. VLESS has no other encryption value in practice.
    """
    for outbound in config.get("outbounds", []):
        if not isinstance(outbound, dict) or outbound.get("protocol") != "vless":
            continue
        settings = outbound.get("settings")
        if not isinstance(settings, dict):
            continue
        for server in settings.get("vnext") or []:
            if not isinstance(server, dict):
                continue
            for user in server.get("users") or []:
                if isinstance(user, dict) and not str(user.get("encryption") or "").strip():
                    user["encryption"] = "none"


def _normalize_tls_settings_for_core(config: dict[str, Any], notes: list[str] | None = None) -> None:
    """Make preserved tlsSettings acceptable to current xray-core builds.

    Recent xray releases removed ``allowInsecure`` outright -- its presence
    now fails config load instead of just skipping verification -- so the key
    is stripped wherever it appears, and the caller is told so: a config that
    asked for no verification will now fail on a certificate, and the log has
    to be what explains that rather than the certificate.

    A serverName the config pinned is left exactly as it is, IP literal
    included. The WebSocket Host domain is only used for a config that pins no
    name at all.
    """
    for outbound in config.get("outbounds", []):
        if not isinstance(outbound, dict):
            continue
        stream = outbound.get("streamSettings")
        if not isinstance(stream, dict):
            continue
        tls = stream.get("tlsSettings")
        if not isinstance(tls, dict):
            continue
        # Only a config that actually asked for no verification gets the note:
        # the builder fills allowInsecure in as false for everything else, and
        # a line saying "verification is on" for every config is noise.
        insecure = str(tls.get("allowInsecure", "")).strip().lower() in {"1", "true", "yes", "on"}
        if "allowInsecure" in tls:
            tls.pop("allowInsecure", None)
            where = str(tls.get("serverName") or "the server")
            if insecure and notes is not None:
                # In his terms, because the next thing he sees is a certificate
                # failure and this line is what tells him it is not the network.
                notes.append(
                    f"the config asked for no certificate verification ({where}); this core will not load a "
                    "config that turns verification off, so verification is on"
                )
        # A name the config pinned is the name it gets, IP literal or not: the
        # author of a config that asks for an IP has usually done so because the
        # front serves a certificate for that IP, and substituting the ws Host
        # domain here changed which certificate the session was expected to
        # present. The ws host is a fallback for a serverName that is missing,
        # which is what xray itself would have used.
        server_name = str(tls.get("serverName", "")).strip()
        if not server_name:
            host_domain = ""
            ws = stream.get("wsSettings")
            if isinstance(ws, dict):
                host_domain = str(ws.get("host") or "")
                if not host_domain and isinstance(ws.get("headers"), dict):
                    host_domain = str(ws["headers"].get("Host", ""))
            if host_domain and not _is_ip_literal(host_domain):
                tls["serverName"] = host_domain


def build_core_config(profile: ConnectionProfile, *, local_port: int,
                      notes: list[str] | None = None) -> dict[str, Any]:
    """Build a minimal xray/v2ray-core JSON config for ``profile``.

    Exposed as a standalone function so it can be unit-tested without
    spawning a real subprocess. ``notes`` collects what had to be changed or
    dropped, so the connector can put it in the log instead of swallowing it.
    """
    notes = notes if notes is not None else []
    config = json.loads(json.dumps(profile.core_config)) if profile.core_config else {}
    # The log block is ours, not the profile's. A config that carries
    # "log": {"access": "/some/path"} would otherwise have the core append to
    # a file of its choosing, which is a filesystem write an imported file does
    # not get to ask for.
    inherited_log = config.get("log")
    if isinstance(inherited_log, dict) and (inherited_log.get("access") or inherited_log.get("error")):
        notes.append(
            "replaced the profile's log block: a config does not choose where the core writes"
        )
    # The paths are ours to remove; the level is the config's to choose. A
    # profile asking for "info" or "debug" was getting "warning", which is the
    # same failure as dropping the paths with better manners.
    level = "warning"
    if isinstance(inherited_log, dict):
        chosen = str(inherited_log.get("loglevel") or "").strip().lower()
        if chosen in _LOG_LEVELS:
            level = chosen
    config["log"] = {"loglevel": level}
    # The listen address and port are ours: a config does not decide where our
    # proxy listens. Everything else about the inbound is the config's, when it
    # has an inbound to speak of - a profile built from a share link has none,
    # and the defaults below are what a client would use anyway.
    inherited_inbounds = config.get("inbounds")
    udp = True
    sniffing: dict[str, Any] = {"enabled": True, "destOverride": ["http", "tls"]}
    source_inbound = (
        next((item for item in inherited_inbounds if isinstance(item, dict)), None)
        if isinstance(inherited_inbounds, list)
        else None
    )
    if source_inbound is not None:
        source_settings = source_inbound.get("settings")
        if isinstance(source_settings, dict) and "udp" in source_settings:
            udp = bool(source_settings["udp"])
        if isinstance(source_inbound.get("sniffing"), dict):
            sniffing = json.loads(json.dumps(source_inbound["sniffing"]))
    # auth stays ours: our clients send no credentials, so a config that asked
    # for an authenticated inbound would simply refuse every one of them.
    config["inbounds"] = [
        {
            "listen": "127.0.0.1",
            "port": local_port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": udp},
            "sniffing": sniffing,
        }
    ]
    preserved_outbounds = config.get("outbounds")
    if not isinstance(preserved_outbounds, list) or not preserved_outbounds:
        config["outbounds"] = [{**_build_outbound(profile), "streamSettings": _build_stream_settings(profile)}]
    else:
        #: Only invented when the config's own outbound carries no tag. Renaming
        #: an outbound that has one used to be harmless-looking, because the
        #: rules that named it were rewritten; anything else that names tags -
        #: an xray balancer's selector, for one - silently lost its target.
        invented_tag = "tunnelconnect-selected"
        selected_index = next(
            (index for index, outbound in enumerate(preserved_outbounds) if outbound == profile.outbound),
            None,
        )
        if selected_index is not None and isinstance(preserved_outbounds[selected_index], dict):
            selected = dict(preserved_outbounds[selected_index])
            original_tag = selected.get("tag") if isinstance(selected.get("tag"), str) else None
            selected_tag = original_tag or invented_tag
            selected["tag"] = selected_tag
            selected["streamSettings"] = _build_stream_settings(profile)
            config["outbounds"] = [selected] + [
                outbound for index, outbound in enumerate(preserved_outbounds) if index != selected_index
            ]
            route = config.get("routing")
            if not isinstance(route, dict):
                route = {}
                config["routing"] = route
            route.setdefault("domainStrategy", "AsIs")
            config["outbounds"][0]["tag"] = selected_tag
            # The selected outbound is first in the list, and the core's default
            # route is the first outbound, so everything the profile's own rules
            # do not match already goes through the tunnel. An extra catch-all
            # rule was emitted here before, with an outboundTag and no matcher,
            # which made the core reject the whole config.
            #
            # A rule from the profile is kept only when it sends traffic to the
            # tunnel or to a blackhole. A rule pointing at any other outbound
            # (a "direct"/freedom one, a second proxy) would let an imported
            # config route around the tunnel while the window says every
            # application goes through it, so it is dropped and named in the
            # log. A blackhole sends nothing anywhere, so blocking rules, which
            # are a normal part of these configs, keep working.
            inherited = route.get("rules")
            tags = outbound_tags(config)
            allowed_tags = {selected_tag} | _blackhole_tags(config)
            kept: list[dict] = []
            for index, rule in enumerate(inherited if isinstance(inherited, list) else []):
                if isinstance(rule, dict) and original_tag and rule.get("outboundTag") == original_tag:
                    # The selected outbound was renamed on the way in, so a rule
                    # that named it still means the tunnel. Keep it and point it
                    # at the name the outbound has now.
                    rule = {**rule, "outboundTag": selected_tag}
                problem = rule_problem(rule, tags=tags)
                if problem:
                    notes.append(f"dropped routing rule {index} from the profile: {problem}")
                    continue
                tag = rule.get("outboundTag")
                if tag not in allowed_tags:
                    notes.append(
                        f"dropped routing rule {index} from the profile: it sends traffic to "
                        f"{tag!r} instead of the tunnel"
                    )
                    continue
                kept.append(rule)
            if kept:
                route["rules"] = kept
            else:
                route.pop("rules", None)
            config["routing"] = route
        elif selected_index is None and profile.outbound:
            notes.append("the profile's own outbound list does not contain its selected outbound; "
                         "using the profile's routing unchanged")
    _migrate_ws_host_headers(config)
    _normalize_mux_settings_for_core(config)
    _normalize_tls_settings_for_core(config, notes)
    _normalize_vless_users_for_core(config)
    return config


def pin_endpoint_on_windows(
    config: dict[str, Any], profile: ConnectionProfile, address: str
) -> list[str]:
    """Windows only: dial the endpoint by the address it resolved to at connect.

    On Linux the app's own resolver answers the endpoint's name from a pin for
    the whole session, so the core resolving it never asks the tunnel. Windows
    has no such resolver: once the device is routed, the system resolver is the
    adapter's DNS, which is the tunnel, which needs the server's address to
    exist. That is a loop that fails on the first connect, not a rotation.

    So the address is written into the outbound on Windows alone, and nothing
    else about the connection changes: tlsSettings.serverName and the WebSocket
    Host still carry the name the config gave, so certificate verification and
    the front's routing still see the name. Linux and macOS never reach this,
    and a config that already names an address is left alone.
    """
    notes: list[str] = []
    if sys.platform != "win32" or not address:
        return notes
    host = (profile.connect_host or "").strip()
    if not host or _is_ip_literal(host):
        return notes
    pinned = False
    for outbound in config.get("outbounds") or []:
        settings = outbound.get("settings") if isinstance(outbound, dict) else None
        if not isinstance(settings, dict):
            continue
        for key in ("vnext", "servers"):
            for server in settings.get(key) or []:
                if isinstance(server, dict) and str(server.get("address", "")).strip().lower() == host.lower():
                    server["address"] = address
                    pinned = True
    if pinned:
        notes.append(
            f"dialling {host} at {address} on Windows, because the routed device cannot resolve "
            "the endpoint's own name; the certificate and the Host header still say " + host
        )
    return notes


def _singbox_outbound(profile: ConnectionProfile) -> dict[str, Any]:
    """One sing-box outbound for this profile, or a refusal naming the shape."""
    stream = _stream_settings(profile)
    outbound = _build_outbound(profile)
    network = str(stream.get("network") or "tcp").lower()
    if network in _NO_CORE_TRANSPORTS:
        raise PermanentConnectorError(
            f"this config uses the {network!r} transport, which xray 26 removed and sing-box "
            "does not have, so no core this app ships can run this profile."
        )
    if network not in _SINGBOX_TRANSPORTS:
        raise PermanentConnectorError(
            f"this config asks to skip certificate checks and uses the {network!r} transport, "
            "which sing-box cannot carry; xray can carry that transport but refuses the "
            "certificate setting, so this profile cannot connect as it asks on either core."
        )
    protocol = {ConnectionKind.VMESS: "vmess", ConnectionKind.VLESS: "vless",
                ConnectionKind.TROJAN: "trojan"}.get(profile.kind)
    if protocol is None:
        raise PermanentConnectorError(
            f"this config asks to skip certificate checks and is a {profile.kind.value} profile, "
            "which sing-box does not speak here."
        )
    settings = outbound.get("settings") if isinstance(outbound.get("settings"), dict) else {}
    result: dict[str, Any] = {
        "type": protocol,
        "tag": "tunnel",
        "server": profile.connect_host,
        "server_port": int(profile.connect_port or 443),
    }
    if protocol == "trojan":
        servers = settings.get("servers") if isinstance(settings.get("servers"), list) else [{}]
        result["password"] = str((servers[0] or {}).get("password") or "")
    else:
        vnext = settings.get("vnext") if isinstance(settings.get("vnext"), list) else [{}]
        users = (vnext[0] or {}).get("users") if isinstance((vnext[0] or {}).get("users"), list) else [{}]
        user = users[0] or {}
        result["uuid"] = str(user.get("id") or profile.uuid or "")
        if protocol == "vless":
            flow = str(user.get("flow") or "").strip()
            if flow:
                result["flow"] = flow
        else:
            # xray's default "auto" means it offers aes-128-gcm, and that is what
            # a server expects to see; sing-box's own "auto" is not that value on
            # the wire, so it is spelled out here instead of passed through.
            security = str(user.get("security") or "auto").strip().lower()
            if security in {"", "auto", "none"}:
                security = "aes-128-gcm"
            if security not in {"aes-128-gcm", "chacha20-poly1305"}:
                raise PermanentConnectorError(
                    f"this config asks to skip certificate checks and encrypts vmess with "
                    f"{security!r}, which sing-box does not offer."
                )
            result["security"] = security

    security = str(stream.get("security") or "none").lower()
    tls_settings = stream.get("tlsSettings") if isinstance(stream.get("tlsSettings"), dict) else {}
    reality_settings = stream.get("realitySettings") if isinstance(stream.get("realitySettings"), dict) else {}
    if security in {"tls", "xtls", "reality"} or tls_settings:
        tls: dict[str, Any] = {
            "enabled": True,
            "server_name": str(tls_settings.get("serverName") or profile.connect_host or ""),
            # The profile's own request, carried across unchanged - and absent
            # when it made none, so a config routed here for its transport still
            # verifies the certificate it asked to verify.
            "insecure": wants_no_verification(profile),
        }
        alpn = tls_settings.get("alpn")
        if isinstance(alpn, list) and alpn:
            tls["alpn"] = [str(item) for item in alpn]
        fingerprint = str(tls_settings.get("fingerprint") or reality_settings.get("fingerprint") or "")
        if security == "reality":
            public_key = str(reality_settings.get("publicKey") or "")
            if not public_key:
                raise PermanentConnectorError(
                    "this config asks to skip certificate checks over reality but carries no "
                    "public key, so neither core can complete the handshake it describes."
                )
            # reality is a uTLS handshake by definition; sing-box refuses the
            # outbound without one, and the config's own fingerprint is used
            # when it names one.
            tls["utls"] = {"enabled": True, "fingerprint": fingerprint or "chrome"}
            tls["reality"] = {"enabled": True, "public_key": public_key}
            short_id = str(reality_settings.get("shortId") or "")
            if short_id:
                tls["reality"]["short_id"] = short_id
        elif fingerprint:
            tls["utls"] = {"enabled": True, "fingerprint": fingerprint}
        result["tls"] = tls

    transport_type = _SINGBOX_TRANSPORTS[network]
    if transport_type:
        path = str((stream.get(f"{network}Settings") or {}).get("path") or "") if isinstance(
            stream.get(f"{network}Settings"), dict) else ""
        if network == "ws":
            ws = stream.get("wsSettings") if isinstance(stream.get("wsSettings"), dict) else {}
            transport: dict[str, Any] = {"type": "ws", "path": str(ws.get("path") or "/")}
            host = ws.get("host") or ((ws.get("headers") or {}).get("Host") if isinstance(
                ws.get("headers"), dict) else "") or profile.host_header
            if host:
                transport["headers"] = {"Host": str(host)}
        elif network == "grpc":
            grpc = stream.get("grpcSettings") if isinstance(stream.get("grpcSettings"), dict) else {}
            transport = {"type": "grpc"}
            if grpc.get("serviceName"):
                transport["service_name"] = str(grpc["serviceName"])
            if grpc.get("multiMode"):
                transport["multi_mode"] = True
        elif network in {"http", "h2"}:
            http_settings = stream.get("httpSettings") if isinstance(stream.get("httpSettings"), dict) else {}
            transport = {"type": "http", "path": str(http_settings.get("path") or "/")}
            hosts = http_settings.get("host")
            if isinstance(hosts, list) and hosts:
                transport["host"] = [str(item) for item in hosts]
            elif profile.host_header:
                transport["host"] = [str(profile.host_header)]
        else:
            upgrade = stream.get("httpupgradeSettings") if isinstance(
                stream.get("httpupgradeSettings"), dict) else {}
            transport = {"type": "httpupgrade", "path": str(upgrade.get("path") or "/")}
            if upgrade.get("host") or profile.host_header:
                transport["host"] = str(upgrade.get("host") or profile.host_header)
        result["transport"] = transport
    return result


def build_singbox_config(profile: ConnectionProfile, *, local_port: int) -> dict[str, Any]:
    """A sing-box client config: our socks inbound, the profile's one outbound.

    The listener and the route are ours, exactly as they are on the xray path.
    Everything the connection itself depends on comes from the profile, and the
    certificate setting it asked for is carried over rather than dropped.
    """
    level = "warn"
    inherited = (profile.core_config or {}).get("log") if isinstance(profile.core_config, dict) else None
    if isinstance(inherited, dict):
        chosen = str(inherited.get("loglevel") or inherited.get("level") or "").strip().lower()
        if chosen in _SINGBOX_LOG_LEVELS:
            level = _SINGBOX_LOG_LEVELS[chosen]
    return {
        "log": {"level": level},
        "inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": local_port}],
        "outbounds": [_singbox_outbound(profile)],
        "route": {"final": "tunnel"},
    }


def prepare_core_config(profile: ConnectionProfile, *, local_port: int,
                        notes: list[str] | None = None) -> dict[str, Any]:
    """Build the config and refuse to hand the core one it cannot load."""
    config = build_core_config(profile, local_port=local_port, notes=notes)
    problems = validate_config(config)
    if problems:
        raise PermanentConnectorError("the generated config would be rejected: " + "; ".join(problems))
    return config


class V2RayCoreConnector(BaseConnector):
    """Runs xray/v2ray-core against a generated config for VMess/VLESS/Trojan profiles."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._process: subprocess.Popen[str] | None = None
        self._config_path: Path | None = None
        self._output: deque[str] = deque(maxlen=400)

    # -- config and diagnostics ---------------------------------------------

    def _config_target(self, stem: str = "xray") -> Path:
        """Where the generated config goes: the session directory when there is one."""
        if self.artifact_dir is not None:
            self.artifact_dir.mkdir(parents=True, exist_ok=True)
            return self.artifact_dir / f"{stem}-config.json"
        fd, path_str = tempfile.mkstemp(prefix="tunnelconnect-", suffix=".json")
        os.close(fd)
        return Path(path_str)

    def _write_config(self, config: dict[str, Any], *, stem: str = "xray") -> Path:
        path = self._config_target(stem)
        path.write_text(json.dumps(config, indent=2), encoding="utf-8")
        self._config_path = path
        return path

    def _write_diagnostics(self, *, reason: str, output: str) -> list[Path]:
        """Put the exact config and the core's output next to the log."""
        directory = self.artifact_dir or Path(tempfile.gettempdir())
        try:
            directory.mkdir(parents=True, exist_ok=True)
        except OSError:
            return []
        stamp = time.strftime("%H%M%S")
        written: list[Path] = []
        config_path = directory / f"xray-config-{stamp}.json"
        output_path = directory / f"xray-output-{stamp}.log"
        try:
            if self._config_path is not None and self._config_path.exists():
                shutil.copyfile(self._config_path, config_path)
                written.append(config_path)
            output_path.write_text(f"{reason}\n\n{output}", encoding="utf-8")
            written.append(output_path)
        except OSError as exc:
            self.log(f"could not write diagnostics: {exc}")
            return written
        for path in written:
            self.log(f"wrote {path}")
        return written

    @staticmethod
    def _first_reason(output: str) -> str:
        """The line of core output that explains the failure, if there is one."""
        interesting = ("Failed to start", "failed to", "error", "Error", "invalid", "unknown")
        for line in output.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            if any(token in stripped for token in interesting):
                return stripped
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        return lines[-1] if lines else ""

    def _preflight(self, binary: str, test_args: list[str], config_path: Path) -> None:
        """Ask the core to load the config before anything is started."""
        name = os.path.basename(binary)
        try:
            result = winproc.run(
                [binary, *test_args, str(config_path)],
                capture_output=True, text=True, timeout=_PREFLIGHT_TIMEOUT_SECONDS, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            self.log(f"could not run {name} to check the config ({exc}); starting it anyway")
            return
        output = f"{result.stdout or ''}{result.stderr or ''}".strip()
        if result.returncode == 0:
            return
        reason = self._first_reason(output)
        paths = self._write_diagnostics(
            reason=f"{name} refused the generated config (exit {result.returncode})", output=output,
        )
        where = f"; config and output saved to {paths[0].parent}" if paths else ""
        raise PermanentConnectorError(
            f"{name} refused the generated config: {reason or f'exit {result.returncode}'}{where}"
        )

    # -- lifecycle -----------------------------------------------------------

    def _connect_and_serve(self, stop_event: threading.Event) -> None:
        binary, base_args, test_args = _find_binary(self.profile)
        name = os.path.basename(binary)
        on_singbox = name.startswith("sing-box")

        listen_port = self.local_port or self._pick_free_port()
        # Kept so the caller can ask the core, through this port, whether it can
        # actually reach the server: a listener that exists proves nothing.
        self.local_port = listen_port
        notes: list[str] = []
        if on_singbox:
            # In the config's own terms, and only for the reason that applies:
            # a request about trust, or a transport the other core no longer has.
            if wants_no_verification(self.profile):
                self.log(
                    "this config asks to skip certificate checks (allowInsecure); xray refuses "
                    "that setting and sing-box honours it, so this profile runs on sing-box"
                )
            if _xray_lost_the_transport(self.profile):
                self.log(
                    f"this config uses the {_network(self.profile)!r} transport, which xray 26 "
                    "no longer has and sing-box does, so this profile runs on sing-box"
                )
            config = build_singbox_config(self.profile, local_port=listen_port)
        else:
            config = prepare_core_config(self.profile, local_port=listen_port, notes=notes)
            notes.extend(pin_endpoint_on_windows(config, self.profile, self.endpoint_address))
            # The address the config names stays a name. Pinning it to an IP was
            # ours, not the config's, and it cost the config its own server
            # selection: a hostname that rotates or fails over became one address
            # for the session. The core resolves the name itself, which is what a
            # config carrying a hostname expects it to do.
            if self.profile.connect_host and not _is_ip_literal(self.profile.connect_host):
                notes.append(
                    f"the core resolves {self.profile.connect_host} itself; the address is left as the config wrote it"
                )
        for note in notes:
            self.log(note)

        config_path = self._write_config(config, stem="sing-box" if on_singbox else "xray")
        self.log(f"starting {name} with generated config {config_path}")
        self._preflight(binary, test_args, config_path)

        self._output.clear()
        process = winproc.popen(
            [binary, *base_args, str(config_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        self._process = process

        reader = threading.Thread(target=self._pump_process_output, args=(process,), daemon=True)
        reader.start()

        stop_event.wait(_STARTUP_GRACE_SECONDS)
        if process.poll() is not None:
            raise ConnectorError(
                self._exited_message(name, process.returncode, phase="immediately")
            )

        self._set_status(ConnectorStatus.CONNECTED, f"127.0.0.1:{listen_port}")

        while not stop_event.is_set():
            if process.poll() is not None:
                raise ConnectorError(
                    self._exited_message(name, process.returncode, phase="unexpectedly")
                )
            stop_event.wait(1.0)

    def verify_upstream(
        self,
        *,
        timeout: float = 8.0,
        attempts: int = 3,
        handshake_timeout: float = _PROBE_HANDSHAKE_SECONDS,
    ) -> str | None:
        """Ask the core, through its own listener, to reach the config's server.

        A core dials when traffic first needs it, so a listening port says
        nothing about whether the server can be reached - and once the TUN's
        routes go in, what "reachable" means changes under it. This is the check
        that happens while the answer still means something, and it uses the
        config's own host and port, so a config that names a hostname is probed
        by that name.

        A SOCKS CONNECT only proves the core accepted the request. The core
        answers it before it has dialled anything, so a server that accepts TCP
        and then refuses the handshake - the wrong name on that address, a dead
        zone behind the same edge, a broken certificate - passes that test and
        carries nothing afterwards. The proof has to reach the layer the config
        itself claims: when it asks for TLS, the handshake with its own server
        name has to complete, and a config that asks for no TLS is still proved
        by the connection alone.

        A refusal is only believed when it is one the config would have met too.
        This handshake is Python's OpenSSL ClientHello, not the core's, and the
        certificate store is this interpreter's, not the core's: a config that
        presents its own uTLS fingerprint or uses reality is never refused on
        the handshake, a store that loaded no certificates is not allowed to fail
        everything, and a server that answered "no protocol in common" is asked
        again with the wider set before that is believed.
        """
        host = (self.profile.connect_host or "").strip()
        port = int(self.profile.connect_port or 0)
        if not host or not port:
            return None
        if not self.local_port:
            return "the connector has no listening port yet"
        layer = _tls_layer(self.profile)
        last = ""
        attempt = 0
        timeouts = 0
        while attempt < max(1, attempts):
            attempt += 1
            try:
                connection = socks_connect("127.0.0.1", self.local_port, host, port, timeout)
            except OSError as exc:
                last = str(exc) or exc.__class__.__name__
                self.log(
                    f"the connector could not reach {host}:{port} through its own port "
                    f"(attempt {attempt} of {attempts}): {last}"
                )
                if attempt < attempts:
                    time.sleep(min(2.0, 0.5 * attempt))
                continue
            if layer is None:
                connection.close()
                self.log(f"the connector reached {host}:{port} through its own port")
                return None
            try:
                version, certificate = _handshake(connection, layer, handshake_timeout)
            except PinMismatch as exc:
                # The config said what to trust and this is not it. That is a
                # refusal with a reason, not a certificate failure to decipher.
                self.log(f"the connector refused {layer.name or host}: {exc}")
                return f"{exc}. The profile pins its certificate; this server is not that one."
            except OSError as exc:
                detail = str(exc) or exc.__class__.__name__
                if layer.own_handshake:
                    # The core sends this config's own handshake and this probe
                    # cannot, so a refusal here is about the probe, not the config.
                    self.log(
                        f"the connector could not complete a handshake with {layer.name or host} "
                        f"through {host}:{port} ({detail}); this config asks for "
                        f"{layer.described()}, which this check cannot present, so it is not a "
                        "verdict on the config"
                    )
                    return None
                if (
                    _is_no_protocol(exc)
                    and not layer.alpn_from_config
                    and layer.alpn != _WIDENED_ALPN
                ):
                    offered = "/".join(layer.alpn) or "none"
                    self.log(
                        f"the server accepted none of the protocols offered ({offered}); asking "
                        f"again with {'/'.join(_WIDENED_ALPN)} before believing it"
                    )
                    layer = dataclasses.replace(layer, alpn=_WIDENED_ALPN)
                    attempt -= 1
                    continue
                last = f"the {layer.described()} handshake with {layer.name or host} failed: {detail}"
                self.log(
                    f"the connector could not complete a {layer.described()} handshake with "
                    f"{layer.name or host} through {host}:{port} (attempt {attempt} of "
                    f"{attempts}): {detail}"
                )
                if isinstance(exc, ssl.SSLCertVerificationError) and not layer.pin and not layer.verify_name:
                    offer = self._trust_offer(layer, timeout)
                    if offer:
                        return offer
                if _is_answer(exc):
                    # The server said no and said why; asking again says it again.
                    return last
                if _is_timeout(exc):
                    timeouts += 1
                    if timeouts > 1:
                        # A handshake that never completes, twice, is an answer too.
                        return last
                if attempt >= attempts:
                    return last
                time.sleep(min(2.0, 0.5 * attempt))
                continue
            finally:
                connection.close()
            self.log(
                f"the connector reached {host}:{port} through its own port and completed a "
                f"{version} handshake with {layer.name or host} ({certificate})"
            )
            return None
        return last

    def _trust_offer(self, layer: _TlsLayer, timeout: float) -> str:
        """What to say when the certificate does not cover the name the config asks for.

        A decoy name is not a mistake: it is a name that gets past the network
        while the certificate belongs to the server. xray will not skip the
        check, so the config has to say what it trusts - this reads the
        certificate that was presented and names the hash to record, and says
        that recording it is a choice about this profile, not something done for
        the user. Nothing is trusted here.
        """
        if not self.local_port:
            return ""
        connection = None
        try:
            connection = socks_connect("127.0.0.1", self.local_port,
                                       (self.profile.connect_host or "").strip(),
                                       int(self.profile.connect_port or 0), timeout)
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            connection.settimeout(timeout)
            with context.wrap_socket(connection, server_hostname=layer.name or None) as tls:
                presented = tls.getpeercert(binary_form=True) or b""
                # getpeercert() is empty here by design (nothing was verified),
                # so the names come from the bytes: the message has to say what
                # the certificate really covers, or a reader cannot judge it.
                names = _certificate_names(tls.getpeercert() or {}) or _names_in_der(presented)
        except (OSError, ssl.SSLError):
            return ""
        finally:
            if connection is not None:
                connection.close()
        if not presented:
            return ""
        digest = base64.b64encode(hashlib.sha256(presented).digest()).decode("ascii")
        covered = ", ".join(names) or "no names"
        return (
            f"this profile asks for {layer.name or 'the server'}, and the certificate the server "
            f"presented covers {covered}. xray will not skip the check, so this profile has to say "
            f"what it trusts: record sha256 {digest} as pinnedPeerCertSha256 for this profile, or the "
            f"name the certificate is for as verifyPeerCertByName. Nothing has been trusted for you."
        )

    def _exited_message(self, name: str, code: int | None, *, phase: str) -> str:
        tail = "\n".join(list(self._output)[-40:])
        reason = self._first_reason(tail)
        paths = self._write_diagnostics(reason=f"{name} exited {phase} with code {code}", output=tail)
        where = f"; config and output saved to {paths[0].parent}" if paths else ""
        detail = f": {reason}" if reason else ""
        return f"{name} exited {phase} with code {code}{detail}{where}"

    def _pump_process_output(self, process: subprocess.Popen[str]) -> None:
        if process.stdout is None:
            return
        for line in process.stdout:
            text = line.rstrip()
            self._output.append(text)
            self.log(text)

    def _resolved_server_address(self) -> str:
        """The server's IPv4 address, resolved once before the tunnel owns DNS.

        The system resolver first, DoH on 443 when it cannot answer, so a blocked
        or poisoned lookup does not stop a config from dialling. The name itself
        is untouched: the core still dials it and the handshake still carries it.
        """
        host = (self.profile.connect_host or "").strip()
        if not host:
            return ""
        return doh_bootstrap.resolve(host, port=self.profile.connect_port or 443)

    @staticmethod
    def _pick_free_port() -> int:
        import socket

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            return probe.getsockname()[1]

    def _request_stop(self) -> None:
        if self._process is not None and self._process.poll() is None:
            self._process.terminate()
            try:
                self._process.wait(timeout=_PROCESS_STOP_TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired:
                self._process.kill()
        if self._config_path is not None and self.artifact_dir is None:
            self._config_path.unlink(missing_ok=True)
