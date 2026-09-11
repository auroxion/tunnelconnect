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

import json
import os
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path
from typing import Any

from tunnelconnect.connectors.base import BaseConnector, ConnectorStatus
from tunnelconnect.exceptions import MissingRuntimeError
from tunnelconnect.profile import ConnectionKind, ConnectionProfile

_STARTUP_GRACE_SECONDS = 1.5
_PROCESS_STOP_TIMEOUT_SECONDS = 5.0


def _find_binary() -> tuple[str, list[str]]:
    """Return (binary_path, base_args) for whichever V2Ray-family core is installed."""
    xray = shutil.which("xray")
    if xray:
        return xray, ["run", "-c"]
    v2ray = shutil.which("v2ray")
    if v2ray:
        return v2ray, ["-config"]
    raise MissingRuntimeError(
        "No V2Ray-family core (xray or v2ray) was found on PATH; VMess/VLESS/Trojan "
        "profiles need one of these installed to actually speak the protocol.",
        binary_names=("xray", "v2ray"),
        install_hint="Install xray-core (https://github.com/XTLS/Xray-core/releases) and ensure "
        "the 'xray' binary is on your PATH, then try connecting again.",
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


def _build_stream_settings(profile: ConnectionProfile) -> dict[str, Any]:
    stream = json.loads(json.dumps(profile.outbound.get("streamSettings", {}))) if profile.outbound else {}
    stream.setdefault("network", profile.network or "tcp")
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
        headers = dict(ws.get("headers", {}))
        if profile.host_header:
            headers.setdefault("Host", profile.host_header)
        stream["wsSettings"] = ws | {"headers": headers}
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


def build_core_config(profile: ConnectionProfile, *, local_port: int) -> dict[str, Any]:
    """Build a minimal xray/v2ray-core JSON config for ``profile``.

    Exposed as a standalone function so it can be unit-tested without
    spawning a real subprocess.
    """
    config = json.loads(json.dumps(profile.core_config)) if profile.core_config else {}
    config.setdefault("log", {"loglevel": "warning"})
    config["inbounds"] = [
        {
            "listen": "127.0.0.1",
            "port": local_port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": True},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
        }
    ]
    preserved_outbounds = config.get("outbounds")
    if not isinstance(preserved_outbounds, list) or not preserved_outbounds:
        config["outbounds"] = [{**_build_outbound(profile), "streamSettings": _build_stream_settings(profile)}]
    else:
        selected_tag = "tunnelconnect-selected"
        selected_index = next(
            (index for index, outbound in enumerate(preserved_outbounds) if outbound == profile.outbound),
            None,
        )
        if selected_index is not None and isinstance(preserved_outbounds[selected_index], dict):
            selected = dict(preserved_outbounds[selected_index])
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
            route["rules"] = [
                rule for rule in route.get("rules", []) if isinstance(rule, dict) and rule.get("outboundTag") != selected_tag
            ] if isinstance(route.get("rules"), list) else []
            route["domainStrategy"] = route.get("domainStrategy", "AsIs")
            config["outbounds"][0]["tag"] = selected_tag
            route["rules"] = [{"type": "field", "outboundTag": selected_tag}, *route["rules"]]
            config["routing"] = route
    return config


class V2RayCoreConnector(BaseConnector):
    """Runs xray/v2ray-core against a generated config for VMess/VLESS/Trojan profiles."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._process: subprocess.Popen[str] | None = None
        self._config_path: Path | None = None

    def _connect_and_serve(self, stop_event: threading.Event) -> None:
        binary, base_args = _find_binary()

        listen_port = self.local_port or self._pick_free_port()
        config = build_core_config(self.profile, local_port=listen_port)

        fd, path_str = tempfile.mkstemp(prefix="tunnelconnect-", suffix=".json")
        config_path = Path(path_str)
        self._config_path = config_path
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(config, fh)

        self.log(f"starting {os.path.basename(binary)} with generated config ...")
        process = subprocess.Popen(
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
            raise RuntimeError(f"{os.path.basename(binary)} exited immediately with code {process.returncode}")

        self._set_status(ConnectorStatus.CONNECTED, f"127.0.0.1:{listen_port}")

        while not stop_event.is_set():
            if process.poll() is not None:
                raise RuntimeError(f"{os.path.basename(binary)} exited unexpectedly with code {process.returncode}")
            stop_event.wait(1.0)

    def _pump_process_output(self, process: subprocess.Popen[str]) -> None:
        if process.stdout is None:
            return
        for line in process.stdout:
            self.log(line.rstrip())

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
        if self._config_path is not None:
            self._config_path.unlink(missing_ok=True)
