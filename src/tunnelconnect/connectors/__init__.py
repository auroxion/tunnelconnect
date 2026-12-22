"""Connector registry: picks the right backend for a profile's ConnectionKind."""

from __future__ import annotations

from pathlib import Path

from tunnelconnect.connectors.base import BaseConnector, ConnectorStatus, LogCallback, StatusCallback
from tunnelconnect.connectors.proxy_relay import ProxyRelayConnector
from tunnelconnect.connectors.ssh_payload import SshPayloadConnector
from tunnelconnect.connectors.v2ray_core import V2RayCoreConnector
from tunnelconnect.exceptions import ConnectorError
from tunnelconnect.profile import ConnectionKind, ConnectionProfile

_CONNECTOR_CLASSES: dict[ConnectionKind, type[BaseConnector]] = {
    ConnectionKind.SSH_PAYLOAD: SshPayloadConnector,
    ConnectionKind.VMESS: V2RayCoreConnector,
    ConnectionKind.VLESS: V2RayCoreConnector,
    ConnectionKind.TROJAN: V2RayCoreConnector,
    ConnectionKind.SOCKS_PROXY: ProxyRelayConnector,
    ConnectionKind.HTTP_PROXY: ProxyRelayConnector,
}


def create_connector(
    profile: ConnectionProfile,
    *,
    local_port: int,
    on_log: LogCallback,
    on_status: StatusCallback,
    auto_retry: bool = True,
    artifact_dir: Path | None = None,
    endpoint_address: str = "",
) -> BaseConnector:
    """Instantiate the right connector backend for ``profile.kind``.

    Raises:
        ConnectorError: ``profile.kind`` has no registered connector (should
            not happen for any kind ``tunnelconnect.profile`` can produce;
            guards against future additions to ``ConnectionKind`` being
            forgotten here).
    """
    connector_cls = _CONNECTOR_CLASSES.get(profile.kind)
    if connector_cls is None:
        raise ConnectorError(f"No connector is registered for connection kind {profile.kind!r}.")
    return connector_cls(
        profile,
        local_port=local_port,
        on_log=on_log,
        on_status=on_status,
        auto_retry=auto_retry,
        artifact_dir=artifact_dir,
        endpoint_address=endpoint_address,
    )


__all__ = [
    "BaseConnector",
    "ConnectorStatus",
    "create_connector",
]
