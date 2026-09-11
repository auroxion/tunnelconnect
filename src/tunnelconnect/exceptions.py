"""Exception hierarchy for tunnelconnect."""

from __future__ import annotations


class TunnelConnectError(Exception):
    """Base class for all tunnelconnect errors."""


class ProfileError(TunnelConnectError):
    """Raised when a decoded config could not be turned into a usable connection profile."""


class ConnectorError(TunnelConnectError):
    """Raised when a connection attempt fails."""


class MissingRuntimeError(ConnectorError):
    """Raised when a connector needs an external binary that isn't installed.

    Attributes:
        binary_names: The binary name(s) that were searched for on PATH.
        install_hint: A short, human-readable hint on how to install one.
    """

    def __init__(self, message: str, *, binary_names: tuple[str, ...], install_hint: str) -> None:
        super().__init__(message)
        self.binary_names = binary_names
        self.install_hint = install_hint
