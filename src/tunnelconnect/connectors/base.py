"""Base class and common lifecycle for connection backends."""

from __future__ import annotations

import abc
import enum
import logging
import threading
from collections.abc import Callable
from pathlib import Path

from tunnelconnect.exceptions import PermanentConnectorError
from tunnelconnect.profile import ConnectionProfile

_log = logging.getLogger("tunnelconnect.connectors")


class ConnectorStatus(enum.Enum):
    DISCONNECTED = "disconnected"
    CONNECTING = "connecting"
    CONNECTED = "connected"
    ERROR = "error"


LogCallback = Callable[[str], None]
StatusCallback = Callable[[ConnectorStatus, str], None]


class BaseConnector(abc.ABC):
    """Common lifecycle for all connection backends.

    A connector retries transient startup/runtime failures by default. The
    retry loop lives here so every backend gets the same behavior, while the
    backend remains responsible for cleaning up its own sockets/processes.
    """

    def __init__(
        self,
        profile: ConnectionProfile,
        *,
        local_port: int,
        on_log: LogCallback,
        on_status: StatusCallback,
        auto_retry: bool = True,
        max_retries: int = 3,
        retry_backoff: float = 2.0,
        artifact_dir: Path | None = None,
        endpoint_address: str = "",
    ) -> None:
        self.profile = profile
        self.local_port = local_port
        self._on_log = on_log
        self._on_status = on_status
        self.auto_retry = auto_retry
        self.max_retries = max(0, max_retries)
        self.retry_backoff = max(0.1, retry_backoff)
        # Where a backend puts the files a failure needs explaining with: the
        # generated config and the core's own output. None means "wherever is
        # sensible for this backend", which for a subprocess core is a temp dir.
        self.artifact_dir = artifact_dir
        #: The address the tunnel endpoint's own name resolved to before the
        #: tunnel existed. Windows has no local resolver answering that name
        #: once the device is routed, so there the dial goes to this address
        #: while SNI and Host keep carrying the name the config gave. Everywhere
        #: else it is unused: the app's own resolver answers the name.
        self.endpoint_address = endpoint_address
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._status = ConnectorStatus.DISCONNECTED

    @property
    def status(self) -> ConnectorStatus:
        return self._status

    def verify_upstream(self, *, timeout: float = 8.0, attempts: int = 3) -> str | None:
        """Prove the connector can reach the profile's server; None means proven.

        A backend that dials before it reports its endpoint has already proved
        it, so the default is nothing to do. A backend that dials lazily - a
        proxy core, which connects when traffic first needs it - has proved
        nothing by opening a local listener, and overrides this.
        """
        return None

    @property
    def upstream_address(self) -> str:
        """The address a connector resolved for itself, if any connector does.

        No connector pins one any more: the dial goes to the hostname the config
        named, so the kill switch resolves it itself. The property stays because
        the caller adds it to the endpoint list when a connector does have one.
        """
        return getattr(self, "_pinned_address", "") or ""

    def log(self, message: str) -> None:
        _log.info("%s", message)
        self._on_log(message)

    def _set_status(self, status: ConnectorStatus, detail: str = "") -> None:
        self._status = status
        self._on_status(status, detail)

    def start(self) -> None:
        """Start connecting in a background thread. Non-blocking."""
        if self._thread is not None and self._thread.is_alive():
            raise RuntimeError("connector is already running")
        self._stop_event.clear()
        self._set_status(ConnectorStatus.CONNECTING)
        self._thread = threading.Thread(
            target=self._run_guarded, daemon=True, name=f"connector-{self.profile.name}"
        )
        self._thread.start()

    def stop(self, *, timeout: float = 5.0) -> None:
        """Signal the background thread to tear down and wait for it."""
        self._stop_event.set()
        self._request_stop()
        if self._thread is not None:
            self._thread.join(timeout=timeout)
        self._set_status(ConnectorStatus.DISCONNECTED)

    def _run_guarded(self) -> None:
        attempts = 0
        while not self._stop_event.is_set():
            try:
                self._connect_and_serve(self._stop_event)
                return
            except PermanentConnectorError as exc:
                # The same inputs will fail the same way; say it once.
                self.log(f"connection failed: {exc}")
                self._set_status(ConnectorStatus.ERROR, str(exc))
                return
            except Exception as exc:
                if self._stop_event.is_set():
                    return
                attempts += 1
                if not self.auto_retry or attempts > self.max_retries:
                    self.log(f"connection failed after {attempts} attempt(s): {exc}")
                    self._set_status(ConnectorStatus.ERROR, str(exc))
                    return
                delay = self.retry_backoff * (2 ** (attempts - 1))
                self.log(
                    f"connection attempt {attempts} failed: {exc}; "
                    f"retrying in {delay:.1f}s ({self.max_retries - attempts + 1} retries left)"
                )
                # Ensure a failed backend does not leak a listener, process,
                # transport, or temporary config into the next attempt.
                try:
                    self._request_stop()
                except Exception as cleanup_exc:
                    _log.debug("connector cleanup after failure failed: %s", cleanup_exc)
                if self._stop_event.wait(delay):
                    return
                self._set_status(ConnectorStatus.CONNECTING, f"retry {attempts}")

    @abc.abstractmethod
    def _connect_and_serve(self, stop_event: threading.Event) -> None:
        """Establish the tunnel and block until ``stop_event`` is set."""

    @abc.abstractmethod
    def _request_stop(self) -> None:
        """Best-effort, non-blocking signal to unblock the backend."""
