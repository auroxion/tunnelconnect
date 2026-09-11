"""Linux full-device routing through the app's local SOCKS5 endpoint."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path


class TunError(RuntimeError):
    """Raised when the full-device TUN bridge cannot be started."""


def check_tun_prerequisites() -> tuple[bool, str]:
    """Check prerequisites that can be verified before starting a tunnel."""
    if os.name != "posix":
        return False, "full-device TUN mode is currently supported on Linux only"
    if shutil.which("sing-box") is None:
        return False, "sing-box is not installed; use the bundled AppImage or install sing-box"
    if not Path("/dev/net/tun").exists():
        return False, "Linux TUN device is unavailable at /dev/net/tun"
    return True, "full-device TUN prerequisites found"


class TunBridge:
    """Run sing-box with a TUN inbound chained to a local SOCKS5 proxy."""

    def __init__(self, *, upstream_host: str, upstream_port: int, on_log) -> None:
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self._on_log = on_log
        self._process: subprocess.Popen[str] | None = None
        self._config_path: Path | None = None
        self._reader: threading.Thread | None = None

    def start(self) -> None:
        prerequisites_ok, prerequisite_message = check_tun_prerequisites()
        if not prerequisites_ok:
            raise TunError(prerequisite_message)
        binary = shutil.which("sing-box")
        assert binary is not None

        config = {
            "log": {"level": "warn"},
            "inbounds": [
                {
                    "type": "tun",
                    "tag": "tun-in",
                    "interface_name": "tunnelconnect0",
                    "address": ["172.19.0.1/30"],
                    "auto_route": True,
                    "strict_route": True,
                    "stack": "system",
                }
            ],
            "outbounds": [
                {
                    "type": "socks",
                    "tag": "proxy-out",
                    "server": self.upstream_host,
                    "server_port": self.upstream_port,
                },
                {"type": "direct", "tag": "direct"},
            ],
            "route": {
                "auto_detect_interface": True,
                "rules": [
                    {"ip_cidr": ["127.0.0.0/8", "169.254.0.0/16"], "outbound": "direct"},
                ],
                "final": "proxy-out",
            },
        }
        fd, path = tempfile.mkstemp(prefix="tunnelconnect-tun-", suffix=".json")
        self._config_path = Path(path)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(config, handle)

        try:
            self._process = subprocess.Popen(
                [binary, "run", "-c", str(self._config_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
        except OSError as exc:
            self.stop()
            raise TunError(f"could not start sing-box: {exc}") from exc

        if self._process.stdout is not None:
            self._reader = threading.Thread(target=self._read_output, daemon=True, name="tunnelconnect-tun-log")
            self._reader.start()
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and self._process.poll() is None:
            time.sleep(0.05)
        if self._process.poll() is not None:
            code = self._process.returncode
            self.stop()
            raise TunError(f"sing-box exited during TUN startup (code {code}); CAP_NET_ADMIN may be required")

    def _read_output(self) -> None:
        process = self._process
        if process is None or process.stdout is None:
            return
        for line in process.stdout:
            self._on_log(f"TUN: {line.rstrip()}")

    def stop(self) -> None:
        process = self._process
        self._process = None
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        if self._config_path is not None:
            self._config_path.unlink(missing_ok=True)
            self._config_path = None
