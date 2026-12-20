"""Optional, best-effort system-wide SOCKS proxy configuration.

tunnelconnect's connectors always expose a local SOCKS5 proxy; by default,
routing traffic through it is left to whatever application the user points
at ``127.0.0.1:<port>`` (a browser's proxy settings, ``curl --socks5``,
etc.). This module is a convenience for the common desktop case: flipping
the OS's own proxy setting so most apps pick it up automatically.

This deliberately does *not* attempt to create a TUN/TAP device or alter
routing tables to force literally all traffic (including non-proxy-aware
programs and raw sockets) through the tunnel -- that requires elevated
privileges, is highly OS-specific, and carries real risk of leaving a
system's network connectivity broken if it fails partway through. Setting
the desktop's proxy preference is the same mechanism most lightweight
tunnel-client apps use by default, is fully reversible, and never needs
elevated privileges.

Every function here fails soft: on an unsupported desktop or missing tool,
it returns ``(False, <reason>)`` instead of raising, so the caller can
surface the reason in the log panel without treating it as a connection
failure.
"""

from __future__ import annotations

import shutil
import subprocess
import sys

from tunnelconnect import winproc

_SUBPROCESS_TIMEOUT_SECONDS = 5.0


def _run(args: list[str]) -> tuple[bool, str]:
    try:
        result = winproc.run(args, capture_output=True, text=True, timeout=_SUBPROCESS_TIMEOUT_SECONDS, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"failed to run {args[0]}: {exc}"
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        return False, f"{args[0]} exited with {result.returncode}: {detail}"
    return True, "ok"


def _run_output(args: list[str]) -> tuple[bool, str]:
    try:
        result = winproc.run(args, capture_output=True, text=True, timeout=_SUBPROCESS_TIMEOUT_SECONDS, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"failed to run {args[0]}: {exc}"
    if result.returncode != 0:
        return False, (result.stderr or result.stdout or "").strip()
    return True, (result.stdout or "").strip()


def _apply_gnome(host: str, port: int) -> tuple[bool, str]:
    if not shutil.which("gsettings"):
        return False, "gsettings not found (not a GNOME/GSettings desktop?)"
    commands = [
        ["gsettings", "set", "org.gnome.system.proxy", "mode", "manual"],
        ["gsettings", "set", "org.gnome.system.proxy.socks", "host", host],
        ["gsettings", "set", "org.gnome.system.proxy.socks", "port", str(port)],
    ]
    for command in commands:
        ok, message = _run(command)
        if not ok:
            return False, message
    return True, f"GNOME system proxy set to SOCKS {host}:{port}"


def _clear_gnome() -> tuple[bool, str]:
    if not shutil.which("gsettings"):
        return False, "gsettings not found (not a GNOME/GSettings desktop?)"
    return _run(["gsettings", "set", "org.gnome.system.proxy", "mode", "none"])


def _apply_macos(host: str, port: int) -> tuple[bool, str]:
    if not shutil.which("networksetup"):
        return False, "networksetup not found"
    ok, service = _run(["bash", "-c", "networksetup -listallnetworkservices | sed -n 2p"])
    service_name = service.strip() if ok else "Wi-Fi"
    for command in (
        ["networksetup", "-setsocksfirewallproxy", service_name, host, str(port)],
        ["networksetup", "-setsocksfirewallproxystate", service_name, "on"],
    ):
        ok, message = _run(command)
        if not ok:
            return False, message
    return True, f"macOS SOCKS proxy set on '{service_name}' to {host}:{port}"


def _clear_macos() -> tuple[bool, str]:
    if not shutil.which("networksetup"):
        return False, "networksetup not found"
    ok, service = _run(["bash", "-c", "networksetup -listallnetworkservices | sed -n 2p"])
    service_name = service.strip() if ok else "Wi-Fi"
    return _run(["networksetup", "-setsocksfirewallproxystate", service_name, "off"])


def _apply_windows(host: str, port: int) -> tuple[bool, str]:
    if not shutil.which("reg"):
        return False, "reg.exe not found"
    proxy_value = f"socks={host}:{port}"
    reg_key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    commands = [
        ["reg", "add", reg_key, "/v", "ProxyServer", "/d", proxy_value, "/f"],
        ["reg", "add", reg_key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f"],
    ]
    for command in commands:
        ok, message = _run(command)
        if not ok:
            return False, message
    return True, f"Windows proxy set to SOCKS {host}:{port} (some apps may need a restart to notice)"


def _clear_windows() -> tuple[bool, str]:
    if not shutil.which("reg"):
        return False, "reg.exe not found"
    reg_key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    return _run(["reg", "add", reg_key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f"])


def apply_system_proxy(host: str, port: int) -> tuple[bool, str]:
    """Best-effort: point the desktop's system proxy setting at ``host:port``.

    Returns:
        ``(True, detail)`` on success, ``(False, reason)`` otherwise. Never raises.
    """
    if sys.platform == "darwin":
        return _apply_macos(host, port)
    if sys.platform == "win32":
        return _apply_windows(host, port)
    return _apply_gnome(host, port)


def clear_system_proxy() -> tuple[bool, str]:
    """Best-effort: turn the desktop's system proxy setting back off."""
    if sys.platform == "darwin":
        return _clear_macos()
    if sys.platform == "win32":
        return _clear_windows()
    return _clear_gnome()


def verify_system_proxy(host: str, port: int) -> tuple[bool, str]:
    """Verify that the desktop proxy points at the active local endpoint."""
    if sys.platform == "darwin":
        if not shutil.which("networksetup"):
            return False, "networksetup not found"
        ok, service = _run_output(["bash", "-c", "networksetup -listallnetworkservices | sed -n 2p"])
        service_name = service.strip() if ok else "Wi-Fi"
        ok, value = _run_output(["networksetup", "-getsocksfirewallproxy", service_name])
        return ok and host in value and str(port) in value and "Enabled: Yes" in value, value.strip()
    if sys.platform == "win32":
        if not shutil.which("reg"):
            return False, "reg.exe not found"
        key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        ok, enabled_value = _run_output(["reg", "query", key, "/v", "ProxyEnable"])
        ok_server, server = _run_output(["reg", "query", key, "/v", "ProxyServer"])
        return ok and ok_server and "0x1" in enabled_value.lower() and f"{host}:{port}" in server, server.strip()
    if not shutil.which("gsettings"):
        return False, "gsettings not found (not a GNOME/GSettings desktop?)"
    ok_mode, mode = _run_output(["gsettings", "get", "org.gnome.system.proxy", "mode"])
    ok_host, actual_host = _run_output(["gsettings", "get", "org.gnome.system.proxy.socks", "host"])
    ok_port, actual_port = _run_output(["gsettings", "get", "org.gnome.system.proxy.socks", "port"])
    verified = ok_mode and ok_host and ok_port and "manual" in mode and host in actual_host and str(port) in actual_port
    return verified, f"mode={mode.strip()} host={actual_host.strip()} port={actual_port.strip()}"


# -- the snapshot -------------------------------------------------------------
#
# Turning the proxy off is not the same as putting it back. Somebody may have
# had a proxy of their own before this app ever ran, and forcing "mode none"
# silently throws that away. These two functions read the values that are there
# and write them back, so a crash, a reboot or an uninstall restores what the
# machine had rather than a guess at what it should have.

_WINDOWS_KEY = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"


def _gsettings_value(schema: str, key: str) -> str:
    ok, value = _run_output(["gsettings", "get", schema, key])
    return value.strip().strip("'") if ok else ""


def read_system_proxy() -> tuple[bool, dict[str, str]]:
    """The desktop's proxy settings, in a form :func:`restore_system_proxy` takes."""
    if sys.platform == "darwin":
        if not shutil.which("networksetup"):
            return False, {}
        ok, service = _run_output(["bash", "-c", "networksetup -listallnetworkservices | sed -n 2p"])
        service_name = service.strip() if ok else "Wi-Fi"
        ok, value = _run_output(["networksetup", "-getsocksfirewallproxy", service_name])
        if not ok:
            return False, {}
        fields = dict(
            line.split(":", 1) for line in value.splitlines() if ":" in line
        )
        return True, {
            "kind": "macos",
            "service": service_name,
            "enabled": fields.get("Enabled", "No").strip(),
            "server": fields.get("Server", "").strip(),
            "port": fields.get("Port", "0").strip(),
        }
    if sys.platform == "win32":
        if not shutil.which("reg"):
            return False, {}
        snapshot = {"kind": "windows"}
        ok, enabled = _run_output(["reg", "query", _WINDOWS_KEY, "/v", "ProxyEnable"])
        snapshot["enabled"] = "0x1" if ok and "0x1" in enabled.lower() else "0x0"
        ok, server = _run_output(["reg", "query", _WINDOWS_KEY, "/v", "ProxyServer"])
        # An absent value is different from an empty one: restoring must not
        # create a ProxyServer that was never there.
        snapshot["server"] = server.split("REG_SZ", 1)[1].strip() if ok and "REG_SZ" in server else ""
        snapshot["server_present"] = "1" if ok else "0"
        return True, snapshot
    if not shutil.which("gsettings"):
        return False, {}
    return True, {
        "kind": "gsettings",
        "mode": _gsettings_value("org.gnome.system.proxy", "mode"),
        "host": _gsettings_value("org.gnome.system.proxy.socks", "host"),
        "port": _gsettings_value("org.gnome.system.proxy.socks", "port"),
    }


def restore_system_proxy(snapshot: dict[str, str]) -> tuple[bool, str]:
    """Put the settings :func:`read_system_proxy` returned back on the machine."""
    kind = str(snapshot.get("kind") or "")
    if kind == "macos":
        if not shutil.which("networksetup"):
            return False, "networksetup not found"
        service = snapshot.get("service") or "Wi-Fi"
        state = "on" if snapshot.get("enabled", "No").lower().startswith("y") else "off"
        ok, message = _run(["networksetup", "-setsocksfirewallproxystate", service, state])
        return ok, message if not ok else f"macOS SOCKS proxy restored ({state})"
    if kind == "windows":
        if not shutil.which("reg"):
            return False, "reg.exe not found"
        enabled = "1" if snapshot.get("enabled") == "0x1" else "0"
        ok, message = _run(["reg", "add", _WINDOWS_KEY, "/v", "ProxyEnable",
                            "/t", "REG_DWORD", "/d", enabled, "/f"])
        if not ok:
            return False, message
        if snapshot.get("server_present") == "1":
            ok, message = _run(["reg", "add", _WINDOWS_KEY, "/v", "ProxyServer",
                                "/d", snapshot.get("server", ""), "/f"])
            if not ok:
                return False, message
        else:
            _run(["reg", "delete", _WINDOWS_KEY, "/v", "ProxyServer", "/f"])
        return True, "Windows proxy restored to the values that were there before"
    if kind == "gsettings":
        if not shutil.which("gsettings"):
            return False, "gsettings not found (not a GNOME/GSettings desktop?)"
        commands = [
            ["gsettings", "set", "org.gnome.system.proxy", "mode", snapshot.get("mode") or "none"],
            ["gsettings", "set", "org.gnome.system.proxy.socks", "host", snapshot.get("host") or ""],
            ["gsettings", "set", "org.gnome.system.proxy.socks", "port",
             snapshot.get("port") or "0"],
        ]
        for command in commands:
            ok, message = _run(command)
            if not ok:
                return False, message
        return True, f"GNOME proxy restored to mode={snapshot.get('mode') or 'none'}"
    return False, "no saved proxy values to restore"
