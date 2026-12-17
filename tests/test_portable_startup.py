"""The Windows build died before its first window, on a POSIX assumption.

The traceback was ``signal.signal(None, handler)``: the code listed the quit
signals as ``(SIGINT, SIGTERM, getattr(signal, "SIGHUP", None))``, Windows has no
SIGHUP, and the ``None`` went straight into a function that needs a number. The
``except`` caught only ValueError and OSError, so it escaped and killed the app.

These tests cover that mistake and the ones of the same shape that would have
been next: a POSIX path asked for a Windows question, an ``ip`` command that
does not exist there, and a ``preexec_fn`` that Windows refuses outright.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from tunnelconnect import health, lifetime, storage, tun
from tunnelconnect.profile import ConnectionKind, ConnectionProfile

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "tunnelconnect"

#: A child that looks like Windows to this code: the interpreter has no SIGHUP.
#: Run through the real startup path, this is the crash the Windows build hit.
NO_SIGHUP = """
import signal, sys
if hasattr(signal, "SIGHUP"):
    del signal.SIGHUP
from tunnelconnect.qt.app import run
sys.exit(run(["TunnelConnect", "--smoke"]))
"""


def _start_app(arguments: list[str], *, code: str | None = None) -> subprocess.CompletedProcess:
    """Start the real app entry point, offscreen, and let it leave on its own."""
    environment = {
        **os.environ,
        "QT_QPA_PLATFORM": "offscreen",
        "PYTHONPATH": os.pathsep.join([str(ROOT / "src"), str(ROOT / "src" / "tunnelcodec" / "src")]),
        "XDG_CONFIG_HOME": os.environ.get("XDG_CONFIG_HOME", "/tmp/tunnelconnect-tests"),
    }
    command = [sys.executable, "-c", code] if code else [sys.executable, "-m", "tunnelconnect.qt", *arguments]
    return subprocess.run(command, capture_output=True, text=True, env=environment, timeout=180, check=False)


def _completed(returncode: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=["fake"], returncode=returncode, stdout=stdout, stderr=stderr)


# -- the crash ---------------------------------------------------------------


def test_a_missing_signal_name_never_reaches_signal_signal(monkeypatch):
    """Exactly the Windows situation: the interpreter has no SIGHUP."""
    monkeypatch.delattr(signal, "SIGHUP")
    assert getattr(signal, "SIGHUP", None) is None

    resolved = lifetime.available_signals()

    assert None not in resolved
    assert all(isinstance(number, int) for number in resolved)
    assert signal.SIGINT in resolved and signal.SIGTERM in resolved

    previous = lifetime.install_handlers(lambda _name: None)
    try:
        assert all(isinstance(number, int) for number, _handler in previous)
    finally:
        lifetime.restore_handlers(previous)


def test_the_old_shape_is_what_broke_it(monkeypatch):
    """Keeps the reason for the fix visible: a None there is a TypeError."""
    monkeypatch.delattr(signal, "SIGHUP")

    with pytest.raises(TypeError):
        signal.signal(getattr(signal, "SIGHUP", None), lambda *_args: None)  # type: ignore[arg-type]


def test_a_platform_that_refuses_a_signal_does_not_stop_the_app(monkeypatch):
    """A handler that cannot be installed is a missing safety net, not a crash."""
    def refuse(_signum, _handler):
        raise TypeError("signal number out of range")

    monkeypatch.setattr(lifetime.signal, "signal", refuse)

    assert lifetime.install_handlers(lambda _name: None) == []
    assert lifetime.install_stop_handlers(__import__("threading").Event()) == []


def test_the_app_starts_and_leaves_cleanly():
    """The launch path a CI job can actually run: build everything, then quit."""
    result = _start_app(["--smoke"])

    assert result.returncode == 0, result.stdout + result.stderr
    assert "window built (340x480)" in result.stdout


def test_the_app_starts_on_a_platform_without_sighup():
    """The Windows crash, reproduced and fixed: no SIGHUP, no None, no crash."""
    result = _start_app([], code=NO_SIGHUP)

    assert result.returncode == 0, result.stdout + result.stderr
    assert "window built" in result.stdout


def test_saving_profiles_works_on_a_platform_without_os_fchmod(tmp_path, monkeypatch):
    """Windows has no os.fchmod, and an unguarded call there lost every profile."""
    monkeypatch.setattr(storage, "_APP_DIR", tmp_path)
    monkeypatch.setattr(storage, "_STATE_PATH", tmp_path / "state.json")
    monkeypatch.delattr(storage.os, "fchmod")

    profile = ConnectionProfile(
        name="one", kind=ConnectionKind.VLESS, source_format="test",
        connect_host="one.example", connect_port=443,
    )
    merged = storage.save_state_merged(settings={"selected": None}, profiles=[profile])

    assert [item.name for item in merged] == ["one"]
    assert [item.name for item in storage.restore_profiles()] == ["one"]


def test_only_lifetime_talks_to_signal_signal():
    """One place resolves signal names, so a None cannot come back in another."""
    offenders = []
    for path in sorted(SRC.rglob("*.py")):
        if path.name == "lifetime.py":
            continue
        if "signal.signal(" in path.read_text(encoding="utf-8"):
            offenders.append(path.relative_to(SRC).as_posix())
    assert offenders == [], f"signal.signal is called outside lifetime.py: {offenders}"


# -- the next Windows failure: /sys, ip, and the health probe ----------------

WINDOW = "tunnelconnect0"


def test_windows_interface_present_asks_netsh(monkeypatch):
    monkeypatch.setattr(tun.sys, "platform", "win32")
    asked: list[list[str]] = []

    def fake_run(command, **_kwargs):
        asked.append(list(command))
        return _completed(0, "\nAdmin State    State    Type    Interface Name\n"
                             "Enabled        Connected  Dedicated  tunnelconnect0\n")

    monkeypatch.setattr(tun.subprocess, "run", fake_run)

    assert tun.interface_present(WINDOW) is True
    assert asked and asked[0][:4] == ["netsh", "interface", "show", "interface"]
    assert asked[0][4] == f"name={WINDOW}"


def test_windows_interface_present_is_false_when_netsh_says_no(monkeypatch):
    monkeypatch.setattr(tun.sys, "platform", "win32")
    monkeypatch.setattr(tun.subprocess, "run", lambda *_a, **_k: _completed(1, "", "The filename, directory name..."))

    assert tun.interface_present(WINDOW) is False


def test_windows_route_present_matches_the_adapter_windows_would_use(monkeypatch):
    monkeypatch.setattr(tun.sys, "platform", "win32")
    asked: list[list[str]] = []

    def fake_run(command, **_kwargs):
        asked.append(list(command))
        return _completed(0, f"{WINDOW}\r\n")

    monkeypatch.setattr(tun.subprocess, "run", fake_run)

    ok, detail = tun.route_present(WINDOW)

    assert ok is True
    assert WINDOW in detail
    assert asked and asked[0][0] == "powershell"
    # The best route for one address, not a search for a 0.0.0.0/0 entry.
    assert any("Find-NetRoute" in part for part in asked[0])


def test_windows_route_present_names_the_adapter_it_would_use_instead(monkeypatch):
    monkeypatch.setattr(tun.sys, "platform", "win32")
    monkeypatch.setattr(tun.subprocess, "run", lambda *_a, **_k: _completed(0, "Wi-Fi\r\n"))

    ok, detail = tun.route_present(WINDOW)

    assert ok is False
    assert "Wi-Fi" in detail


def test_windows_route_present_does_not_refuse_a_connect_it_cannot_judge(monkeypatch):
    """Not knowing is not the same as knowing it is wrong."""
    monkeypatch.setattr(tun.sys, "platform", "win32")
    monkeypatch.setattr(tun.subprocess, "run", lambda *_a, **_k: _completed(1, "", "powershell is not recognised"))

    ok, detail = tun.route_present(WINDOW)

    assert ok is True
    assert "traffic probe" in detail


def test_windows_stale_interface_is_not_removed_with_ip(monkeypatch):
    monkeypatch.setattr(tun.sys, "platform", "win32")
    monkeypatch.setattr(tun, "interface_present", lambda *_a, **_k: True)

    def explode(*_args, **_kwargs):
        raise AssertionError("no `ip` command may run on Windows")

    monkeypatch.setattr(tun.subprocess, "run", explode)

    removed, detail = tun.remove_stale_interface(WINDOW)

    assert removed is False
    assert "restart TunnelConnect" in detail


def test_the_health_probe_no_longer_reports_tunnel_down_on_windows(monkeypatch):
    """The whole point: a working Windows adapter must not read as a dead tunnel."""
    monkeypatch.setattr(tun.sys, "platform", "win32")
    monkeypatch.setattr(health.resolver, "describe_current", lambda: "systemd-resolved (stub)")

    def fake_run(command, **_kwargs):
        if command[0] == "netsh":
            return _completed(0, f"Enabled  Connected  Dedicated  {WINDOW}\n")
        return _completed(0, f"{WINDOW}\r\n")

    monkeypatch.setattr(tun.subprocess, "run", fake_run)
    monkeypatch.setattr(health, "tunnel_carries_traffic", lambda **_kwargs: (True, "1.1.1.1:443 answered"))

    def failing_getaddrinfo(*_args, **_kwargs):
        raise health.socket.gaierror("temporary failure in name resolution")

    monkeypatch.setattr(health.socket, "getaddrinfo", failing_getaddrinfo)

    result = health.check_through_tun()

    assert result.category != "tunnel_down", "a Windows adapter was read through /sys/class/net"
    assert result.category == "dns", f"the probe should have got as far as the lookup, got {result.category}"


# -- a preexec hook Windows refuses -----------------------------------------


def test_the_child_hook_is_none_off_posix(monkeypatch):
    monkeypatch.setattr(tun.os, "name", "nt")

    assert tun._child_preexec(1234) is None


def test_the_child_hook_still_ties_the_child_to_this_process_on_posix():
    hook = tun._child_preexec(1234)

    assert callable(hook)


def test_a_refused_preexec_hook_is_a_start_failure_not_a_dead_spawner(monkeypatch):
    """Windows raises ValueError for preexec_fn; that must surface, not hang."""
    class RefusingPopen:
        def __init__(self, *_args, **_kwargs):
            raise ValueError("preexec_fn is not supported on Windows platforms")

    monkeypatch.setattr(tun.subprocess, "Popen", RefusingPopen)

    with pytest.raises(tun.TunError) as caught:
        tun._child_spawner().spawn(["sing-box", "run"])

    assert "preexec_fn" in str(caught.value)
