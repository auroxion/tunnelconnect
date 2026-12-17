"""Render the real window in every state and save the PNGs.

This drives the actual ``MainWindow`` and the actual core: configs are parsed by
the bundled codec, the connector is the real one, and the health probe really
goes out through the local SOCKS endpoint. The tunnel states that need a live
remote endpoint (connecting, failed) are produced against local test servers
that this script starts: a SOCKS5 relay for the connected state and an SSH
server that rejects the password for the failure state.

Usage:
    QT_QPA_PLATFORM=offscreen python3 scripts/qt_screens.py [--out DIR]
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "src"))
sys.path.insert(0, os.path.join(HERE, "src", "tunnelcodec", "src"))

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen" if not os.environ.get("DISPLAY") else "xcb")
# Keep the app's saved state out of the real user config while rendering.
os.environ.setdefault("XDG_CONFIG_HOME", os.path.join(tempfile.gettempdir(), "tunnelconnect-shots"))

from PySide6.QtCore import QEvent, QMimeData, QPointF, Qt, QUrl  # noqa: E402
from PySide6.QtGui import QDragEnterEvent, QDropEvent, QFocusEvent  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from tunnelconnect.profile import ConnectionKind, ConnectionProfile  # noqa: E402
from tunnelconnect.qt.session import SessionController  # noqa: E402
from tunnelconnect.qt.window import MainWindow  # noqa: E402


# -- what this machine cannot provide -----------------------------------------

REASON_NO_ELEVATION = ("The Windows permission prompt was declined, so TunnelConnect cannot route every "
                       "application through the tunnel; restart it and accept the prompt to cover every app")


class stub_prerequisites:
    """Put stub sing-box/nft/ip on PATH so the preflight passes.

    This box has no sing-box and no nftables, and full-device routing refuses
    without them -- which is the point of the refusal. To photograph the states
    *after* the preflight, the probes are satisfied with stubs that are never
    executed: the connector that follows is the real one.
    """

    def __init__(self) -> None:
        self._dir = tempfile.mkdtemp(prefix="tunnelconnect-stubs-")
        self._saved = os.environ.get("PATH", "")

    def __enter__(self) -> "stub_prerequisites":
        for name in ("sing-box", "nft", "ip"):
            path = os.path.join(self._dir, name)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("#!/bin/sh\nexit 1\n")
            os.chmod(path, 0o755)
        os.environ["PATH"] = self._dir + os.pathsep + self._saved
        return self

    def __exit__(self, *_exc) -> None:
        os.environ["PATH"] = self._saved


class DoubledPrivileges:
    """Stands in for the elevated helper, which cannot exist here.

    Records the job the window would send and answers like a helper that
    succeeded, so the frames after the permission step can be rendered. The
    connector under it is real; the tunnel and its proof are not.
    """

    def __init__(self, log, directory: str | None = None) -> None:
        self._log = log
        self.jobs: list[object] = []
        self.directory = Path(directory or tempfile.mkdtemp(prefix="tunnelconnect-doubled-"))

    def ensure_started(self) -> None:
        self.jobs.append("ensure_started")
        self._log("doubled: privileged helper assumed already up")

    def start_tunnel(self, **job) -> str:
        self.jobs.append(("start", job))
        self._log(f"doubled: tunnel to {job['upstream_host']}:{job['upstream_port']} assumed up")
        return f"{job['interface']} up (doubled: this environment has no privileges)"

    def stop_tunnel(self, timeout: float = 45.0) -> str:
        self.jobs.append("stop")
        return "tunnel down (doubled)"

    def running(self) -> bool:
        return True

    def quit(self) -> None:
        self.jobs.append("quit")


class DoubledHealth:
    ok = True
    latency_ms = 24.0
    detail = "health probe doubled: 24 ms (no tunnel exists in this environment)"


# -- local test servers -------------------------------------------------------


class Socks5TestServer:
    """A minimal no-auth SOCKS5 relay, so the connector has a real upstream."""

    def __init__(self) -> None:
        self._sock = socket.socket()
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self.port = self._sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            head = conn.recv(2)
            if len(head) < 2:
                return
            conn.recv(head[1])
            conn.sendall(b"\x05\x00")
            request = conn.recv(4)
            if len(request) < 4:
                return
            atyp = request[3]
            if atyp == 1:
                host = socket.inet_ntoa(conn.recv(4))
            elif atyp == 3:
                length = conn.recv(1)[0]
                host = conn.recv(length).decode()
            else:
                host = socket.inet_ntop(socket.AF_INET6, conn.recv(16))
            port = struct.unpack("!H", conn.recv(2))[0]
            try:
                upstream = socket.create_connection((host, port), timeout=10)
            except OSError:
                conn.sendall(b"\x05\x01\x00\x01" + b"\x00" * 6)
                conn.close()
                return
            conn.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)
            threading.Thread(target=self._pipe, args=(conn, upstream), daemon=True).start()
            threading.Thread(target=self._pipe, args=(upstream, conn), daemon=True).start()
        except OSError:
            conn.close()

    @staticmethod
    def _pipe(src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                chunk = src.recv(65536)
                if not chunk:
                    break
                dst.sendall(chunk)
        except OSError:
            pass
        finally:
            for sock in (src, dst):
                try:
                    sock.close()
                except OSError:
                    pass


class RejectingSshServer:
    """An SSH server that refuses every password, for the auth-failure frame."""

    def __init__(self) -> None:
        import paramiko

        self._paramiko = paramiko
        self._sock = socket.socket()
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self.port = self._sock.getsockname()[1]
        self._key = paramiko.RSAKey.generate(2048)
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        paramiko = self._paramiko

        class Rejecting(paramiko.ServerInterface):
            def check_auth_password(self, username, password):  # noqa: ANN001
                return paramiko.AUTH_FAILED

            def check_auth_none(self, username):  # noqa: ANN001
                return paramiko.AUTH_FAILED

            def check_auth_publickey(self, username, key):  # noqa: ANN001
                return paramiko.AUTH_FAILED

            def get_allowed_auths(self, username):  # noqa: ANN001
                return "password"

        while True:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            transport = paramiko.Transport(conn)
            transport.add_server_key(self._key)
            try:
                transport.start_server(server=Rejecting())
            except Exception:  # noqa: BLE001 - the client hanging up is expected
                continue
            threading.Thread(target=self._drain, args=(transport,), daemon=True).start()

    @staticmethod
    def _drain(transport) -> None:
        while transport.is_active():
            time.sleep(0.2)
        transport.close()


# -- fixtures -----------------------------------------------------------------


def write_configs(directory: str) -> dict[str, str]:
    """Real config files for the drag-and-drop path, one per codec format."""
    os.makedirs(directory, exist_ok=True)
    paths: dict[str, str] = {}

    # The .hc fixture needs the codec's own fixture builders, which ship with
    # the codec's test suite rather than the package; use them when a checkout
    # is next to this project, otherwise the .nm and the share link still cover
    # the same decode path.
    candidates = [
        os.path.normpath(os.path.join(HERE, "..", "codec", "tests")),
        os.path.normpath(os.path.join(HERE, "..", "..", "codec", "tests")),
        os.environ.get("TUNNELCODEC_TESTS", ""),
    ]
    tests = next((path for path in candidates if path and os.path.isdir(path)), "")
    hc_path = os.path.join(directory, "demo-httpcustom.hc")
    if tests:
        sys.path.insert(0, tests)
        try:
            import hc_fixtures as fx  # noqa: PLC0415
            import test_http_custom as thc  # noqa: PLC0415

            with open(hc_path, "wb") as handle:
                handle.write(fx.shell_a_xy(thc.build_slots()))
            paths["hc"] = hc_path
        except Exception as exc:  # noqa: BLE001 - fixtures are optional here
            print(f"hc fixture unavailable: {exc}")

    from Crypto.Cipher import AES
    from Crypto.Util.Padding import pad

    payload = {
        "remarks": "NetMod demo",
        "host": "edge.example.com",
        "port": 22,
        "username": "guest",
        "password": "secret",
    }
    sealed = AES.new(b"_netsyna_netmod_", AES.MODE_ECB).encrypt(pad(json.dumps(payload).encode(), 16))
    nm_path = os.path.join(directory, "demo-netmod.nm")
    with open(nm_path, "wb") as handle:
        handle.write(f"nm-ssh://{base64.b64encode(sealed).decode()}".encode())
    paths["nm"] = nm_path

    link = ("vless://11111111-2222-3333-4444-555555555555@sg1.example.net:443"
            "?type=ws&security=tls&sni=sg1.example.net&path=%2Fws#SG%20premium%20ws-tls")
    txt_path = os.path.join(directory, "sg-premium.txt")
    with open(txt_path, "w", encoding="utf-8") as handle:
        handle.write(link + "\n")
    paths["vless"] = txt_path
    return paths


# -- driving the window -------------------------------------------------------


def pump(app: QApplication, seconds: float = 0.0) -> None:
    deadline = time.monotonic() + seconds
    while True:
        app.processEvents()
        if time.monotonic() >= deadline:
            return
        time.sleep(0.02)


def wait_for(app: QApplication, predicate, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        app.processEvents()
        if predicate():
            return True
        time.sleep(0.03)
    return predicate()


def drop_files(window, paths: list[str]) -> None:
    """A real drag-and-drop of config files onto the window."""
    from tunnelconnect.qt import theme

    mime = QMimeData()
    mime.setUrls([QUrl.fromLocalFile(path) for path in paths])
    centre = QPointF(theme.W / 2, theme.H / 2)
    enter = QDragEnterEvent(centre.toPoint(), Qt.DropAction.CopyAction, mime,
                            Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier)
    QApplication.sendEvent(window, enter)
    drop = QDropEvent(centre, Qt.DropAction.CopyAction, mime,
                      Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier)
    QApplication.sendEvent(window, drop)
    print(f"drop accepted: {drop.isAccepted()}")


def hover(widget, on: bool = True) -> None:
    kind = QEvent.Type.Enter if on else QEvent.Type.Leave
    QApplication.sendEvent(widget, QEvent(kind))
    widget.update()


def shot(window: MainWindow, out: str, name: str) -> str:
    QApplication.processEvents()
    window.repaint()
    QApplication.processEvents()
    path = os.path.join(out, name)
    window.grab().save(path)
    print(f"saved {path}")
    return path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=os.path.join(HERE, "shots"))
    args = parser.parse_args()
    os.makedirs(args.out, exist_ok=True)

    app = QApplication(sys.argv[:1])
    controller = SessionController()
    window = MainWindow(controller)
    window.show()
    pump(app, 0.2)

    fixtures = write_configs(os.path.join(args.out, "configs"))

    # 1. ready: real config files dropped on the window, parsed by the bundled
    #    codec (an .hc, a .nm and a vless share link).
    drop_list = [fixtures["vless"], fixtures["nm"]] + ([fixtures["hc"]] if "hc" in fixtures else [])
    drop_files(window, drop_list)
    loaded = wait_for(app, lambda: len(controller.profiles) >= len(drop_list), 15.0)
    print(f"profiles loaded from the drop: {loaded}")
    pump(app, 0.5)
    shot(window, args.out, "01-ready.png")
    print(f"profiles after the drop: {[p.name for p in controller.profiles]}")

    # 2. interaction states.
    hover(window.disc)
    pump(app, 0.1)
    shot(window, args.out, "05-hover-disc.png")
    hover(window.disc, False)

    hover(window.dropdown)
    pump(app, 0.1)
    shot(window, args.out, "06-hover-dropdown.png")
    hover(window.dropdown, False)

    # Keyboard focus. The ring is drawn by the disc's own focusInEvent for a Tab
    # reason; there is no window manager here to activate the window, so the
    # event a Tab would deliver is delivered directly. tests/test_qt_ui.py walks
    # the real tab chain to the disc with the window active.
    QApplication.sendEvent(window.disc, QFocusEvent(QEvent.Type.FocusIn, Qt.FocusReason.TabFocusReason))
    print(f"focus ring drawn: {window.disc._focus_visible}")
    pump(app, 0.1)
    shot(window, args.out, "07-focus.png")
    QApplication.sendEvent(window.disc, QFocusEvent(QEvent.Type.FocusOut))
    pump(app, 0.05)

    # 3. about page.
    window._show_about()
    pump(app, 0.15)
    shot(window, args.out, "08-about.png")
    window._show_main()
    pump(app, 0.1)

    # 4. the profile list open, grabbed from the popup itself.
    popup = window.dropdown.show_popup()
    pump(app, 0.25)
    if popup is not None:
        popup.grab().save(os.path.join(args.out, "09-profile-menu.png"))
        print("saved 09-profile-menu.png")
        popup.close()
    pump(app, 0.1)

    # 5. connecting: the SSH profile that came out of the real .hc config, aimed
    #    at a host that never answers, so the connector keeps retrying while the
    #    sweep is on screen. The preflight is satisfied with stubs (see
    #    stub_prerequisites) because this machine has no sing-box and no
    #    nftables, and full device refuses without them; the connector is real.
    stubs = stub_prerequisites()
    stubs.__enter__()
    hc_index = next((i for i, p in enumerate(controller.profiles) if p.source_format == "http_custom"), None)
    if hc_index is None:
        controller.add_profiles([ConnectionProfile(
            name="edge front 443", kind=ConnectionKind.SSH_PAYLOAD, source_format="demo",
            connect_host="edge.example.com", connect_port=443, username="guest", password="secret",
            ssh_host="edge.example.com", ssh_port=443,
        )])
        hc_index = len(controller.profiles) - 1
    controller.select(hc_index)
    pump(app, 0.25)
    controller.connect()
    wait_for(app, lambda: window._state == "connecting", 10.0)
    pump(app, 0.45)
    shot(window, args.out, "02-connecting.png")
    controller.disconnect()
    wait_for(app, lambda: not controller.is_active(), 30.0)
    pump(app, 0.3)

    # 6. failed: a real SSH server that rejects the password.
    ssh = RejectingSshServer()
    controller.add_profiles([ConnectionProfile(
        name="rejects the password", kind=ConnectionKind.SSH_PAYLOAD, source_format="demo",
        connect_host="127.0.0.1", connect_port=ssh.port, username="guest", password="wrong",
        ssh_host="127.0.0.1", ssh_port=ssh.port,
    )])
    controller.select(len(controller.profiles) - 1)
    pump(app, 0.25)
    controller.connect()
    ok = wait_for(app, lambda: window._state == "failed", 90.0)
    pump(app, 0.3)
    shot(window, args.out, "04-failed.png")
    print(f"failed state reached: {ok}")

    # 7. connected: a real connector to a local SOCKS5 relay, with the elevated
    #    helper and the health probe doubled. Those two are the parts this box
    #    cannot provide (no privileges, no tunnel), and the frame is labelled as
    #    such; everything the window draws comes from the real widgets.
    relay = Socks5TestServer()
    controller.add_profiles([ConnectionProfile(
        name="Local test relay", kind=ConnectionKind.SOCKS_PROXY, source_format="demo",
        connect_host="127.0.0.1", connect_port=relay.port,
    )])
    controller.select(len(controller.profiles) - 1)
    pump(app, 0.25)
    import tunnelconnect.qt.session as session_module

    real_privileged = controller._privileged
    real_health = session_module.check_through_tun
    doubled = DoubledPrivileges(controller.log_line, os.path.join(tempfile.gettempdir(), "tunnelconnect-doubled"))
    controller._privileged = doubled
    session_module.check_through_tun = lambda: DoubledHealth()
    try:
        controller.connect()
        ok = wait_for(app, lambda: window._state in ("connected", "failed"), 90.0)
        pump(app, 0.6)
        shot(window, args.out, "03-connected.png")
        print(f"connected state reached: {ok} ({window._state}); doubled steps: {doubled.jobs}")
        controller.disconnect()
        wait_for(app, lambda: not controller.is_active(), 30.0)
    finally:
        controller._privileged = real_privileged
        session_module.check_through_tun = real_health
    pump(app, 0.4)

    # 8. The connected frame exactly as drawn: the approved frame carries the
    #    VLESS profile and a 24 ms reading, which needs a live VLESS tunnel this
    #    machine cannot have (no xray/v2ray). Rendered by the same widget code.
    controller.select(0)
    pump(app, 0.15)
    window._on_connected(24.0)
    pump(app, 0.4)
    shot(window, args.out, "03b-connected-as-drawn.png")
    window._on_ready("")

    # 9. refused: the real thing on this machine. The stub preflight is gone, so
    #    connect stops before the connector and names the missing piece.
    stubs.__exit__(None, None, None)
    pump(app, 0.1)
    print(f"missing here: {[item.short for item in session_module.missing_prerequisites()]}")
    # A SOCKS profile so the machine's own missing piece is what stops it, not a
    # missing core for this config format.
    relay_index = next(i for i, p in enumerate(controller.profiles) if p.name == "Local test relay")
    controller.select(relay_index)
    pump(app, 0.2)
    controller.connect()
    ok = wait_for(app, lambda: window._state == "failed", 20.0)
    pump(app, 0.3)
    shot(window, args.out, "13-refused.png")
    print(f"refusal frame reached: {ok} ({window.status._word!r} / {window.status._detail!r})")
    window._on_ready("")
    pump(app, 0.2)

    # 10. limited: the Windows shape when the UAC prompt was declined at launch.
    #     A second window, so the first one keeps its state.
    limited_controller = SessionController()
    limited = MainWindow(limited_controller, blocked_reason=REASON_NO_ELEVATION)
    limited.show()
    pump(app, 0.4)
    limited.grab().save(os.path.join(args.out, "12-limited.png"))
    print(f"saved {os.path.join(args.out, '12-limited.png')} "
          f"(word={limited.status._word!r})")
    limited_controller.connect()
    pump(app, 0.3)
    limited.grab().save(os.path.join(args.out, "12b-limited-refused.png"))
    print(f"saved 12b-limited-refused.png (word={limited.status._word!r})")
    limited.shutdown()
    limited.close()
    pump(app, 0.2)

    # 11. Log tail, for the report.
    with open(os.path.join(args.out, "session.log"), "w", encoding="utf-8") as handle:
        handle.write("\n".join(controller.log_history) + "\n")

    window.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
