"""Click every control in the real window and report what actually happened.

This is the check that catches a hit-testing or press-ownership bug: each click
is delivered to the window handle, so it goes through Qt's own dispatch to the
child under the pointer, exactly like a real mouse. Nothing here calls a handler
directly.

Run it on a real X display (xvfb is enough):

    xvfb-run -a python3 scripts/qt_clickcheck.py --shots /tmp/click-shots
"""

from __future__ import annotations

import argparse
import os
import sys
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen" if not os.environ.get("DISPLAY") else "xcb")
os.environ.setdefault("XDG_CONFIG_HOME", os.path.join("/tmp", "tunnelconnect-clickcheck"))

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "src"))
sys.path.insert(0, os.path.join(HERE, "src", "tunnelcodec", "src"))

from PySide6.QtCore import QPoint, Qt, QTimer  # noqa: E402
from PySide6.QtTest import QTest  # noqa: E402
from PySide6.QtWidgets import QApplication, QMenu  # noqa: E402

from tunnelconnect.qt.session import SessionController  # noqa: E402
from tunnelconnect.qt.window import MainWindow  # noqa: E402

RESULTS: list[tuple[str, str, bool]] = []


def pump(seconds: float = 0.25) -> None:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        QApplication.processEvents()
        time.sleep(0.01)


def click(window, x: int, y: int, *, settle: float = 0.3) -> None:
    """A real click at window coordinates, dispatched through the window handle."""
    handle = window.windowHandle()
    QTest.mouseClick(handle, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier, QPoint(x, y))
    pump(settle)


def record(name: str, detail: str, ok: bool) -> None:
    RESULTS.append((name, detail, ok))
    print(f"{'PASS' if ok else 'FAIL'}  {name}: {detail}")


def click_expecting_popup(window, x: int, y: int, name: str, shots: str) -> None:
    """Click something that opens a popup, and close it from a timer so exec() returns."""
    seen: list[str] = []

    def inspect() -> None:
        popup = QApplication.activePopupWidget()
        seen.append(type(popup).__name__ if popup else "none")
        if popup is not None:
            popup.grab().save(os.path.join(shots, f"{name}-popup.png"))
            popup.close()

    QTimer.singleShot(350, inspect)
    click(window, x, y, settle=0.1)
    pump(0.3)
    record(name, f"click ({x},{y}) -> popup {seen[0] if seen else 'never opened'}", bool(seen) and seen[0] != "none")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--shots", default=os.path.join("/tmp", "click-shots"))
    args = parser.parse_args()
    os.makedirs(args.shots, exist_ok=True)

    app = QApplication(sys.argv[:1])
    controller = SessionController()
    window = MainWindow(controller)
    window.show()
    pump(0.5)
    print(f"platform={app.platformName()} window={window.width()}x{window.height()}")

    # A press on a button must never reach the header's window-drag handler.
    header_presses: list[int] = []
    original_press = window.header.mousePressEvent

    def spy(event):
        header_presses.append(1)
        original_press(event)

    window.header.mousePressEvent = spy

    # -- menu ---------------------------------------------------------------
    click_expecting_popup(window, 25, 25, "menu", args.shots)
    record("menu press stayed with the button", f"header saw {len(header_presses)} press(es)", not header_presses)

    # -- the main menu carries what the overflow menu used to -----------------
    menu = window._build_menu()
    menu_labels = [action.text() for action in menu.actions() if action.text()]
    record("main menu actions",
           f"menu lists {menu_labels}",
           all(label in menu_labels for label in ("Connect", "Copy logs", "Minimize")))
    record("no overflow button", "header has no dots button", not hasattr(window.header, "more_button"))

    # -- logs ---------------------------------------------------------------
    click(window, 277, 25)
    logs = window._log_window
    visible = bool(logs and logs.isVisible())
    if visible:
        logs.grab().save(os.path.join(args.shots, "logs-window.png"))
    record("logs", f"click (277,25) -> log window visible={visible}", visible)

    # -- about, then the back arrow ----------------------------------------
    window._show_about()
    pump(0.2)
    window.grab().save(os.path.join(args.shots, "about-before-back.png"))
    click(window, 25, 25)
    record("about back arrow", f"click (25,25) -> page index {window.stack.currentIndex()} "
                              f"title {window.header._title!r}", window.stack.currentIndex() == 0)

    # -- dropdown -----------------------------------------------------------
    controller.add_profiles([
        # One profile so the picker has something to show.
        __import__("tunnelconnect.profile", fromlist=["ConnectionProfile"]).ConnectionProfile(
            name="SG premium ws-tls", kind=__import__("tunnelconnect.profile", fromlist=["ConnectionKind"]).ConnectionKind.VLESS,
            source_format="clickcheck", connect_host="sg1.example.net", connect_port=443)
    ])
    pump(0.2)
    # With a config selected the menu grows the destructive item, and it has to
    # be there: deleting the selected config is the only way back to no config.
    with_config = [action.text() for action in window._build_menu().actions() if action.text()]
    record("delete config offered",
           f"with a config selected the menu lists {with_config}",
           "Delete config…" in with_config)
    click_expecting_popup(window, 170, 157, "dropdown", args.shots)

    # -- header drag still available, and the double click is harmless ------
    before = window.pos()
    click(window, 170, 8)
    QTest.mouseDClick(window.windowHandle(), Qt.MouseButton.LeftButton,
                      Qt.KeyboardModifier.NoModifier, QPoint(170, 8))
    pump(0.2)
    record("header background drag", f"click and double click on the bar, window at {window.pos().toTuple()} "
                                     f"(was {before.toTuple()}), still visible={window.isVisible()}",
           window.isVisible())

    # -- pressed state ------------------------------------------------------
    handle = window.windowHandle()
    QTest.mousePress(handle, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier, QPoint(277, 25))
    pump(0.2)
    window.grab().save(os.path.join(args.shots, "logs-button-pressed.png"))
    pressed_visible = window.header.logs_button._pressed
    QTest.mouseRelease(handle, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier, QPoint(277, 25))
    pump(0.2)
    if window._log_window is not None:
        window._log_window.close()
        pump(0.1)
    record("pressed state", f"press on (277,25) drew the pressed fill={pressed_visible}", pressed_visible)

    # -- close --------------------------------------------------------------
    window.grab().save(os.path.join(args.shots, "before-close.png"))
    click(window, 313, 25)
    record("close", f"click (313,25) -> visible={window.isVisible()} log window closed="
                    f"{window._log_window is None}", not window.isVisible())

    if window.isVisible():
        # Last resort so the script cannot hang on a window that will not close.
        window.close()
        pump(0.2)

    # -- close with the tunnel up hides instead of quitting -------------------
    busy_controller = SessionController()
    busy = MainWindow(busy_controller)
    busy_controller.is_active = lambda: True  # stand in for a running tunnel
    busy.show()
    pump(0.4)
    click(busy, 313, 25, settle=0.1)
    pump(0.3)
    record("close hides while connected",
           f"click (313,25) with a tunnel up -> visible={busy.isVisible()}",
           not busy.isVisible())
    busy._quitting = True
    busy.close()
    pump(0.2)

    # The real question behind "close does nothing": does closing end the event
    # loop, and therefore the process? Run a second window and let it be closed.
    second = MainWindow(SessionController())
    second.show()
    pump(0.4)
    QTimer.singleShot(300, lambda: click(second, 313, 25, settle=0.05))
    QTimer.singleShot(3000, app.quit)  # watchdog only: if close works, this never fires
    started = time.monotonic()
    app.exec()
    elapsed = time.monotonic() - started
    record("event loop ends on close", f"exec() returned after {elapsed:.2f}s "
                                       f"(watchdog would have taken 3.00s)", elapsed < 1.5)

    failures = [row for row in RESULTS if not row[2]]
    print(f"\n{len(RESULTS) - len(failures)}/{len(RESULTS)} controls behave as drawn")
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
