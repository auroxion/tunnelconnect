"""Live traffic through the tunnel, read from the tunnel's own interface.

Only the TUN device's counters are read, so what the window shows is what went
through the VPN, not everything the machine did while it was connected. The
counters are the operating system's, which means they cover every application
and every protocol the tunnel carries, without the app having to sit in the
data path.

Nothing here raises: a counter that cannot be read returns None, and the window
shows that instead of a number it made up.
"""

from __future__ import annotations

import sys
import time
from collections.abc import Callable
from dataclasses import dataclass

from tunnelconnect.tun import TUN_INTERFACE, windows_interface_index

#: How often the window asks for a reading.
SAMPLE_SECONDS = 1.0

_WRAP_32 = 1 << 32


@dataclass(frozen=True)
class TrafficSample:
    """Bytes per second, as last measured."""

    down: int
    up: int


def format_rate(bytes_per_second: int) -> str:
    """A rate the way a person reads it: ``12.4 kB/s``, ``1.1 MB/s``."""
    if bytes_per_second < 0:
        bytes_per_second = 0
    if bytes_per_second < 1024:
        return f"{bytes_per_second} B/s"
    if bytes_per_second < 1024 * 1024:
        return f"{bytes_per_second / 1024:.1f} kB/s"
    return f"{bytes_per_second / (1024 * 1024):.1f} MB/s"


def format_sample(sample: TrafficSample | None) -> str:
    """The one line the window draws, download first."""
    if sample is None:
        return "↓ —    ↑ —"
    return f"↓ {format_rate(sample.down)}    ↑ {format_rate(sample.up)}"


def read_counters(interface: str = TUN_INTERFACE) -> tuple[int, int] | None:
    """``(received, sent)`` bytes since the interface appeared, or None."""
    if sys.platform == "win32":
        return _read_windows(interface)
    return _read_linux(interface)


def _read_linux(interface: str) -> tuple[int, int] | None:
    base = f"/sys/class/net/{interface}/statistics"
    try:
        with open(f"{base}/rx_bytes", encoding="ascii") as handle:
            received = int(handle.read().strip())
        with open(f"{base}/tx_bytes", encoding="ascii") as handle:
            sent = int(handle.read().strip())
    except (OSError, ValueError):
        return None
    return received, sent


# -- Windows: the IP Helper API, no console program and no extra package ------

_IF_ROW: object | None = None
_IPHLPAPI: object | None = None

_MAX_INTERFACE_NAME_LEN = 256
_MAXLEN_PHYSADDR = 8
_MAXLEN_IFDESCR = 256


def _if_row_struct():
    """``MIB_IFROW``, as far as the byte counters.

    The row is fixed-size, and every field here is a DWORD or a byte array, so
    the layout has no padding to get wrong. It is declared only as far as the
    counters that are read; the API fills the whole row into the buffer.
    """
    global _IF_ROW
    if _IF_ROW is None:
        import ctypes
        import ctypes.wintypes as wintypes

        class _IfRow(ctypes.Structure):
            _fields_ = [
                ("wszName", wintypes.WCHAR * _MAX_INTERFACE_NAME_LEN),
                ("dwIndex", wintypes.DWORD),
                ("dwType", wintypes.DWORD),
                ("dwMtu", wintypes.DWORD),
                ("dwSpeed", wintypes.DWORD),
                ("dwPhysAddrLen", wintypes.DWORD),
                ("bPhysAddr", ctypes.c_ubyte * _MAXLEN_PHYSADDR),
                ("dwAdminStatus", wintypes.DWORD),
                ("dwOperStatus", wintypes.DWORD),
                ("dwLastChange", wintypes.DWORD),
                ("dwInOctets", wintypes.DWORD),
                ("dwInUcastPkts", wintypes.DWORD),
                ("dwInNUcastPkts", wintypes.DWORD),
                ("dwInDiscards", wintypes.DWORD),
                ("dwInErrors", wintypes.DWORD),
                ("dwInUnknownProtos", wintypes.DWORD),
                ("dwOutOctets", wintypes.DWORD),
                ("dwOutUcastPkts", wintypes.DWORD),
                ("dwOutNUcastPkts", wintypes.DWORD),
                ("dwOutDiscards", wintypes.DWORD),
                ("dwOutErrors", wintypes.DWORD),
                ("dwOutQLen", wintypes.DWORD),
                ("dwDescrLen", wintypes.DWORD),
                ("bDescr", ctypes.c_ubyte * _MAXLEN_IFDESCR),
            ]

        _IF_ROW = _IfRow
    return _IF_ROW


def _iphlpapi():
    global _IPHLPAPI
    if _IPHLPAPI is None:
        import ctypes

        library = ctypes.WinDLL("iphlpapi.dll")  # type: ignore[attr-defined]
        library.GetIfEntry.argtypes = [ctypes.c_void_p]
        library.GetIfEntry.restype = ctypes.c_ulong
        _IPHLPAPI = library
    return _IPHLPAPI


def _read_windows(interface: str) -> tuple[int, int] | None:
    """The adapter's counters.

    ``GetIfEntry`` reports 32-bit octet counts, so a reading can go backwards
    after 4 GB; the meter turns that wrap into the real difference rather than
    a spike. Any failure is "no reading", never a guessed number.
    """
    index, _why = windows_interface_index(interface)
    if index is None:
        return None
    try:
        import ctypes

        row = _if_row_struct()()
        row.dwIndex = int(index)
        if int(_iphlpapi().GetIfEntry(ctypes.byref(row))) != 0:
            return None
        return int(row.dwInOctets), int(row.dwOutOctets)
    except (OSError, AttributeError, TypeError, ValueError):
        return None


def _delta(current: int, previous: int) -> int:
    """The growth between two readings, tolerating a 32-bit wrap."""
    if current >= previous:
        return current - previous
    if previous >= _WRAP_32 // 2 and current < _WRAP_32 // 2:
        return (current - previous) + _WRAP_32
    # Not a wrap: the interface was recreated and its counters started again.
    # Reporting the difference would be a spike the size of a whole download.
    return 0


class TrafficMeter:
    """Turn successive counter readings into bytes per second."""

    def __init__(
        self,
        reader: Callable[[], tuple[int, int] | None] = read_counters,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._reader = reader
        self._clock = clock
        self._last: tuple[int, int] | None = None
        self._last_at = 0.0

    def start(self) -> None:
        """Take a baseline, so the first sample is a rate and not a total."""
        self._last = None
        self._last_at = 0.0
        self._baseline()

    def stop(self) -> None:
        self._last = None
        self._last_at = 0.0

    def _baseline(self) -> None:
        current = self._reader()
        if current is not None:
            self._last = current
            self._last_at = self._clock()

    def sample(self) -> TrafficSample | None:
        """Bytes per second since the last sample, or None if unreadable."""
        current = self._reader()
        now = self._clock()
        if current is None:
            self._last = None
            return None
        if self._last is None or self._last_at <= 0.0:
            self._last = current
            self._last_at = now
            return TrafficSample(0, 0)
        elapsed = now - self._last_at
        if elapsed <= 0.0:
            return TrafficSample(0, 0)
        down = _delta(current[0], self._last[0])
        up = _delta(current[1], self._last[1])
        self._last = current
        self._last_at = now
        return TrafficSample(int(down / elapsed), int(up / elapsed))
