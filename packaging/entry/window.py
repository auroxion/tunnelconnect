"""Frozen entry point for the window.

PyInstaller needs a file to point at; the app is normally started as a module.
``--selftest`` works here too, so a built artefact can report what it carries
without opening a window.
"""

import sys

from tunnelconnect.qt.app import run

sys.exit(run(sys.argv))
