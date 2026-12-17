"""Frozen entry point for the privileged helper.

On Windows this is the executable that carries ``requireAdministrator`` in its
manifest (``packaging/windows/helper.manifest``); the window stays unelevated.
On Linux the helper is this same frozen binary started through pkexec with
``--session-dir``.
"""

import sys

from tunnelconnect.privileged import main

sys.exit(main(sys.argv[1:]))
