"""Frozen entry point for the privileged helper.

On Windows this is the executable that carries ``requireAdministrator`` in its
manifest (``packaging/windows/helper.manifest``); the window stays unelevated.
On Linux the helper is the same frozen binary started through pkexec with the
``--privileged-helper`` flag, which tells it to run the helper loop instead of
the GUI.
"""

import sys

from tunnelconnect.privileged import main

sys.exit(main(sys.argv[1:]))
