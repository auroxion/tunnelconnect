"""tunnelconnect -- a minimal GTK4/libadwaita VPN connector.

Decrypts HTTP Custom / EHI / NPVT / SSC / Dark Tunnel configs with
``tunnelcodec``, or imports VMess/VLESS/Trojan share links and JSON
directly, and connects using them.
"""

from __future__ import annotations

__version__ = "1.1.0"   # the only copy: pyproject.toml reads it (see [tool.setuptools.dynamic])
