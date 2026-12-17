from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

# Tests must never read or write the real user profile list.
os.environ.setdefault("XDG_CONFIG_HOME", os.path.join(tempfile.gettempdir(), "tunnelconnect-tests"))

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "src" / "tunnelcodec" / "src"))
