#!/usr/bin/env bash
# Build the Linux AppImage locally, the same way .github/workflows/release.yml
# does it in CI: lockfile dependencies, verified cores, PyInstaller, AppImage.
#
#   scripts/build-appimage.sh
#
# Needs: uv, curl, and a machine that can run PyInstaller for Linux. No root.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_VERSION="${PYTHON_VERSION:-3.10}"   # the lockfile floor
cd "${ROOT_DIR}"

# --reinstall-package: a local rebuild of the same version must not reuse a
# cached wheel of the previous source.
uv sync --frozen --group build --no-editable --python "${PYTHON_VERSION}" --reinstall-package tunnelconnect
.venv/bin/python scripts/fetch-cores.py --platform linux-x64
.venv/bin/python -m PyInstaller --noconfirm --distpath dist --workpath build \
  packaging/pyinstaller/tunnelconnect.spec
./dist/TunnelConnect/TunnelConnect --selftest
bash packaging/appimage/build-appimage.sh
