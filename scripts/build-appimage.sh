#!/usr/bin/env bash
# Build the Linux AppImage locally, the same way .github/workflows/release.yml
# does it in CI: lockfile dependencies, verified cores, PyInstaller, AppImage.
#
#   scripts/build-appimage.sh
#
# Needs: uv, curl, xvfb (the packaged image is started once without a display),
# and a machine that can run PyInstaller for Linux. No root.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_VERSION="${PYTHON_VERSION:-3.10}"   # the lockfile floor
# The version lives in one place: the package itself.
VERSION="$(sed -n 's/^__version__ = "\([^"]*\)".*/\1/p' "${ROOT_DIR}/src/tunnelconnect/__init__.py" | head -1)"
IMAGE="${ROOT_DIR}/TunnelConnect-${VERSION}-x86_64.AppImage"
cd "${ROOT_DIR}"

# --reinstall-package: a local rebuild of the same version must not reuse a
# cached wheel of the previous source.
uv sync --frozen --group build --extra ehi --no-editable --python "${PYTHON_VERSION}" --reinstall-package tunnelconnect
.venv/bin/python scripts/fetch-cores.py --platform linux-x64
.venv/bin/python -m PyInstaller --noconfirm --distpath dist --workpath build \
  packaging/pyinstaller/tunnelconnect.spec
./dist/TunnelConnect/TunnelConnect --selftest
# The codec's command line travels with the same executable: this proves the
# frozen build still answers to it, and that a command never opens a window.
./dist/TunnelConnect/TunnelConnect formats | grep -q slipnet || {
  echo "the built app did not answer its codec command line (formats)" >&2
  exit 1
}
bash packaging/appimage/build-appimage.sh "${ROOT_DIR}/dist/TunnelConnect" "${IMAGE}"

# Start the window from the packaged file rather than from dist/: what a user
# gets is the image, and this is the step that proves its own Qt platform plugin
# loads with the libraries the image carries. The image's AppRun puts those
# first on the library path, the same way a launch does.
command -v xvfb-run >/dev/null 2>&1 || {
  echo "xvfb-run is missing, so the packaged image cannot be started here;" \
       "install xvfb to run this check" >&2
  exit 1
}
PROOF_DIR="$(mktemp -d)"
trap 'rm -rf "${PROOF_DIR}"' EXIT
( cd "${PROOF_DIR}" && "${IMAGE}" --appimage-extract >/dev/null )
xvfb-run -a env QT_QPA_PLATFORM=xcb "${PROOF_DIR}/squashfs-root/AppRun" --smoke \
  > "${PROOF_DIR}/smoke.log" 2>&1 || true
cat "${PROOF_DIR}/smoke.log"
grep -q 'smoke: window built' "${PROOF_DIR}/smoke.log" || {
  echo "the packaged image did not build its window" >&2
  exit 1
}
