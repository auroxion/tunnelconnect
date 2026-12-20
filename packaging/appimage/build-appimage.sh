#!/usr/bin/env bash
# Wrap a PyInstaller build into an AppImage.
#
#   packaging/appimage/build-appimage.sh [dist-folder] [output.AppImage]
#
# The frozen folder already carries Python, Qt and the cores, so this only adds
# the AppImage furniture: AppRun, the desktop entry, the icon, and the X11
# libraries Qt's xcb plugin links but a desktop does not always have. No network
# access is needed beyond downloading appimagetool itself, which is cached under
# .cache/.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DIST_DIR="${1:-${ROOT_DIR}/dist/TunnelConnect}"
# The version lives in one place: the package itself.
VERSION="${VERSION:-$(sed -n 's/^__version__ = "\([^"]*\)".*/\1/p' "${ROOT_DIR}/src/tunnelconnect/__init__.py" | head -1)}"
ARCH="${ARCH:-x86_64}"
OUTPUT="${2:-${ROOT_DIR}/TunnelConnect-${VERSION}-${ARCH}.AppImage}"
WORK_DIR="${ROOT_DIR}/.appimage-build"
APP_DIR="${WORK_DIR}/TunnelConnect.AppDir"

if [ ! -x "${DIST_DIR}/TunnelConnect" ]; then
  echo "No frozen build at ${DIST_DIR}/TunnelConnect; run the PyInstaller step first" >&2
  exit 1
fi
if [ ! -d "${DIST_DIR}/cores" ]; then
  echo "${DIST_DIR}/cores is missing: the image would need a core from the host" >&2
  exit 1
fi

rm -rf "${WORK_DIR}"
mkdir -p "${APP_DIR}/usr/lib" "${APP_DIR}/usr/bin" \
  "${APP_DIR}/usr/share/applications" "${APP_DIR}/usr/share/metainfo" \
  "${APP_DIR}/usr/share/icons/hicolor/512x512/apps"

cp -a "${DIST_DIR}" "${APP_DIR}/usr/lib/tunnelconnect"
ln -s ../lib/tunnelconnect/TunnelConnect "${APP_DIR}/usr/bin/tunnelconnect"

cp "${ROOT_DIR}/packaging/appimage/AppRun" "${APP_DIR}/AppRun"
chmod +x "${APP_DIR}/AppRun"
cp "${ROOT_DIR}/packaging/desktop/tunnelconnect.desktop" "${APP_DIR}/usr/share/applications/"
# What a config file is, so a file manager that knows the image offers
# TunnelConnect in "Open with" for one. This only describes the type: nothing
# here makes TunnelConnect the default handler for anything.
mkdir -p "${APP_DIR}/usr/share/mime/packages"
cp "${ROOT_DIR}/packaging/mime/dev.tunnelconnect.config.xml" "${APP_DIR}/usr/share/mime/packages/"
if command -v update-mime-database >/dev/null 2>&1; then
  update-mime-database "${APP_DIR}/usr/share/mime"
else
  echo "warning: update-mime-database is not on this host, so the image ships the" \
       "MIME definition without a compiled cache" >&2
fi
cp "${ROOT_DIR}/packaging/desktop/dev.tunnelconnect.App.metainfo.xml" "${APP_DIR}/usr/share/metainfo/"
cp "${ROOT_DIR}/packaging/icons/dev.tunnelconnect.App.png" \
  "${APP_DIR}/usr/share/icons/hicolor/512x512/apps/dev.tunnelconnect.App.png"
# Everything the app carries a licence for travels with the image, in the place
# a desktop looks for it: ours, the bundled cores' own texts, and where their
# source is.
mkdir -p "${APP_DIR}/usr/share/licenses/tunnelconnect"
cp -a "${DIST_DIR}/licenses/." "${APP_DIR}/usr/share/licenses/tunnelconnect/"
# appimagetool looks for the entry and the icon at the AppDir root.
cp "${ROOT_DIR}/packaging/desktop/tunnelconnect.desktop" "${APP_DIR}/dev.tunnelconnect.App.desktop"
cp "${ROOT_DIR}/packaging/icons/dev.tunnelconnect.App.png" "${APP_DIR}/dev.tunnelconnect.App.png"
cp "${ROOT_DIR}/packaging/icons/dev.tunnelconnect.App.png" "${APP_DIR}/.DirIcon"
cp "${ROOT_DIR}/packaging/icons/dev.tunnelconnect.App.svg" "${APP_DIR}/dev.tunnelconnect.App.svg"

# Qt's xcb platform plugin links these, and a desktop does not reliably have
# them: a minimal install has none, and Qt then refuses to load the plugin, so
# the window never opens. The image carries them, which is why the build host
# has to have them first - PyInstaller can only collect what it can resolve.
XCB_LIBRARIES="
libxcb-cursor.so.0
libxcb-icccm.so.4
libxcb-image.so.0
libxcb-keysyms.so.1
libxcb-render-util.so.0
libxcb-shape.so.0
libxcb-util.so.1
libxcb-xkb.so.1
libxkbcommon-x11.so.0
"
absent=""
for library in ${XCB_LIBRARIES}; do
  # PyInstaller already puts a dependency it could resolve next to the app.
  if [ -n "$(find "${APP_DIR}/usr/lib/tunnelconnect" -name "${library}" -print -quit)" ]; then
    continue
  fi
  # grep -m1 stops early, so the pipe is closed under `pipefail`; tolerate that.
  source_path="$(ldconfig -p 2>/dev/null | grep -m1 " ${library} " | awk '{print $NF}' || true)"
  if [ -n "${source_path}" ] && [ -e "${source_path}" ]; then
    cp -L "${source_path}" "${APP_DIR}/usr/lib/"
    echo "bundled ${library} from ${source_path}"
  else
    absent="${absent} ${library}"
  fi
done
if [ -n "${absent}" ]; then
  {
    echo "the Qt xcb plugin needs these and this host cannot supply them:${absent}"
    echo "Install them here and build again; the image, not the user, carries them:"
    echo "  sudo apt-get install libxcb-cursor0 libxcb-icccm4 libxcb-image0 libxcb-keysyms1" \
         "libxcb-render-util0 libxcb-shape0 libxcb-util1 libxcb-xkb1 libxkbcommon-x11-0"
  } >&2
  exit 1
fi

TOOL="${WORK_DIR}/appimagetool"
if [ ! -x "${TOOL}" ]; then
  mkdir -p "${WORK_DIR}"
  curl -fsSL "https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-${ARCH}.AppImage" -o "${TOOL}"
  chmod +x "${TOOL}"
fi

# appimagetool refuses a file the running user alone can read; a build host can
# carry such modes, so make the tree readable before packaging.
chmod -R a+rX "${APP_DIR}"

# The tool is itself an AppImage and needs FUSE to mount; extracting it is the
# supported way to run it in a container.
export APPIMAGE_EXTRACT_AND_RUN=1
export ARCH
rm -f "${OUTPUT}"
"${TOOL}" --no-appstream "${APP_DIR}" "${OUTPUT}"
printf 'Built %s (%s)\n' "${OUTPUT}" "$(du -h "${OUTPUT}" | cut -f1)"
