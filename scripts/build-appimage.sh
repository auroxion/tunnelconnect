#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${1:-$(sed -n 's/^version = "\([^"]*\)"/\1/p' "${ROOT_DIR}/pyproject.toml" | head -1)}"
ARCH="${ARCH:-x86_64}"
XRAY_VERSION="${XRAY_VERSION:-v25.9.5}"
V2RAY_VERSION="${V2RAY_VERSION:-v5.38.0}"
SING_BOX_VERSION="${SING_BOX_VERSION:-1.11.14}"
WORK_DIR="${ROOT_DIR}/.appimage-build"
APP_DIR="${WORK_DIR}/TunnelConnect.AppDir"
APPIMAGE_TOOL="${WORK_DIR}/appimagetool"

rm -rf "${WORK_DIR}"
mkdir -p "${APP_DIR}/usr/lib/tunnelconnect" "${APP_DIR}/usr/bin" \
  "${APP_DIR}/usr/share/applications" "${APP_DIR}/usr/share/metainfo" \
  "${APP_DIR}/usr/share/icons/hicolor/512x512/apps" \
  "${APP_DIR}/usr/share/icons/hicolor/scalable/apps"

for command in curl unzip linuxdeploy; do
  if ! command -v "${command}" >/dev/null 2>&1; then
    echo "Missing build dependency: ${command}" >&2
    exit 1
  fi
done

# Bundle Python-level runtimes, including Paramiko SSH and optional EHI support.
python3 -m venv --copies "${APP_DIR}/usr/lib/tunnelconnect"
"${APP_DIR}/usr/lib/tunnelconnect/bin/python" -m pip install --upgrade pip wheel
"${APP_DIR}/usr/lib/tunnelconnect/bin/python" -m pip install "${ROOT_DIR}[ehi]"

# Bundle Xray for VMess/VLESS/Trojan profiles. The binary is placed in the
# AppImage's usr/bin so AppRun and the connector find it before host binaries.
case "${ARCH}" in
  x86_64) XRAY_ARCH="64" ;;
  aarch64) XRAY_ARCH="arm64-v8a" ;;
  armhf) XRAY_ARCH="arm32-v7a" ;;
  *) echo "Unsupported ARCH for bundled Xray: ${ARCH}" >&2; exit 1 ;;
esac
XRAY_ARCHIVE="${WORK_DIR}/xray.zip"
curl -fsSL "https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}/Xray-linux-${XRAY_ARCH}.zip" \
  -o "${XRAY_ARCHIVE}"
unzip -q "${XRAY_ARCHIVE}" xray -d "${APP_DIR}/usr/bin"
chmod +x "${APP_DIR}/usr/bin/xray"

case "${ARCH}" in
  x86_64) V2RAY_ARCH="64" ;;
  aarch64) V2RAY_ARCH="arm64-v8a" ;;
  armhf) V2RAY_ARCH="arm32-v7a" ;;
esac
V2RAY_ARCHIVE="${WORK_DIR}/v2ray.zip"
curl -fsSL "https://github.com/v2fly/v2ray-core/releases/download/${V2RAY_VERSION}/v2ray-linux-${V2RAY_ARCH}.zip" \
  -o "${V2RAY_ARCHIVE}"
unzip -q "${V2RAY_ARCHIVE}" v2ray -d "${APP_DIR}/usr/bin"
chmod +x "${APP_DIR}/usr/bin/v2ray"

case "${ARCH}" in
  x86_64) SING_BOX_ARCH="amd64" ;;
  aarch64) SING_BOX_ARCH="arm64" ;;
  armhf) SING_BOX_ARCH="armv7" ;;
esac
SING_BOX_ARCHIVE="${WORK_DIR}/sing-box.tar.gz"
curl -fsSL "https://github.com/SagerNet/sing-box/releases/download/v${SING_BOX_VERSION}/sing-box-${SING_BOX_VERSION}-linux-${SING_BOX_ARCH}.tar.gz" \
  -o "${SING_BOX_ARCHIVE}"
tar -xzf "${SING_BOX_ARCHIVE}" -C "${WORK_DIR}"
cp "${WORK_DIR}/sing-box-${SING_BOX_VERSION}-linux-${SING_BOX_ARCH}/sing-box" "${APP_DIR}/usr/bin/sing-box"
chmod +x "${APP_DIR}/usr/bin/sing-box"

cp "${ROOT_DIR}/packaging/appimage/AppRun" "${APP_DIR}/AppRun"
chmod +x "${APP_DIR}/AppRun"
cp "${ROOT_DIR}/packaging/aur/tunnelconnect.desktop" "${APP_DIR}/usr/share/applications/"
cp "${ROOT_DIR}/packaging/aur/dev.tunnelconnect.App.metainfo.xml" "${APP_DIR}/usr/share/metainfo/"
cp "${ROOT_DIR}/packaging/icons/dev.tunnelconnect.App.png" \
  "${APP_DIR}/usr/share/icons/hicolor/512x512/apps/dev.tunnelconnect.App.png"
cp "${ROOT_DIR}/packaging/icons/dev.tunnelconnect.App.svg" \
  "${APP_DIR}/usr/share/icons/hicolor/scalable/apps/dev.tunnelconnect.App.svg"
cp "${ROOT_DIR}/packaging/icons/dev.tunnelconnect.App.png" "${APP_DIR}/dev.tunnelconnect.App.png"

# Deploy the native GTK/libadwaita libraries used by PyGObject. Typelibs and
# schemas are copied from the build host because they are not Python packages.
GTK_LIB="$(ldconfig -p | awk '/libgtk-4\.so\.1/{print $NF; exit}')"
ADW_LIB="$(ldconfig -p | awk '/libadwaita-1\.so\.0/{print $NF; exit}')"
if [ -z "${GTK_LIB}" ] || [ -z "${ADW_LIB}" ]; then
  echo "Could not find GTK4 and libadwaita libraries for AppImage bundling" >&2
  exit 1
fi
linuxdeploy --appdir "${APP_DIR}" \
  --library "${GTK_LIB}" \
  --library "${ADW_LIB}" \
  --custom-apprun "${ROOT_DIR}/packaging/appimage/AppRun"

AYATANA_LIB="$(ldconfig -p | awk '/libayatana-appindicator3\.so/{print $NF; exit}')"
if [ -n "${AYATANA_LIB}" ]; then
  linuxdeploy --appdir "${APP_DIR}" --library "${AYATANA_LIB}"
fi

for typelib in Gtk-4.0 Gdk-4.0 Gio-2.0 GLib-2.0 Adw-1 AyatanaAppIndicator3-0.1; do
  source_typelib="$(find /usr/lib /usr/lib64 -path "*/girepository-1.0/${typelib}.typelib" -print -quit 2>/dev/null || true)"
  if [ -n "${source_typelib}" ]; then
    mkdir -p "${APP_DIR}/usr/lib/girepository-1.0"
    cp "${source_typelib}" "${APP_DIR}/usr/lib/girepository-1.0/"
  fi
done

if ! command -v appimagetool >/dev/null 2>&1; then
  url="https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-${ARCH}.AppImage"
  curl -fsSL "${url}" -o "${APPIMAGE_TOOL}"
  chmod +x "${APPIMAGE_TOOL}"
else
  APPIMAGE_TOOL="$(command -v appimagetool)"
fi

ARCH="${ARCH}" "${APPIMAGE_TOOL}" "${APP_DIR}" \
  "${ROOT_DIR}/TunnelConnect-${VERSION}-${ARCH}.AppImage"
printf 'Built %s\n' "${ROOT_DIR}/TunnelConnect-${VERSION}-${ARCH}.AppImage"
