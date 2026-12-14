#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

APP_NAME="MyVPN"
BUNDLE_ID="com.myvpn.tray"
RAW_VERSION="${MYVPN_VERSION:-0.1.0}"
VERSION="${RAW_VERSION#v}"
APP_DIR="${ROOT_DIR}/target/release/${APP_NAME}.app"
MACOS_DIR="${APP_DIR}/Contents/MacOS"
RESOURCES_DIR="${APP_DIR}/Contents/Resources"

echo "Building myvpn-cli and myvpn-tray (release)..."
cargo build --release -p myvpn-cli -p myvpn-tray

echo "Packaging ${APP_DIR}..."
rm -rf "${APP_DIR}"
mkdir -p "${MACOS_DIR}" "${RESOURCES_DIR}"

cp "${ROOT_DIR}/target/release/myvpn-tray" "${MACOS_DIR}/myvpn-tray"
cp "${ROOT_DIR}/target/release/myvpn" "${MACOS_DIR}/myvpn"
chmod 755 "${MACOS_DIR}/myvpn-tray" "${MACOS_DIR}/myvpn"

# Generate crisp dark-slate + cyan shield AppIcon.icns using built-in sips & iconutil
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT
ICONSET_DIR="${TMP_DIR}/AppIcon.iconset"
mkdir -p "${ICONSET_DIR}"

MASTER_PNG="${ICONSET_DIR}/icon_512x512@2x.png"
"${MACOS_DIR}/myvpn-tray" --render-app-icon "${MASTER_PNG}"

for spec in \
    "16 icon_16x16.png" \
    "32 icon_16x16@2x.png" \
    "32 icon_32x32.png" \
    "64 icon_32x32@2x.png" \
    "128 icon_128x128.png" \
    "256 icon_128x128@2x.png" \
    "256 icon_256x256.png" \
    "512 icon_256x256@2x.png" \
    "512 icon_512x512.png"
do
    size="${spec%% *}"
    filename="${spec#* }"
    sips -z "${size}" "${size}" "${MASTER_PNG}" --out "${ICONSET_DIR}/${filename}" >/dev/null
done

iconutil -c icns "${ICONSET_DIR}" -o "${RESOURCES_DIR}/AppIcon.icns"

cat > "${APP_DIR}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>${APP_NAME}</string>
    <key>CFBundleExecutable</key>
    <string>myvpn-tray</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>${BUNDLE_ID}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>${APP_NAME}</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${VERSION}</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
EOF

echo ""
echo "Bundled: ${APP_DIR}"
echo "Launch:  open \"${APP_DIR}\""
echo "Install: cp -R \"${APP_DIR}\" /Applications/"
