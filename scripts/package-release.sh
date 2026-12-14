#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

if [[ $# -gt 1 ]]; then
    echo "usage: $0 [version]" >&2
    exit 2
fi

if [[ $# -eq 1 && -n "$1" ]]; then
    VERSION="$1"
else
    CARGO_VERSION="$(awk -F'"' '/^version[[:space:]]*=/ { print $2; exit }' Cargo.toml)"
    VERSION="v${CARGO_VERSION:-0.1.0}"
fi

ARCH="$(uname -m)"
APP_NAME="MyVPN"
APP_DIR="${ROOT_DIR}/target/release/${APP_NAME}.app"
DIST_DIR="${ROOT_DIR}/dist"
BASE_NAME="${APP_NAME}-${VERSION}-macos-${ARCH}"
DMG_PATH="${DIST_DIR}/${BASE_NAME}.dmg"
ZIP_PATH="${DIST_DIR}/${BASE_NAME}.zip"
SUMS_PATH="${DIST_DIR}/SHA256SUMS.txt"

echo "Packaging ${APP_NAME} ${VERSION} (${ARCH})..."
MYVPN_VERSION="${VERSION#v}" "${SCRIPT_DIR}/bundle-macos.sh"

# Verify the app bundle looks complete before archiving.
for required in \
    "${APP_DIR}/Contents/Info.plist" \
    "${APP_DIR}/Contents/MacOS/myvpn-tray" \
    "${APP_DIR}/Contents/MacOS/myvpn" \
    "${APP_DIR}/Contents/Resources/AppIcon.icns"
do
    if [[ ! -f "${required}" ]]; then
        echo "error: expected bundle file missing: ${required}" >&2
        exit 1
    fi
done

if [[ ! -x "${APP_DIR}/Contents/MacOS/myvpn-tray" || ! -x "${APP_DIR}/Contents/MacOS/myvpn" ]]; then
    echo "error: bundled executables are missing execute permissions" >&2
    exit 1
fi

mkdir -p "${DIST_DIR}"
rm -f "${DMG_PATH}" "${ZIP_PATH}" "${SUMS_PATH}"

# 1. Create drag-to-Applications DMG using built-in hdiutil.
STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "${STAGE_DIR}"' EXIT

ditto "${APP_DIR}" "${STAGE_DIR}/${APP_NAME}.app"
ln -s /Applications "${STAGE_DIR}/Applications"

echo "Creating ${DMG_PATH}..."
hdiutil create \
    -volname "${APP_NAME} ${VERSION}" \
    -srcfolder "${STAGE_DIR}" \
    -ov \
    -format UDZO \
    "${DMG_PATH}" >/dev/null

# 2. Create macOS-safe zip archive preserving bundle metadata and permissions.
echo "Creating ${ZIP_PATH}..."
ditto -c -k --sequesterRsrc --keepParent "${APP_DIR}" "${ZIP_PATH}"

# 3. Generate SHA-256 checksums for release artifacts.
echo "Writing ${SUMS_PATH}..."
(
    cd "${DIST_DIR}"
    shasum -a 256 "$(basename "${DMG_PATH}")" "$(basename "${ZIP_PATH}")" > "${SUMS_PATH}"
)

echo ""
echo "Release artifacts ready in ${DIST_DIR}:"
ls -lh "${DMG_PATH}" "${ZIP_PATH}" "${SUMS_PATH}"
echo ""
cat "${SUMS_PATH}"
