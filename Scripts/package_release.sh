#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist"
ARCH_MODE="universal"
SIGN_IDENTITY="${SIGN_IDENTITY:--}"
NOTARY_PROFILE="${NOTARY_PROFILE:-}"
GITHUB_OWNER="${GITHUB_OWNER:-<owner>}"

usage() {
    cat <<'EOF'
Usage: Scripts/package_release.sh [--universal | --host-only] [--help]

Packages ClearGate into dist/ as a .zip archive, a drag-to-Applications .dmg image,
SHA256SUMS.txt, and a Homebrew Cask template (dist/cleargate.rb).

Environment:
  SIGN_IDENTITY    Developer ID Application identity (default: "-" Ad-Hoc)
  NOTARY_PROFILE   Optional xcrun notarytool keychain profile name; requires a non-"-" SIGN_IDENTITY.
  GITHUB_OWNER     GitHub owner/org name embedded in dist/cleargate.rb URLs (default: "<owner>")
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --universal)
            ARCH_MODE="universal"
            shift
            ;;
        --host-only)
            ARCH_MODE="host"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Error: Unknown argument: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if [[ -n "$NOTARY_PROFILE" && "$SIGN_IDENTITY" == "-" ]]; then
    echo "Error: NOTARY_PROFILE requires a Developer ID SIGN_IDENTITY (cannot notarize Ad-Hoc '-' builds)." >&2
    exit 1
fi

GITHUB_OWNER="${GITHUB_OWNER#/}"
GITHUB_OWNER="${GITHUB_OWNER%/}"
if [[ "$GITHUB_OWNER" != "<owner>" && ! "$GITHUB_OWNER" =~ ^[A-Za-z0-9._-]+$ ]]; then
    echo "Error: Invalid GITHUB_OWNER '$GITHUB_OWNER' (allowed: letters, digits, '.', '_', '-')" >&2
    exit 1
fi

VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$ROOT_DIR/Resources/Info.plist")"
ARCH_LABEL="$ARCH_MODE"
CASK_ARCH_LINE=""
if [[ "$ARCH_MODE" == "host" ]]; then
    HOST_ARCH="$(uname -m)"
    ARCH_LABEL="$HOST_ARCH"
    if [[ "$HOST_ARCH" == "arm64" ]]; then
        CASK_ARCH_LINE="  depends_on arch: :arm64"
    else
        CASK_ARCH_LINE="  depends_on arch: :intel"
    fi
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -p "$DIST_DIR"
APP_OUT="$TMP_DIR/ClearGate.app"

BUILD_ARGS=(--output "$APP_OUT")
if [[ "$ARCH_MODE" == "universal" ]]; then
    BUILD_ARGS+=(--universal)
fi

SIGN_IDENTITY="$SIGN_IDENTITY" bash "$ROOT_DIR/Scripts/build_app.sh" "${BUILD_ARGS[@]}"

ZIP_NAME="ClearGate-${VERSION}-${ARCH_LABEL}.zip"
DMG_NAME="ClearGate-${VERSION}-${ARCH_LABEL}.dmg"
ZIP_PATH="$DIST_DIR/$ZIP_NAME"
DMG_PATH="$DIST_DIR/$DMG_NAME"

rm -f "$ZIP_PATH" "$DMG_PATH"

echo "==> Creating ZIP archive: $ZIP_PATH"
ditto -c -k --sequesterRsrc --keepParent "$APP_OUT" "$ZIP_PATH"

if [[ -n "$NOTARY_PROFILE" ]]; then
    echo "==> Notarizing ClearGate.app via notarytool profile: $NOTARY_PROFILE..."
    xcrun notarytool submit "$ZIP_PATH" --keychain-profile "$NOTARY_PROFILE" --wait
    xcrun stapler staple "$APP_OUT"
    rm -f "$ZIP_PATH"
    ditto -c -k --sequesterRsrc --keepParent "$APP_OUT" "$ZIP_PATH"
fi

echo "==> Creating DMG disk image: $DMG_PATH"
DMG_STAGE="$TMP_DIR/dmg-root"
mkdir -p "$DMG_STAGE"
ditto "$APP_OUT" "$DMG_STAGE/ClearGate.app"
ln -s /Applications "$DMG_STAGE/Applications"

hdiutil create \
    -volname "ClearGate ${VERSION}" \
    -srcfolder "$DMG_STAGE" \
    -ov \
    -format UDZO \
    "$DMG_PATH"

if [[ "$SIGN_IDENTITY" != "-" ]]; then
    codesign --force --sign "$SIGN_IDENTITY" --timestamp "$DMG_PATH"
    if [[ -n "$NOTARY_PROFILE" ]]; then
        echo "==> Notarizing & stapling DMG..."
        xcrun notarytool submit "$DMG_PATH" --keychain-profile "$NOTARY_PROFILE" --wait
        xcrun stapler staple "$DMG_PATH"
        spctl --assess --type open --context context:primary-signature -v "$DMG_PATH"
    fi
fi

echo "==> Generating SHA256SUMS.txt..."
(
    cd "$DIST_DIR"
    shasum -a 256 "$ZIP_NAME" "$DMG_NAME" > SHA256SUMS.txt
)

DMG_SHA256="$(shasum -a 256 "$DMG_PATH" | awk '{print $1}')"
{
    cat <<EOF
cask "cleargate" do
  version "${VERSION}"
  sha256 "${DMG_SHA256}"

  url "https://github.com/${GITHUB_OWNER}/ClearGate/releases/download/v#{version}/ClearGate-#{version}-${ARCH_LABEL}.dmg"
  name "ClearGate"
  desc "Minimalist macOS utility to unlock damaged apps cleanly with zero residue"
  homepage "https://github.com/${GITHUB_OWNER}/ClearGate"

  depends_on macos: ">= :ventura"
EOF
    if [[ -n "$CASK_ARCH_LINE" ]]; then
        printf '%s\n' "$CASK_ARCH_LINE"
    fi
    cat <<'EOF'

  app "ClearGate.app"

  uninstall quit:   ["com.cleargate.app", "com.cleargate.app.FinderSync"],
            script: {
              executable:   "/usr/bin/pluginkit",
              args:         ["-e", "ignore", "-i", "com.cleargate.app.FinderSync"],
              must_succeed: false,
            }

  zap trash: [
    "~/Library/Application Support/ClearGate",
    "~/Library/Application Scripts/com.cleargate.app.FinderSync",
    "~/Library/Caches/com.cleargate.app",
    "~/Library/Containers/com.cleargate.app.FinderSync",
    "~/Library/Preferences/com.cleargate.app.plist",
    "~/Library/Saved Application State/com.cleargate.app.savedState",
  ]
end
EOF
} > "$DIST_DIR/cleargate.rb"

echo "✅ Release artifacts created in $DIST_DIR:"
ls -lh "$ZIP_PATH" "$DMG_PATH" "$DIST_DIR/SHA256SUMS.txt" "$DIST_DIR/cleargate.rb"
