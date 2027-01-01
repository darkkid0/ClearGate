#!/usr/bin/env bash
set -euo pipefail

CALLER_PWD="$(pwd)"
ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
APP_BUNDLE="$ROOT_DIR/ClearGate.app"
SIGN_IDENTITY="${SIGN_IDENTITY:--}"
INSTALL_TO_APPS=false
BUILD_UNIVERSAL=false

usage() {
    cat <<'EOF'
Usage: Scripts/build_app.sh [--universal] [--install] [--output <path>] [--help]

Options:
  --universal     Build a Universal Binary (arm64 + x86_64) for both ClearGate and ClearGateFinderSync.appex
  --install       Atomically install the built bundle to /Applications/ClearGate.app
  --output PATH   Override output .app bundle path (default: ./ClearGate.app)

Environment:
  SIGN_IDENTITY   Code-signing identity (default: "-" for Ad-Hoc; pass a Developer ID identity for notarization-ready Hardened Runtime + timestamp)
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --install)
            INSTALL_TO_APPS=true
            shift
            ;;
        --universal)
            BUILD_UNIVERSAL=true
            shift
            ;;
        --output)
            if [[ $# -lt 2 || -z "$2" ]]; then
                echo "Error: --output requires a path argument" >&2
                exit 1
            fi
            APP_BUNDLE="$2"
            shift 2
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

# Resolve relative --output paths against CALLER_PWD BEFORE cd "$ROOT_DIR"
APP_BUNDLE="${APP_BUNDLE%/}"
if [[ -z "$APP_BUNDLE" ]]; then
    echo "Error: --output path cannot be empty" >&2
    exit 1
fi
if [[ "$APP_BUNDLE" != /* ]]; then
    APP_BUNDLE="$CALLER_PWD/$APP_BUNDLE"
fi
APP_BUNDLE="$(python3 -c 'import os, sys; print(os.path.normpath(sys.argv[1]))' "$APP_BUNDLE")"
if [[ "$APP_BUNDLE" != *.app || "$APP_BUNDLE" == "/" || "$APP_BUNDLE" == "$ROOT_DIR" || "$APP_BUNDLE" == "$HOME" ]]; then
    echo "Error: --output must be a valid .app bundle path: $APP_BUNDLE" >&2
    exit 1
fi

TMP_DIR="$(mktemp -d)"
STAGING_APP=""
BACKUP_APP=""
cleanup() {
    rm -rf "$TMP_DIR"
    if [[ -n "$STAGING_APP" && -e "$STAGING_APP" ]]; then
        rm -rf "$STAGING_APP"
    fi
    if [[ -n "$BACKUP_APP" && -d "$BACKUP_APP" && ! -d "/Applications/ClearGate.app" ]]; then
        mv "$BACKUP_APP" "/Applications/ClearGate.app" || true
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# If installing to /Applications/ClearGate.app and --output ALSO points there, assemble in $TMP_DIR first
# so the live /Applications/ClearGate.app is never non-atomically deleted before steps 4-5 succeed.
BUILD_TARGET_BUNDLE="$APP_BUNDLE"
if [[ "$INSTALL_TO_APPS" == "true" && "$APP_BUNDLE" == "/Applications/ClearGate.app" ]]; then
    BUILD_TARGET_BUNDLE="$TMP_DIR/ClearGate.app"
fi
APPEX_BUNDLE="$BUILD_TARGET_BUNDLE/Contents/PlugIns/ClearGateFinderSync.appex"

echo "==> [0/5] Validating property lists, entitlements, and localized strings..."
plutil -lint \
    "$ROOT_DIR/Resources/Info.plist" \
    "$ROOT_DIR/Resources/FinderSync-Info.plist" \
    "$ROOT_DIR/Resources/ClearGate.entitlements" \
    "$ROOT_DIR/Resources/FinderSync.entitlements" \
    "$ROOT_DIR"/Resources/lproj/*.lproj/*.strings \
    "$ROOT_DIR"/Resources/FinderSync-lproj/*.lproj/*.strings

SWIFT_ARCH_FLAGS=()
if [[ "$BUILD_UNIVERSAL" == "true" ]]; then
    SWIFT_ARCH_FLAGS=(--arch arm64 --arch x86_64)
    echo "==> [1/5] Building ClearGate main binary (release, Universal: arm64 + x86_64)..."
else
    echo "==> [1/5] Building ClearGate main binary (release, host: $(uname -m))..."
fi

cd "$ROOT_DIR"
if [[ "${#SWIFT_ARCH_FLAGS[@]}" -gt 0 ]]; then
    swift build -c release "${SWIFT_ARCH_FLAGS[@]}"
    BIN_DIR="$(swift build -c release "${SWIFT_ARCH_FLAGS[@]}" --show-bin-path)"
else
    swift build -c release
    BIN_DIR="$(swift build -c release --show-bin-path)"
fi

BIN_PATH="$BIN_DIR/ClearGate"
if [[ ! -f "$BIN_PATH" ]]; then
    echo "Error: Built binary not found at $BIN_PATH" >&2
    exit 1
fi

RES_BUNDLE="$BIN_DIR/ClearGate_ClearGate.bundle"
if [[ ! -d "$RES_BUNDLE" ]]; then
    # Universal SwiftPM builds may place the resource bundle under a single-arch release folder;
    # restrict strictly to Release outputs (never pick a stale Debug bundle!) and select newest by mtime.
    FALLBACK_RES="$(
        find "$ROOT_DIR/.build" -maxdepth 6 -type d \
            -name "ClearGate_ClearGate.bundle" \
            -path "*/[Rr]elease/*" 2>/dev/null \
        | while IFS= read -r p; do
            printf '%s\t%s\n' "$(stat -f '%m' "$p")" "$p"
          done \
        | sort -rn | head -n 1 | cut -f2- || true
    )"
    if [[ -n "$FALLBACK_RES" && -d "$FALLBACK_RES" ]]; then
        RES_BUNDLE="$FALLBACK_RES"
    fi
fi
RES_DIR="$RES_BUNDLE/Contents/Resources"
if [[ ! -d "$RES_DIR" ]]; then
    RES_DIR="$RES_BUNDLE"
fi
if [[ ! -d "$RES_BUNDLE" ]]; then
    echo "Error: Expected Release SwiftPM resource bundle not found at $RES_BUNDLE" >&2
    exit 1
fi

REQUIRED_LOCALES=(zh-Hans zh-Hant en ja ko de fr es)
for locale in "${REQUIRED_LOCALES[@]}"; do
    LOCALE_JSON="$RES_DIR/Locales/${locale}.json"
    if [[ ! -f "$LOCALE_JSON" ]]; then
        echo "Error: Missing bundled locale pack: $LOCALE_JSON" >&2
        exit 1
    fi
    python3 -m json.tool "$LOCALE_JSON" >/dev/null
done

echo "==> [2/5] Generating ClearGate.icns app icon..."
ICONSET_DIR="$TMP_DIR/ClearGate.iconset"
ICNS_PATH="$TMP_DIR/ClearGate.icns"
if [[ -f "$ROOT_DIR/Resources/AppIconMaster.png" ]]; then
    swift "$ROOT_DIR/Scripts/generate_icon.swift" "$ICONSET_DIR" "$ROOT_DIR/Resources/AppIconMaster.png"
else
    swift "$ROOT_DIR/Scripts/generate_icon.swift" "$ICONSET_DIR"
fi
iconutil -c icns "$ICONSET_DIR" -o "$ICNS_PATH"

echo "==> [3/5] Assembling ClearGate.app bundle at $BUILD_TARGET_BUNDLE..."
mkdir -p "$(dirname "$BUILD_TARGET_BUNDLE")"
rm -rf "$BUILD_TARGET_BUNDLE"
mkdir -p "$BUILD_TARGET_BUNDLE/Contents/MacOS"
mkdir -p "$BUILD_TARGET_BUNDLE/Contents/Resources"
mkdir -p "$BUILD_TARGET_BUNDLE/Contents/PlugIns"

cp "$BIN_PATH" "$BUILD_TARGET_BUNDLE/Contents/MacOS/ClearGate"
chmod +x "$BUILD_TARGET_BUNDLE/Contents/MacOS/ClearGate"
cp "$ROOT_DIR/Resources/Info.plist" "$BUILD_TARGET_BUNDLE/Contents/Info.plist"
cp "$ICNS_PATH" "$BUILD_TARGET_BUNDLE/Contents/Resources/ClearGate.icns"
cp -R "$RES_BUNDLE" "$BUILD_TARGET_BUNDLE/Contents/Resources/"
if [[ -d "$ROOT_DIR/Resources/lproj" ]]; then
    for lproj in "$ROOT_DIR/Resources/lproj"/*.lproj; do
        if [[ -d "$lproj" ]]; then
            cp -R "$lproj" "$BUILD_TARGET_BUNDLE/Contents/Resources/"
        fi
    done
fi
printf 'APPL????' > "$BUILD_TARGET_BUNDLE/Contents/PkgInfo"

echo "==> [4/5] Building ClearGateFinderSync.appex..."
mkdir -p "$APPEX_BUNDLE/Contents/MacOS"
mkdir -p "$APPEX_BUNDLE/Contents/Resources"
SDK_PATH="$(xcrun --show-sdk-path)"

build_appex_slice() {
    local target_arch="$1"
    local out_path="$2"
    swiftc -O \
        -target "${target_arch}-apple-macosx13.0" \
        -sdk "$SDK_PATH" \
        -module-name ClearGateFinderSync \
        -parse-as-library \
        -application-extension \
        -Xlinker -e -Xlinker _NSExtensionMain \
        -framework Cocoa \
        -framework FinderSync \
        -framework Security \
        "$ROOT_DIR/Sources/FinderSyncExtension/FinderSyncExtension.swift" \
        -o "$out_path"
}

if [[ "$BUILD_UNIVERSAL" == "true" ]]; then
    build_appex_slice "arm64" "$TMP_DIR/ClearGateFinderSync-arm64"
    build_appex_slice "x86_64" "$TMP_DIR/ClearGateFinderSync-x86_64"
    lipo -create \
        "$TMP_DIR/ClearGateFinderSync-arm64" \
        "$TMP_DIR/ClearGateFinderSync-x86_64" \
        -output "$APPEX_BUNDLE/Contents/MacOS/ClearGateFinderSync"
else
    build_appex_slice "$(uname -m)" "$APPEX_BUNDLE/Contents/MacOS/ClearGateFinderSync"
fi

chmod +x "$APPEX_BUNDLE/Contents/MacOS/ClearGateFinderSync"
cp "$ROOT_DIR/Resources/FinderSync-Info.plist" "$APPEX_BUNDLE/Contents/Info.plist"
if [[ -d "$ROOT_DIR/Resources/FinderSync-lproj" ]]; then
    for lproj in "$ROOT_DIR/Resources/FinderSync-lproj"/*.lproj; do
        if [[ -d "$lproj" ]]; then
            cp -R "$lproj" "$APPEX_BUNDLE/Contents/Resources/"
        fi
    done
fi
printf 'XPC!????' > "$APPEX_BUNDLE/Contents/PkgInfo"

if [[ "$BUILD_UNIVERSAL" == "true" ]]; then
    echo "==> Verifying Universal Binary architectures..."
    MAIN_ARCHS="$(lipo -archs "$BUILD_TARGET_BUNDLE/Contents/MacOS/ClearGate")"
    APPEX_ARCHS="$(lipo -archs "$APPEX_BUNDLE/Contents/MacOS/ClearGateFinderSync")"
    echo "    ClearGate:            $MAIN_ARCHS"
    echo "    ClearGateFinderSync:  $APPEX_ARCHS"
    for arch in arm64 x86_64; do
        if [[ "$MAIN_ARCHS" != *"$arch"* || "$APPEX_ARCHS" != *"$arch"* ]]; then
            echo "Error: Universal binary missing expected slice: $arch" >&2
            exit 1
        fi
    done
fi

echo "==> [5/5] Code signing bottom-up (identity: $SIGN_IDENTITY)..."
SIGN_FLAGS=(--force --options runtime --sign "$SIGN_IDENTITY")
if [[ "$SIGN_IDENTITY" != "-" ]]; then
    SIGN_FLAGS+=(--timestamp)
fi

codesign "${SIGN_FLAGS[@]}" \
    --entitlements "$ROOT_DIR/Resources/FinderSync.entitlements" \
    "$APPEX_BUNDLE"

codesign "${SIGN_FLAGS[@]}" \
    --entitlements "$ROOT_DIR/Resources/ClearGate.entitlements" \
    "$BUILD_TARGET_BUNDLE"

echo "==> Verifying signature..."
codesign --verify --deep --strict --verbose=2 "$BUILD_TARGET_BUNDLE"

if [[ "$INSTALL_TO_APPS" == "true" ]]; then
    echo "==> Installing atomically to /Applications/ClearGate.app..."
    STAGING_APP="/Applications/ClearGate.app.staging.$$"
    BACKUP_APP="/Applications/ClearGate.app.backup.$$"
    rm -rf "$STAGING_APP" "$BACKUP_APP"
    ditto "$BUILD_TARGET_BUNDLE" "$STAGING_APP"
    if [[ -e "/Applications/ClearGate.app" || -L "/Applications/ClearGate.app" ]]; then
        mv "/Applications/ClearGate.app" "$BACKUP_APP"
    fi
    if mv "$STAGING_APP" "/Applications/ClearGate.app"; then
        rm -rf "$BACKUP_APP"
    else
        if [[ -d "$BACKUP_APP" ]]; then
            mv "$BACKUP_APP" "/Applications/ClearGate.app" || true
        fi
        rm -rf "$STAGING_APP"
        echo "Error: Failed to install /Applications/ClearGate.app" >&2
        exit 1
    fi
    if [[ "$BUILD_TARGET_BUNDLE" != "$TMP_DIR/ClearGate.app" ]]; then
        pluginkit -r "$APPEX_BUNDLE" 2>/dev/null || true
    fi
    /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "/Applications/ClearGate.app" || true
    /System/Library/CoreServices/pbs -flush || true
    pluginkit -a "/Applications/ClearGate.app/Contents/PlugIns/ClearGateFinderSync.appex" || true
    echo "✅ Installed to /Applications/ClearGate.app"
else
    echo "✅ Built successfully: $BUILD_TARGET_BUNDLE"
fi
