#!/bin/bash
# Build a local application bundle without installing or launching it.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
. desktop/macos-env.sh
[[ $(uname -m) == arm64 ]]
export MACOSX_DEPLOYMENT_TARGET=13.0 CARGO_NET_OFFLINE=true
. desktop/macos-stage.sh
# Do not include local source and dependency paths in Rust diagnostics.
if [[ -z "${CARGO_ENCODED_RUSTFLAGS:-}" && -z "${RUSTFLAGS:-}" ]]; then
    export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$HOME=/home/build"$'\x1f'"--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"$'\x1f'"--remap-path-prefix=$PWD=/source"$'\x1f'"--remap-path-prefix=$artifacts=/artifacts"
fi
core="$artifacts/core-darwin-arm64/sing-box"
digest() { shasum -a 256 "$1" | cut -d' ' -f1; }
[[ "$(digest "$core")" == "$(cat desktop/core/darwin-arm64.sha256)" ]]
[[ ! -e "$build" && ! -L "$build" ]] || { echo "Build already staged" >&2; exit 1; }
wp_open_stage build
output="$stage/${build##*/}"
app="$output/WirePilot.app"
bin="$app/Contents/MacOS"
mkdir -p "$bin" "$app/Contents/Resources"
install -m 755 "$core" "$bin/sing-box"
codesign --verify --strict "$bin/sing-box"
export CARGO_TARGET_DIR="$artifacts/manager/target"
cargo build --offline --locked --release --features desktop --bin wirepilot
install -m 755 "$CARGO_TARGET_DIR/release/wirepilot" "$bin/wp-manager"
codesign --force -s - "$bin/wp-manager"
WIREPILOT_MANAGER_SHA256=$(digest "$bin/wp-manager")
export WIREPILOT_MANAGER_SHA256
(cd desktop; npm --offline run build)
manifest=desktop/src-tauri/Cargo.toml
export CARGO_TARGET_DIR="$artifacts/desktop/target"
cargo build --offline --release --locked --manifest-path "$manifest"
install -m 755 "$CARGO_TARGET_DIR/release/wirepilot-desktop" "$bin/WirePilot"
install -m 644 LICENSE THIRD_PARTY.md desktop/dist/notices.txt "$app/Contents/Resources/"
install -m 644 desktop/installer/macos/ProxyBridge-LICENSE.md "$app/Contents/Resources/"
for path in "$bin/"*; do lipo "$path" -verify_arch arm64; done
plist="$app/Contents/Info.plist"
plutil -create xml1 "$plist"
# Reuse the artwork from the Tauri bundle for Finder and the Dock.
icons="$stage/WirePilot.iconset"
mkdir "$icons"
render_icon() {
    local source=desktop/src-tauri/icons/icon.png
    if [[ $1 -le 32 ]]; then source=desktop/src-tauri/icons/small.png; fi
    sips -z "$1" "$1" "$source" --out "$icons/$2.png" >/dev/null
}
for size in 16 32 128 256 512; do
    render_icon "$size" "icon_${size}x${size}"
    if [[ $size -le 256 ]]; then
        render_icon "$((size*2))" "icon_${size}x${size}@2x"
    fi
done
iconutil -c icns -o "$app/Contents/Resources/WirePilot.icns" "$icons"
chmod 644 "$app/Contents/Resources/WirePilot.icns"
plutil -insert CFBundleIconFile -string WirePilot.icns "$plist"
plutil -insert CFBundleExecutable -string WirePilot "$plist"
plutil -insert CFBundleName -string WirePilot "$plist"
plutil -insert CFBundleIdentifier -string dev.wirepilot.desktop "$plist"
plutil -insert CFBundlePackageType -string APPL "$plist"
plutil -insert CFBundleVersion -string "$version" "$plist"
plutil -insert CFBundleShortVersionString -string "$version" "$plist"
plutil -insert LSMinimumSystemVersion -string 13.0 "$plist"
plutil -insert NSHighResolutionCapable -bool YES "$plist"
chmod 755 "$app" "$app"/Contents{,/Resources,/MacOS}
chmod 644 "$plist"
codesign --force --options runtime --sign - "$app"
codesign --verify --deep --strict "$app"
[[ "$(digest "$bin/wp-manager")" == "$WIREPILOT_MANAGER_SHA256" ]]
[[ "$(digest "$bin/sing-box")" == "$(cat desktop/core/darwin-arm64.sha256)" ]]
ditto -c -k --keepParent "$app" "$output/WirePilot.zip"
(
    cd "$output"
    shasum -a 256 WirePilot.zip > SHA256SUMS.txt
    shasum -a 256 WirePilot.app/Contents/MacOS/* > contents.sha256
)
mv -n "$output" "$scratch/"
[[ ! -e "$output" ]] || exit 1
echo "WirePilot $version arm64 staged. Run bash desktop/openconnect/package-macos.sh to finish the release."
