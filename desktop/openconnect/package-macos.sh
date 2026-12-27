#!/bin/bash
# Package the VPN helper for exactly one signed application. Optionally ship
# the app, that helper and the signed ProxyBridge app in a single installer.
set -euo pipefail
[[ "$(uname -sm)" == "Darwin arm64" ]]
installer=false
from_source=false
for option in "$@"; do
    case "$option" in
        --installer) installer=true ;;
        --built-from-source) from_source=true ;;
        *) echo "Usage: bash desktop/openconnect/package-macos.sh [--installer] [--built-from-source]" >&2; exit 2 ;;
    esac
done
umask 077
cd "$(dirname "$0")/../.."
. desktop/macos-stage.sh
if [[ -e "$release" || -L "$release" ]]; then
    echo "WirePilot $version already exists. Choose a new build root or bump the version." >&2
    exit 1
fi
app="$build/WirePilot.app"
codesign --verify --deep --strict "$app"
[[ "$(plutil -extract CFBundleIdentifier raw "$app/Contents/Info.plist")" == dev.wirepilot.desktop ]]
[[ "$(plutil -extract CFBundleVersion raw "$app/Contents/Info.plist")" == "$version" ]]
stage=$(mktemp -d "${TMPDIR}installer.XXXXXXXX")
cli="$artifacts/oc/openconnect"
cli_hash=27c26f99b03705a74d2e96a8600f4752db45857f151a2bad71f2807301c68c62
if $from_source; then
    # A different macOS SDK can change the CLI bytes. Only trust the output
    # of this invocation of the pinned source build, never a supplied digest.
    bash desktop/openconnect/build-macos.sh --fetch | tee "$stage/cli-build.log"
    cli_hash=$(tail -n 1 "$stage/cli-build.log" | awk 'NF == 2 && $2 == "openconnect" {print $1}')
    [[ "$cli_hash" =~ ^[0-9a-f]{64}$ ]]
fi
[[ -f "$cli" && ! -L "$cli" && "$(shasum -a 256 "$cli" | cut -d' ' -f1)" == "$cli_hash" ]] || {
    echo "Missing OpenConnect CLI or unexpected SHA-256 at $cli" >&2
    exit 1
}
src=desktop/openconnect/macos
helpers="$stage/root/Library/PrivilegedHelperTools/dev.wirepilot.vpn"
jobs="$stage/root/Library/LaunchDaemons"
scripts="$stage/scripts"
mkdir -p "$helpers" "$jobs" "$scripts"
chmod 755 "$stage/root/Library" "$stage/root/Library/PrivilegedHelperTools" "$helpers" "$jobs"
function hash_requirement {
    local digest
    codesign --verify --strict "$1" || return 1
    digest=$(codesign -dv --verbose=4 "$1" 2>&1 | sed -n 's/^CDHash=//p') || return 1
    [[ "$digest" =~ ^[0-9a-f]{40}$ ]] || exit 1
    printf 'cdhash H"%s"' "$digest"
}
requirement=$(hash_requirement "$app")
target="$stage/WirePilotVPN.pkg"
printf 'let allowedClients = #"%s"#\n' "$requirement" > "$stage/Allowed.swift"
function compile {
    xcrun swiftc -swift-version 5 -target arm64-apple-macosx13.0 -O -parse-as-library "$@"
}
compile "$src/Controller.swift" "$stage/Allowed.swift" -o "$helpers/wp-controller"
xcrun clang -target arm64-apple-macosx13.0 -O2 -Wall -Wextra -Werror -c "$src/Tunnel.c" -o "$stage/Tunnel.o"
compile -import-objc-header "$src/Tunnel.h" "$src/Network.swift" "$stage/Tunnel.o" -o "$helpers/wp-network"
compile -DNETWORK_TEST "$src/Network.swift" "$src/NetworkTests.swift" -o "$stage/network-test"
"$stage/network-test"
for name in wp-network wp-controller; do
    chmod 755 "$helpers/$name"
    codesign --force -s - --options runtime --identifier "dev.wirepilot.$name" "$helpers/$name"
done
install -m 755 "$cli" "$helpers/openconnect"
[[ "$(shasum -a 256 "$helpers/openconnect" | cut -d' ' -f1)" == "$cli_hash" ]]
for file in "$helpers/"*; do codesign --verify --strict "$file"; done
plutil -lint "$src/dev.wirepilot.vpn.plist"
install -m 644 "$src/dev.wirepilot.vpn.plist" "$jobs/dev.wirepilot.vpn.plist"
install -m 644 "$jobs/dev.wirepilot.vpn.plist" "$scripts/daemon.plist"
install -m 755 "$src/preinstall.sh" "$scripts/preinstall"
install -m 755 "$src/postinstall" "$scripts/postinstall"
pkgbuild --root "$stage/root" --scripts "$scripts" --install-location / --ownership recommended \
    --identifier dev.wirepilot.vpn --version "$version" "$target"

# Check the actual ZIP against the application pinned by the controller.
kit="$stage/kit"
mkdir "$kit"
install -m 600 "$target" "$build/WirePilot.zip" "$build/SHA256SUMS.txt" LICENSE THIRD_PARTY.md "$kit/"
ditto -x -k "$kit/WirePilot.zip" "$kit"
codesign --verify --deep --strict "$kit/WirePilot.app"
[[ "$(hash_requirement "$kit/WirePilot.app")" == "$requirement" ]]
if $installer; then
    package="WirePilot-$version-macos-arm64.pkg"
    bash desktop/installer/macos/prepare-proxybridge.sh "$stage" "$from_source"
    root="$stage/root"
    mkdir "$root/Applications"
    chmod 755 "$root/Applications"
    ditto "$kit/WirePilot.app" "$root/Applications/WirePilot.app"
    # The installed copy is owned by root. The build's private umask must not
    # keep other users from reading its resources or signature.
    [[ -z "$(find "$root/Applications" ! -type f ! -type d -print)" ]]
    chmod -R u=rwX,go=rX "$root/Applications/WirePilot.app"
    [[ "$(hash_requirement "$root/Applications/WirePilot.app")" == "$requirement" ]]
    (
        cd "$root"
        shasum -a 256 Applications/WirePilot.app/Contents/MacOS/* \
            Library/PrivilegedHelperTools/dev.wirepilot.vpn/* \
            Library/LaunchDaemons/dev.wirepilot.vpn.plist > "$scripts/payload.sha256"
    )
    pkgbuild --root "$root" --scripts "$scripts" --install-location / --ownership recommended \
        --component-plist "$src/components.plist" --identifier dev.wirepilot.installer \
        --version "$version" "$kit/$package"

    # Inspect the actual installer payload before the release is made visible.
    (umask 022; pkgutil --expand-full "$kit/$package" "$stage/expanded")
    payload="$stage/expanded/Payload"
    unpacked="$payload/Applications/WirePilot.app"
    codesign --verify --deep --strict "$unpacked"
    [[ "$(hash_requirement "$unpacked")" == "$requirement" ]]
    (cd "$payload"; shasum -a 256 -c "$scripts/payload.sha256")
    for path in "$unpacked" "$unpacked"/Contents{,/MacOS,/Resources,/_CodeSignature} \
        "$payload/Library/PrivilegedHelperTools/dev.wirepilot.vpn"; do
        [[ -d "$path" && ! -L "$path" && "$(stat -f %Lp "$path")" == 755 ]]
    done
    [[ "$(stat -f %Lp "$unpacked/Contents/_CodeSignature/CodeResources")" == 644 ]]
    for file in "$unpacked"/Contents/MacOS/* "$payload"/Library/PrivilegedHelperTools/dev.wirepilot.vpn/*; do
        [[ -f "$file" && ! -L "$file" && "$(stat -f %Lp "$file")" == 755 ]]
        codesign --verify --strict "$file"
    done
    [[ "$(stat -f %Lp "$payload/Library/LaunchDaemons/dev.wirepilot.vpn.plist")" == 644 ]]
    for script in preinstall postinstall daemon.plist payload.sha256; do
        cmp "$scripts/$script" "$stage/expanded/Scripts/$script"
    done
    bash desktop/installer/macos/check-proxybridge.sh "$stage"
    (cd "$kit"; shasum -a 256 "$package" >> SHA256SUMS.txt)
fi
(
    cd "$kit"
    shasum -a 256 WirePilotVPN.pkg LICENSE THIRD_PARTY.md >> SHA256SUMS.txt
    shasum -a 256 -c SHA256SUMS.txt
)
mv -n "$kit" "$release"
[[ ! -e "$kit" ]]
echo "WirePilot $version arm64 · $release"
