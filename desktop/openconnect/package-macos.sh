#!/bin/bash
# Package the VPN helper for exactly one signed application.
set -euo pipefail
[[ "$(uname -sm)" == "Darwin arm64" ]]
[[ $# == 0 ]] || { echo "Usage: bash desktop/openconnect/package-macos.sh" >&2; exit 2; }
umask 077
cd "$(dirname "$0")/../.."
. desktop/macos-stage.sh
if [[ -e "$release" || -L "$release" ]]; then
    echo "WirePilot $version already exists. Choose a new build root or bump the version." >&2
    exit 1
fi
app="$build/WirePilot.app"
codesign --verify --deep --strict "$app"
cli="$artifacts/oc/openconnect"
cli_hash=27c26f99b03705a74d2e96a8600f4752db45857f151a2bad71f2807301c68c62
[[ "$(shasum -a 256 "$cli" | cut -d' ' -f1)" == "$cli_hash" ]] || {
    echo "Missing OpenConnect CLI or unexpected SHA-256 at $cli" >&2
    exit 1
}
src=desktop/openconnect/macos
stage=$(mktemp -d "${TMPDIR}installer.XXXXXXXX")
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
(
    cd "$kit"
    shasum -a 256 WirePilotVPN.pkg LICENSE THIRD_PARTY.md >> SHA256SUMS.txt
    shasum -a 256 -c SHA256SUMS.txt
)
mv -n "$kit" "$release"
[[ ! -e "$kit" ]]
echo "WirePilot $version arm64 · $release"
