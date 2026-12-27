#!/bin/bash
# Called during packaging, never by the installed app. The vendor package is
# data only. Its optional shell launcher in /usr/local/bin is not needed.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../../.."
. desktop/macos-stage.sh
stage=$1
scripts="$stage/scripts"
file=ProxyBridge-v4.3.0-Universal-Installer.pkg
archive="$artifacts/$file"
sha=acc5c06c8a06ebe8d7ef99d3472bc0dbc2e15e7651c7a1191de81af668e457d2
if [[ ! -e "$archive" && ! -L "$archive" && "$2" == true ]]; then
    archive="$stage/$file"
    curl -q --fail --location --silent --show-error --retry 3 --proto '=https' --proto-redir '=https' \
        --connect-timeout 15 --max-time 180 --max-filesize 3001263 --output "$archive" \
        "https://github.com/InterceptSuite/ProxyBridge/releases/download/v4.3.0_Macos/$file"
fi
[[ -f "$archive" && ! -L "$archive" && "$(shasum -a 256 "$archive" | cut -d' ' -f1)" == "$sha" ]] || {
    echo "Missing or unexpected $file in the build root." >&2
    exit 1
}
(umask 022; pkgutil --expand-full "$archive" "$stage/proxybridge")
app="$stage/proxybridge/temp.pkg/Payload/ProxyBridge.app"
[[ -d "$app" && ! -L "$app" && -z "$(find "$app" ! -type f ! -type d -print)" ]]
[[ "$(shasum -a 256 "$app/Contents/MacOS/ProxyBridge" | cut -d' ' -f1)" == "$(cat desktop/core/proxybridge-macos.sha256)" ]]
for id in com.interceptsuite.ProxyBridge com.interceptsuite.ProxyBridge.extension; do
    bundle="$app"
    if [[ "$id" == *.extension ]]; then bundle="$app/Contents/Library/SystemExtensions/$id.systemextension"; fi
    [[ "$(plutil -extract CFBundleIdentifier raw "$bundle/Contents/Info.plist")" == "$id" ]]
    [[ "$(plutil -extract CFBundleShortVersionString raw "$bundle/Contents/Info.plist")" == 4.3.0 ]]
    codesign --verify --strict --deep --all-architectures \
        -R='anchor apple generic and certificate leaf[subject.OU] = "L4HJT32Z59"' "$bundle"
done

# A normal payload would replace an existing app before postinstall runs.
# Package the complete signed bundle as a script resource instead.
mv "$app" "$scripts/ProxyBridge.app"
xcrun swiftc -swift-version 5 -target arm64-apple-macosx13.0 -O \
    desktop/installer/macos/InstallProxyBridge.swift -o "$scripts/install-proxybridge"
chmod 755 "$scripts/install-proxybridge"
codesign --force -s - --options runtime --identifier dev.wirepilot.install-proxybridge "$scripts/install-proxybridge"
