#!/bin/bash
# Exercise the exact installer resources in a disposable build directory.
set -euo pipefail
stage=$1
scripts="$stage/expanded/Scripts"
name=ProxyBridge.app
testdir=$(mktemp -d "$stage/check-bridge.XXXXXXXX")
[[ ! -e "$stage/expanded/Payload/Applications/$name" ]]
cmp "$stage/scripts/install-proxybridge" "$scripts/install-proxybridge"
codesign --verify --strict "$scripts/install-proxybridge"
cmp desktop/installer/macos/ProxyBridge-LICENSE.md \
    "$stage/expanded/Payload/Applications/WirePilot.app/Contents/Resources/ProxyBridge-LICENSE.md"

cd "$testdir"
umask 022
install_bridge() { "$scripts/install-proxybridge" "$scripts/$name"; }
install_bridge
diff -qr "$stage/scripts/$name" "$name"
codesign --verify --deep --strict --all-architectures "$name"
[[ -x "$name/Contents/MacOS/ProxyBridge" ]]
[[ -z "$(find "$name" -type d ! -perm 755 -print)" ]]
before=$(stat -f %i "$name")
install_bridge
[[ "$(stat -f %i "$name")" == "$before" ]]
mv "$name" original
mkdir "$name"
touch "$name/existing"
install_bridge
[[ "$(ls -A "$name")" == existing ]]
mv "$name" other
ln -s missing "$name"
install_bridge
[[ -L "$name" && ! -e missing && "$(readlink "$name")" == missing ]]
echo 'ProxyBridge verified. Existing applications and links preserved.'
