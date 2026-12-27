#!/bin/bash
# Run with bash on macOS. No compilation, installation or network access.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT
export WIREPILOT_BUILD_ROOT="$fixture/test artifacts"
. desktop/macos-stage.sh
[[ "$scratch" == "$WIREPILOT_BUILD_ROOT/tmp.noindex" ]] || exit 1
mkdir -p "$build/WirePilot.app/Contents/MacOS" "$artifacts/tmp/old/WirePilot.app"
(
    cd "$build"
    printf 'synthetic' > WirePilot.app/Contents/MacOS/WirePilot
    ditto -c -k --keepParent WirePilot.app WirePilot.zip
    shasum -a 256 WirePilot.zip > SHA256SUMS.txt
    shasum -a 256 WirePilot.app/Contents/MacOS/* > contents.sha256
)

# Only the verified output bundle survives packaging. A second unpack must
# still verify the ZIP and binaries after the staging copy has gone away.
(
    wp_open_stage installer
    kit="$stage/${release##*/}"
    wp_unpack_build "$kit"
    mkdir -p "$stage/expanded/Payload/Applications/WirePilot.app"
    mv -n "$kit" "$artifacts/"
    wp_retire_staged_app
)
[[ ! -e "$build/WirePilot.app" && -d "$release/WirePilot.app" && -d "$artifacts/tmp/old/WirePilot.app" ]] || exit 1
(cd "$build"; shasum -a 256 -c SHA256SUMS.txt)
(cd "$release"; shasum -a 256 -c SHA256SUMS.txt)
(
    wp_open_stage installer
    wp_unpack_build "$stage/repeat"
    diff -qr "$stage/repeat" "$release"
)

# Preserve new files, even when the rest of the bundle still matches.
ditto "$release/WirePilot.app" "$build/WirePilot.app"
touch "$build/WirePilot.app/keep"
(
    wp_open_stage installer
    wp_retire_staged_app
)
[[ -f "$build/WirePilot.app/keep" ]] || exit 1
printf 'modified' >> "$build/WirePilot.zip"
if (wp_open_stage installer; wp_unpack_build "$stage/invalid") >/dev/null 2>&1; then
    exit 1
fi
[[ -z "$(find "$scratch" -type d -name 'installer.*' -print)" ]] || exit 1

# Do not clean a different directory that took the name of the one we made.
(
    wp_open_stage build
    mv "$stage" "$fixture/original"
    mkdir "$stage"
    printf '%s\n' "$stage" > "$fixture/replaced"
)
[[ -d "$(cat "$fixture/replaced")" ]] || exit 1
echo 'macOS staging and cleanup verified'
