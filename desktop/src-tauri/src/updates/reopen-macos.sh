#!/bin/sh
# Embedded in the updater, run once as the user who confirmed the update.
# The working directory is the private staging directory, never the app.
set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
uid=$(id -u)
[ "$uid" -ne 0 ] && [ "$#" -eq 4 ] || exit 1
version=$1
expected=$2
started=$3
identity=$4
case "$version" in ''|*[!0-9.]*) exit 1 ;; esac
stage=$(pwd -P)
case "$stage" in /*/WirePilot-update-*) ;; *) exit 1 ;; esac
[ "$(stat -f %u:%Lp .)" = "$uid:700" ] || exit 1
package="./WirePilot-$version-macos-arm64.pkg"
app=/Applications/WirePilot.app
info="$app/Contents/Info.plist"
exe="$app/Contents/MacOS/WirePilot"

cleanup() {
    # Installer can move the package to Trash. Do not follow a replacement,
    # delete a directory tree, or touch any other update's working files.
    if [ -f "$package" ] && [ ! -L "$package" ] &&
        [ "$(stat -f %d:%i "$package")" = "$identity" ]; then
        rm -f "$package"
    fi
    if [ "$stage" -ef . ]; then rmdir "$stage" || true; fi
}

installed() {
    # A previous copy with the requested version is not proof of success.
    pkgutil --pkg-info dev.wirepilot.installer | awk -v v="$version" -v start="$started" '
        $1 == "package-id:" && $2 == "dev.wirepilot.installer" { id = 1 }
        $1 == "volume:" && $2 == "/" { root = 1 }
        $1 == "version:" && $2 == v { version = 1 }
        $1 == "install-time:" && $2 ~ /^[0-9]+$/ && $2 > start { fresh = 1 }
        END { exit !(id && root && version && fresh) }'
}

verified() {
    [ ! -L /Applications ] || return 1
    for path in "$app" "$app/Contents" "$app/Contents/MacOS" "$exe"; do
        [ ! -L "$path" ] && [ "$(stat -f %u:%Lp "$path")" = 0:755 ] || return 1
    done
    [ -f "$exe" ] && [ -f "$info" ] && [ ! -L "$info" ] || return 1
    [ "$(plutil -extract CFBundleIdentifier raw "$info")" = dev.wirepilot.desktop ] || return 1
    [ "$(plutil -extract CFBundleExecutable raw "$info")" = WirePilot ] || return 1
    [ "$(plutil -extract CFBundleShortVersionString raw "$info")" = "$version" ] || return 1
    [ "$(shasum -a 256 "$exe" | awk '{ print $1 }')" = "$expected" ] || return 1
    codesign --verify --deep --strict "$app"
}

# open(1) only confirms dispatch to Installer. Waiting for Installer to quit
# would delay reopening while its completion window remains on the screen.
idle=0
while [ "$(date +%s)" -lt "$((started + 1800))" ]; do
    if installed; then
        if verified && [ "$(stat -f %u /dev/console)" = "$uid" ]; then
            /usr/bin/open "$app" || true
        fi
        cleanup
        exit 0
    fi
    if pgrep -u "$uid" -x Installer >/dev/null || pgrep -x installer >/dev/null; then
        idle=0
    else
        idle=$((idle + 1))
        if [ "$idle" -ge 10 ]; then
            cleanup
            exit 0
        fi
    fi
    sleep 1
done
# The user may still be in the wizard. Leave its package alone on timeout.
