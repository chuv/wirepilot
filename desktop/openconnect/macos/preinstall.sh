#!/bin/bash
# The installer may replace the app and its privileged helper only while idle.
set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
[[ "$3" == / ]] || exit 1
scripts=$(cd "$(dirname "$0")" && pwd -P)
app=/Applications/WirePilot.app
helpers=/Library/PrivilegedHelperTools/dev.wirepilot.vpn
job=/Library/LaunchDaemons/dev.wirepilot.vpn.plist

if [[ -f "$scripts/payload.sha256" ]]; then
    [[ ! -L /Applications && ! -L "$app" ]]
    if [[ -e "$app" ]]; then
        [[ -d "$app" && ! -L "$app/Contents" && ! -L "$app/Contents/Info.plist" ]]
        [[ "$(plutil -extract CFBundleIdentifier raw "$app/Contents/Info.plist")" == dev.wirepilot.desktop ]] || {
            echo "Another application occupies $app." >&2
            exit 1
        }
    fi
elif pkgutil --pkg-info dev.wirepilot.installer >/dev/null 2>&1; then
    echo "Use the full installer to update WirePilot and its VPN helper together." >&2
    exit 1
fi

for path in /Library/PrivilegedHelperTools "$helpers" "$helpers"/{wp-controller,wp-network,openconnect} \
    /Library/LaunchDaemons "$job"; do
    [[ ! -L "$path" ]]
done

require_idle() {
    # The interactive Installer may have opened during a graceful shutdown.
    # Wait briefly for the current client to release the service.
    for ((attempt=0; attempt<15; attempt++)); do
        if pgrep "$@" >/dev/null; then
            sleep 1
        else
            [[ $? -eq 1 ]] || exit 1
            return 0
        fi
    done
    echo "Disconnect the VPN and quit WirePilot before installing." >&2
    exit 1
}
require_idle -x 'WirePilot|wp-controller|wp-network|wp-manager'
require_idle -f '^/Library/PrivilegedHelperTools/dev\.wirepilot\.vpn/openconnect( |$)'

# A socket-activated service loads the new controller on the next connection.
# Do not unload a live job to apply an incompatible launchd configuration.
if launchctl print system/dev.wirepilot.vpn >/dev/null 2>&1; then
    cmp -s "$scripts/daemon.plist" "$job" || {
        echo "The registered VPN service has a different configuration." >&2
        exit 1
    }
fi
