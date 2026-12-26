# Source from the checkout root. The app and its VPN helper must come from
# the same revision. Keep incomplete builds separate from finished packages.
artifacts="${WIREPILOT_BUILD_ROOT:-$PWD/artifacts}"
[[ "$artifacts" == /* ]] || { echo "WIREPILOT_BUILD_ROOT must be absolute" >&2; return 1; }
version=$(plutil -extract version raw desktop/src-tauri/tauri.conf.json)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
build="$artifacts/tmp/WirePilot-$version-$(git rev-parse --verify HEAD)"
release="$artifacts/WirePilot-$version"
mkdir -p "$artifacts/tmp"
export TMPDIR="$artifacts/tmp/"
