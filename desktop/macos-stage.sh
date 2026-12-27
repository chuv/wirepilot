# Source from the checkout root. The app and its VPN helper must come from
# the same revision. Keep incomplete builds separate from finished packages.
artifacts="${WIREPILOT_BUILD_ROOT:-$PWD/artifacts}"
[[ "$artifacts" == /* ]] || { echo "WIREPILOT_BUILD_ROOT must be absolute" >&2; return 1; }
version=$(plutil -extract version raw desktop/src-tauri/tauri.conf.json)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
scratch="$artifacts/tmp.noindex"
build="$scratch/WirePilot-$version-$(git rev-parse --verify HEAD)"
release="$artifacts/WirePilot-$version"
[[ ! -L "$scratch" ]] || { echo "Refusing a linked staging directory" >&2; return 1; }
mkdir -p "$scratch"
export TMPDIR="$scratch/"

# Only clean this invocation's private directory, including expanded test
# packages. A failed or interrupted run must never sweep other builds.
wp_open_stage() {
    case "$1" in build|installer) ;; *) return 1 ;; esac
    stage=$(mktemp -d "${TMPDIR}$1.XXXXXXXX") || return 1
    stage_id=$(stat -f '%d:%i' "$stage") || return 1
    readonly stage stage_id
    trap wp_close_stage EXIT
}

wp_owns_stage() {
    [[ "${stage%/*}" == "$scratch" && ! -L "$scratch" && -d "$stage" && ! -L "$stage" &&
       -n "$stage_id" && "$(stat -f '%d:%i' "$stage")" == "$stage_id" ]]
}

wp_close_stage() {
    if wp_owns_stage; then
        rm -rf "$stage"
    fi
}

# Reconstruct the kit from a verified ZIP, including on repeat packaging
# runs where the standalone bundle was retired by the first successful run.
wp_unpack_build() {
    local kit="$1" path
    [[ -d "$build" && ! -L "$build" ]] || return 1
    for path in "$build"/{WirePilot.zip,SHA256SUMS.txt,contents.sha256}; do
        [[ -f "$path" && ! -L "$path" ]] || return 1
    done
    mkdir "$kit" || return 1
    install -m 600 "$build/WirePilot.zip" "$kit/" || return 1
    (
        cd "$kit" || exit 1
        shasum -a 256 WirePilot.zip > SHA256SUMS.txt || exit 1
        cmp SHA256SUMS.txt "$build/SHA256SUMS.txt" || exit 1
        ditto -x -k WirePilot.zip . || exit 1
        shasum -a 256 WirePilot.app/Contents/MacOS/* | tee -a SHA256SUMS.txt | cmp - "$build/contents.sha256"
    )
}

# Leave a standalone app in place if anything was added, linked or changed
# since the build. The ZIP remains available for another packaging run.
wp_retire_staged_app() {
    local original="$build/WirePilot.app" published="$release/WirePilot.app" special
    wp_owns_stage || return 1
    [[ ! -L "$scratch" && ! -L "$build" && ! -L "$release" &&
       -d "$original" && ! -L "$original" && -d "$published" && ! -L "$published" ]] || return 0
    special=$(find "$original" "$published" ! -type d ! -type f -print) || return 0
    if [[ -z "$special" ]] && diff -qr "$original" "$published" >/dev/null; then
        mv -n "$original" "$stage/duplicate.app"
    fi
}
