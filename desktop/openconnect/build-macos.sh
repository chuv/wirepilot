#!/bin/bash
# Build a local OpenConnect CLI without installing it or starting a VPN.
set -euo pipefail
umask 077
pkg_config="${PKG_CONFIG:-$(command -v pkg-config || true)}"
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
[[ "$(uname -sm)" == "Darwin arm64" ]] || { echo "Requires Apple Silicon" >&2; exit 1; }
case "${1:-}" in
    --fetch|'') ;;
    *) echo "Usage: bash desktop/openconnect/build-macos.sh [--fetch]" >&2; exit 2 ;;
esac
[[ $# -le 1 ]] || exit 2
cd "$(dirname "$0")/../.."
. desktop/macos-stage.sh
base="$artifacts/oc"
mkdir -p "$base"
cd "$base"
[[ "$(pwd -P)" == "$base" && "$base" != *[[:space:]]* ]] || {
    echo "Use a physical WIREPILOT_BUILD_ROOT path without spaces" >&2
    exit 1
}
work=$(mktemp -d "$base/build.XXXXXXXX")
mkdir "$work/tmp"
export TMPDIR="$work/tmp/" CLANG_MODULE_CACHE_PATH="$work/clang-cache"
export SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
export MACOSX_DEPLOYMENT_TARGET=13.0 SOURCE_DATE_EPOCH=1704067200 ZERO_AR_DATE=1
export OPENSSL_CONF=/dev/null
unset CPATH LIBRARY_PATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH LDFLAGS CFLAGS CPPFLAGS
unset CC CXX PKG_CONFIG_PATH OPENSSL_ENGINES OPENSSL_MODULES DYLD_LIBRARY_PATH DYLD_INSERT_LIBRARIES

# Only use pkg-config as a build tool. Link the SDK's libxml2, zlib and
# iconv, plus the static archives.
export PKG_CONFIG="$pkg_config" PKG_CONFIG_LIBDIR="$work/empty"
[[ "$PKG_CONFIG" == /* && -x "$PKG_CONFIG" ]] || { echo "pkg-config required" >&2; exit 1; }
ssl=3.5.10
oc=9.21
fetch="${1:-}"
archive() {
    local file="$1" url="$2" sha="$3"
    if [[ ! -e "$file" && "$fetch" == --fetch ]]; then
        curl -q --proto '=https' --proto-redir '=https' -fsSL --retry 2 --max-time 240 \
            "$url" -o "$work/$file"
        [[ "$(shasum -a 256 "$work/$file" | cut -d' ' -f1)" == "$sha" ]] || exit 1
        mv -n "$work/$file" "$file"
    fi
    [[ -f "$file" && ! -L "$file" ]] || { echo "Missing archive: $file" >&2; exit 1; }
    printf '%s  %s\n' "$sha" "$file" | shasum -a 256 --check -
    tar -xzf "$file" -C "$work"
}
archive oc.tar "https://www.infradead.org/openconnect/download/openconnect-$oc.tar.gz" \
    5b32369467db6e5f317aa1ed12cfcbb81ed00bdbc765450b6bfcbdc300944a58
archive "openssl-$ssl.tar.gz" "https://github.com/openssl/openssl/releases/download/openssl-$ssl/openssl-$ssl.tar.gz" \
    809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03

tls="$work/openssl-$ssl"
cd "$tls"
# Keep ARM assembly acceleration. Disable config autoload, loadable engines
# and dynamic providers, including when a helper runs with elevated rights.
./Configure darwin64-arm64-cc no-shared no-module no-dso no-tests no-engine \
    no-apps no-docs no-autoload-config --prefix=/usr --openssldir=/etc/ssl -O2 \
    > "$work/ssl-config.log" 2>&1
make -j6 build_libs > "$work/ssl-build.log" 2>&1
for option in NO_AUTOLOAD_CONFIG NO_ENGINE NO_DSO; do
    grep -Eq "^# *define OPENSSL_$option$" include/openssl/configuration.h
done

cd "$work/openconnect-$oc"
export LIBXML2_CFLAGS="-I$SDKROOT/usr/include/libxml2" LIBXML2_LIBS=-lxml2
export ZLIB_CFLAGS="-I$SDKROOT/usr/include" ZLIB_LIBS=-lz
# strchrnul exists in the current SDK but requires macOS 15.4. Use the
# upstream fallback so the same executable remains usable on macOS 13.
export ac_cv_func_strchrnul=no CFLAGS="-O2 -Werror=unguarded-availability-new -ffile-prefix-map=$work=."
./configure --prefix=/usr --disable-shared --enable-static --disable-nls \
    --without-gnutls --with-openssl="$tls" --without-lz4 --with-builtin-json \
    --without-libproxy --without-stoken --without-libpcsclite --without-libpskc \
    --without-gssapi --without-libiconv-prefix --disable-flask-tests --disable-symvers \
    --disable-dependency-tracking --with-vpnc-script=/usr/bin/false \
    > "$work/oc-config.log" 2>&1
for option in HAVE_NET_UTUN_H HAVE_DTLS HAVE_DTLS12 OPENCONNECT_OPENSSL; do
    grep -qx "#define $option 1" config.h
done
# Darwin ar cannot nest SSL archives in libopenconnect.a. The program's
# own LDADD already links both static archives and all required OS libraries.
make -j6 libopenconnect_la_LIBADD= JSON_LIBS= openconnect > "$work/oc-build.log" 2>&1
out="$work/openconnect"
cp ./openconnect "$out"
strip -x "$out"
chmod 755 "$out"
codesign --force --sign - --options runtime --timestamp=none --identifier dev.wirepilot.openconnect "$out"
codesign --verify --strict "$out"
[[ "$(lipo -archs "$out")" == arm64 ]]
otool -L "$out" | awk 'NR > 1 { if ($1 !~ /^\/usr\/lib\/lib(System\.B|z\.1|xml2\.2|iconv\.2)\.dylib$/) exit 1 } END { if (NR < 2) exit 1 }'
if otool -l "$out" | grep 'cmd LC_RPATH' >/dev/null || grep -aFq -e "$HOME/" -e "$work/" "$out"; then
    echo "Unexpected lookup or build path" >&2
    exit 1
fi
version=$("$out" --version 2>&1)
[[ "$version" == *"OpenConnect version v$oc"* && "$version" == *"OpenSSL $ssl "* &&
   "$version" == *" DTLS"* && "$version" == *"anyconnect (default)"* ]]
echo "$version"
# Report only the digest of the newly compiled, verified image. The packager
# compares it against both the input file and its copy in the payload.
built_sha=$(shasum -a 256 "$out" | cut -d' ' -f1)
cd "$base"
if [[ ! -e openconnect && ! -L openconnect ]]; then
    mv -n "$out" openconnect
else
    [[ -f openconnect && ! -L openconnect ]] && cmp -s openconnect "$out" || {
        echo "Existing CLI differs, rebuild kept in ${work##*/}" >&2
        exit 1
    }
fi
[[ -f openconnect && ! -L openconnect && "$(shasum -a 256 openconnect | cut -d' ' -f1)" == "$built_sha" ]]
printf '%s  openconnect\n' "$built_sha"
