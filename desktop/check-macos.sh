#!/bin/bash
# Build the demo and exercise synthetic fixtures. Never start the desktop process.
set -euo pipefail
cd "$(dirname "$0")/.."
. desktop/macos-env.sh
case "${1:-}" in
  --setup) ;;
  '') export CARGO_NET_OFFLINE=true ;;
  *) echo "Usage: bash desktop/check-macos.sh [--setup]" >&2; exit 2 ;;
esac

xcrun --sdk macosx --show-sdk-version
node -v
npm -v
rustc -V
bash desktop/tests/macos-stage.sh
(
  auth_test=$(mktemp -d)
  trap 'rm -f "$auth_test/check"; rmdir "$auth_test"' EXIT
  xcrun swiftc -swift-version 5 -parse-as-library desktop/src-tauri/src/cisco/{auth,AuthTests}.swift -o "$auth_test/check"
  "$auth_test/check"
)
cargo test --locked --lib --bin wirepilot
cargo test --locked --features desktop --lib --bin wirepilot

(
  cd desktop
  if [[ "${1:-}" == --setup ]]; then
    npm ci --ignore-scripts --no-audit --no-fund
  fi
  npm run build
  if [[ -n "${WIREPILOT_BROWSER:-}" ]]; then
    node --test --test-concurrency=1 tests/*.test.mjs
  else
    node --test tests/model.test.mjs
  fi
)
manifest=desktop/src-tauri/Cargo.toml
cargo test --locked --manifest-path "$manifest"
if [[ -n "${WIREPILOT_CORE:-}" ]]; then
  cargo test --locked --features desktop --lib pinned_desktop_dns_schema -- --ignored
  cargo test --locked --manifest-path "$manifest" pinned_sing_box_schema_check -- --ignored
fi
cargo build --locked --manifest-path "$manifest"
