# Source from the repository root in bash or zsh. Keep settings local to this shell.
if [[ "$(uname -s)" != Darwin || ! -f desktop/src-tauri/Cargo.toml ]]; then
  echo "Source desktop/macos-env.sh from the WirePilot root on macOS" >&2
  return 1
fi
command -v cargo >/dev/null || { echo "Install Rust and add cargo to PATH" >&2; return 1; }
if ! node -e 'process.exit(+process.versions.node.split(".")[0] < 24 ? 1 : 0)' 2>/dev/null; then
  echo "Install Node.js 24 LTS and add it to PATH" >&2
  return 1
fi
