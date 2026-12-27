# Contributing to WirePilot

To work on the UI, install Node.js 24, npm, and a modern browser. For the native code, install stable Rust and the [build tools for your platform](desktop/BUILD.md). The core and the Tauri app have separate Cargo manifests and lockfiles.

## Run checks locally

Run these commands from the repository root.

```sh
npm --prefix desktop ci --ignore-scripts --no-audit --no-fund
npm --prefix desktop test
cargo fmt --all -- --check
cargo fmt --manifest-path desktop/src-tauri/Cargo.toml -- --check
cargo test --locked
cargo test --locked --features desktop
cargo test --locked --manifest-path desktop/src-tauri/Cargo.toml
```

Browser tests open a local HTML file in a fresh Playwright context with networking disabled. They use Microsoft Edge by default. To use an installed copy of Chrome, set `WIREPILOT_BROWSER=chrome`. The Tauri tests require `desktop/dist`, which the npm test command builds. On macOS, you can run `bash desktop/check-macos.sh --setup`.

If you have a verified copy of the transport engine, set `WIREPILOT_CORE` to the absolute path of its executable. The following tests pass synthetic configurations to the engine’s `check` command without starting a proxy.

```sh
cargo test --locked --features desktop pinned_desktop_dns_schema -- --ignored
```

Run this additional check on Windows and Apple silicon macOS. With `WIREPILOT_CORE` set, `desktop/check-macos.sh` runs both schema checks automatically.

```sh
cargo test --locked --manifest-path desktop/src-tauri/Cargo.toml pinned_sing_box_schema_check -- --ignored
```

Verify changes on both Windows and Apple silicon macOS. Include the browser suite on both platforms. Use a separate test system for live connections. Compare the network paths of the selected app and a control app, then check how both behave after disconnecting. In your change summary, include the operating system, the scenario you tested, the results, and any cases you left untested.

## Hosted checks

Pushes and pull requests run on Windows and macOS 15 (Apple silicon). If GitHub cannot assign a Mac, use **Actions → Checks → Run workflow** on the same ref and choose `macos-26`. This runs the same checks on another Apple silicon image, subject to GitHub's available capacity. Confirm that the commit matches before comparing results.

## Prepare changes for review

- Create test data from scratch. Use domains under `.test` or `.invalid` and IP addresses reserved for documentation, such as `192.0.2.1` and `2001:db8::1`.
- Take screenshots in the offline demo without real profiles. Check both the visible content and the file metadata. If you intentionally change an image, update its SHA-256 checksum in the [Git index checker](tools/check-public.mjs).
- Keep builds in `artifacts/`. Leave profiles, application backups, certificates, local deployment scripts, logs, and binaries out of Git. See [SECURITY.md](SECURITY.md) to report vulnerabilities.
- Before committing, check your Git author identity, stage files by name, and review the staged changes. Before pushing your branch, scan the history with [Gitleaks](https://github.com/gitleaks/gitleaks) v8. Scanners can flag suspicious content, but they can miss personal names and data embedded in images.

```sh
git diff --cached
git diff --cached --check
node tools/check-public.mjs
gitleaks git --staged --redact
gitleaks git --log-opts=--all --redact
```
