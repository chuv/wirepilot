# Working on WirePilot

If you trust this checkout and `AGENTS.local.md` exists in the repository root, read it before starting. Never commit that file or copy personal settings into public materials.

Run `git status --short --branch` to check the current branch and working tree. Preserve other contributors’ changes. Start with the [README](README.md).

The core lives in `src/`, the UI in `desktop/src/`, and the native Tauri code in `desktop/src-tauri/src/`. The core and the Tauri app have separate Cargo manifests and lockfiles. See [desktop/BUILD.md](desktop/BUILD.md) for build instructions and third-party dependencies.

## Testing

Choose the checks that cover the components you changed. Run them from the repository root with Node.js 24 and stable Rust. The UI test command builds `desktop/dist`, which the Tauri tests require.

```sh
npm --prefix desktop ci --ignore-scripts --no-audit --no-fund
npm --prefix desktop test
cargo test --locked
cargo test --locked --features desktop
cargo test --locked --manifest-path desktop/src-tauri/Cargo.toml
```

Browser tests use Microsoft Edge by default. To use Chrome, set `WIREPILOT_BROWSER=chrome`. On macOS, you can run `bash desktop/check-macos.sh --setup`. This script skips browser tests unless you set `WIREPILOT_BROWSER`.

- Use synthetic data. Take UI screenshots in the offline demo at `desktop/dist-preview/WirePilot.html`.
- Test live connections, VPNs, and traffic interception on a separate test system. Compare the routes of the selected app and a control app before, during, and after the connection. Verify where each request exits the network independently of the rule log.
- Keep OS security features enabled and secrets outside the source tree. Never publish profiles, subscriptions, certificates, raw logs, or dumps. Follow [SECURITY.md](SECURITY.md) to report vulnerabilities.

## Before committing

Update the documentation when behavior changes. Stage files by name. Review `git diff --cached`, then run `git diff --cached --check` and `node tools/check-public.mjs`. See [CONTRIBUTING.md](CONTRIBUTING.md) for the remaining checks. Describe the platform, scenario, results, and any remaining limitations in your change summary.
