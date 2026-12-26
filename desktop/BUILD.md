# Building WirePilot

Run the commands from the repository root. The build scripts assemble a local package without installing it. The repository contains no prebuilt engines, DLLs, drivers, or installers.

The MIT License covers WirePilot’s own code. [Third-party components](../THIRD_PARTY.md) have their own terms. Before distributing binaries, review each dependency’s license, source code including any patches, and copyright notices.

For a full build on either platform, make sure Git, stable Rust, Node.js 24, and npm 11 are on your `PATH`. The Cargo packages in the repository root and `desktop/src-tauri` have separate lockfiles. You can build the UI alone on any platform with Node.js and npm.

```sh
npm --prefix desktop ci --ignore-scripts --no-audit --no-fund
npm --prefix desktop run build
```

Open `desktop/dist-preview/WirePilot.html` to try the demo. It has no access to system settings. The full application requires the manager, the transport engine, and the components for your operating system.

## Transport engine for both platforms

Run [Build-Core.ps1](core/Build-Core.ps1) in PowerShell 7 on Windows x64. The script uses the system copies of `tar.exe` and `curl.exe`. Choose the command for your target platform. The macOS command cross-compiles the engine on Windows.

```powershell
.\desktop\core\Build-Core.ps1 -Target windows-amd64 -Fetch
.\desktop\core\Build-Core.ps1 -Target darwin-arm64 -Fetch
```

The script copies WirePilot’s [go.mod](core/go.mod) and [go.sum](core/go.sum) into the build directory. Go uses these files to select module versions and verify downloaded modules. With `-Fetch`, the script can download Go 1.26.12, the [hiddify-sing-box](https://github.com/hiddify/hiddify-sing-box/tree/0a02b7729f6a211436bb8bdcd8696c283eb27767) and [wireguard-go](https://github.com/hiddify/wireguard-go/tree/b12022450359150cfb54790bc7316dee899e2336) source archives, and the remaining Go dependencies.

The script verifies the archives, applies the monitoring and timeout patches, checks the patched files, runs local tests, and compares the executable’s SHA-256 hash against the target manifest in [core](core). A stock sing-box binary is incompatible with this build.

- The output files are `artifacts/core-windows-amd64/sing-box.exe` and `artifacts/core-darwin-arm64/sing-box`. The source files and build tools remain in those directories. Only the core executable goes into the application package.
- Without `-Fetch`, the script uses the cache in `artifacts/core-cache`. Dependencies vary by target, so the first build for each target may need network access.
- Use a new output directory for each rebuild. Both `-Cache` and `-Destination` take absolute paths.

## Windows x64

Install the `x86_64-pc-windows-msvc` Rust toolchain, Visual Studio Build Tools for C++, and the Windows SDK. The application uses WebView2 at runtime. Run the UI build commands above, then fetch the dependencies for both Cargo packages.

```powershell
cargo fetch --locked --target x86_64-pc-windows-msvc
cargo fetch --locked --target x86_64-pc-windows-msvc --manifest-path desktop/src-tauri/Cargo.toml
```

In addition to the Windows engine, prepare the following two directories. You can extract the installers with 7-Zip without running them.

1. Copy `ProxyBridgeCore.dll`, `WinDivert.dll`, and `WinDivert64.sys` from [ProxyBridge 4.4.0 for Windows](https://github.com/InterceptSuite/ProxyBridge/releases/tag/v4.4.0_Windows) into `artifacts/deps/ProxyBridge-4.4.0`. The [manifest](bridge-windows.sha256) lists the expected hashes for all three files.
2. Populate `artifacts/deps/OpenConnect-9.21` with the 16 files listed in the [manifest](openconnect/windows-amd64.sha256). Start with `openconnect.exe` and the top-level DLLs from [OpenConnect 9.21 MinGW64/GnuTLS](https://gitlab.com/openconnect/openconnect/-/jobs/artifacts/v9.21/raw/openconnect-installer-MinGW64-GnuTLS.exe?job=persist-windows-builds-for-tagged-releases). Replace four DLLs with the versions from the Fedora 44 packages below. Each RPM stores the DLLs in `usr/x86_64-w64-mingw32/sys-root/mingw/bin`. The build script adds the VPN connection script from this repository.

| MinGW64 package | Files |
|---|---|
| [gnutls-3.8.14-1.fc44](https://dl.fedoraproject.org/pub/fedora/linux/updates/44/Everything/x86_64/Packages/m/mingw64-gnutls-3.8.14-1.fc44.noarch.rpm) | `libgnutls-30.dll` |
| [nettle-3.10.2-2.fc44](https://dl.fedoraproject.org/pub/fedora/linux/releases/44/Everything/x86_64/os/Packages/m/mingw64-nettle-3.10.2-2.fc44.noarch.rpm) | `libnettle-8.dll`, `libhogweed-6.dll` |
| [winpthreads-13.0.0-4.fc44](https://dl.fedoraproject.org/pub/fedora/linux/updates/44/Everything/x86_64/Packages/m/mingw64-winpthreads-13.0.0-4.fc44.noarch.rpm) | `libwinpthread-1.dll` |

Run the [Windows build script](Build-Windows.ps1) with a destination directory that does not yet exist.

```powershell
.\desktop\Build-Windows.ps1 -Destination (Join-Path $PWD 'artifacts\WirePilot-windows-amd64')
```

The script uses local dependencies to build the manager and traffic interceptor. It embeds their hashes in the application and copies the verified files into the package. Keep `WirePilot.exe` and the `bin` directory together. The package also includes the license, notices, and `SHA256SUMS.txt`. The build has no publisher signature.

Use `-BuildRoot` to override `artifacts` and `-Media` to override `<BuildRoot>\deps`. Supply absolute paths for both options.

## macOS arm64

You need a Mac with Apple silicon, Rust for `aarch64-apple-darwin`, the Command Line Tools with Swift, `pkg-config` on your `PATH`, and a Git checkout with at least one commit. The app targets macOS 13.0. Use a build path with no spaces or symbolic links for OpenConnect. To override `artifacts`, set `WIREPILOT_BUILD_ROOT` to an absolute path for all build steps.

1. Copy the `sing-box` binary built for Darwin to `artifacts/core-darwin-arm64/sing-box` on the Mac.
2. Run the checks with `--setup` to download npm and Cargo dependencies. Subsequent runs without this flag use the local cache. To run browser tests with Chrome installed, set `WIREPILOT_BROWSER=chrome`.
3. Build OpenConnect and the app. Package them from the same commit without changing the source files between steps.

```bash
bash desktop/check-macos.sh --setup
bash desktop/openconnect/build-macos.sh --fetch
bash desktop/build-macos.sh
bash desktop/openconnect/package-macos.sh
```

The [OpenConnect build script](openconnect/build-macos.sh) downloads the source archives for OpenConnect 9.21 and OpenSSL 3.5.10 only when you pass `--fetch`. The archives and executable remain in `artifacts/oc`. The [packaging script](openconnect/package-macos.sh) verifies the hash of the CLI executable. SDK and compiler versions can affect the output. If a hash differs, investigate the discrepancy before changing any manifests or checksums.

The [app build script](build-macos.sh) creates `WirePilot.app` and `WirePilot.zip` in `artifacts/tmp/WirePilot-<version>-<commit>`. You can use the app as an explicit proxy without installing anything else. To intercept traffic, install [ProxyBridge 4.3.0](https://github.com/InterceptSuite/ProxyBridge/releases/tag/v4.3.0_Macos) separately in `/Applications`.

The finished package is in `artifacts/WirePilot-<version>`. Run `shasum -a 256 -c SHA256SUMS.txt` from that directory to verify it.

For OpenConnect, install `WirePilotVPN.pkg`. The VPN helper checks the app’s CDHash. End the VPN session before any upgrade or rollback and change both the app and the package together. The app has an ad hoc signature. The installer has no publisher signature. The build scripts do not perform notarization.
