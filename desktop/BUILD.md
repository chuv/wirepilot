# Building WirePilot

Run the commands from the repository root. The build scripts assemble a local package without installing it. The repository contains no prebuilt engines, DLLs, drivers, or installers.

The MIT License covers WirePilot’s own code. [Third-party components](../THIRD_PARTY.md) have their own terms. Before distributing binaries, review each dependency’s license, source code including any patches, and copyright notices.

For a full build on either platform, make sure Git, stable Rust, Node.js 24, and npm 11 are on your `PATH`. The Cargo packages in the repository root and `desktop/src-tauri` have separate lockfiles. You can build the UI alone on any platform with Node.js and npm.

```sh
npm --prefix desktop ci --ignore-scripts --no-audit --no-fund
npm --prefix desktop run build
```

Open `desktop/dist-preview/WirePilot.html` to try the offline test fixture. It has no access to system settings. The full application requires the manager, the transport engine, and the components for your operating system.

The interface uses [mark.svg](src/mark.svg) directly. After changing it, run `node desktop/tools/icons.mjs` with Edge installed, or set `WIREPILOT_BROWSER=chrome`. Review the generated small and full-size PNGs and the multi-size Windows ICO before updating the approved hashes in [check-public.mjs](../tools/check-public.mjs).

## Transport engine for both platforms

Run [Build-Core.ps1](core/Build-Core.ps1) in PowerShell 7 on Windows x64. The script uses the system copies of `tar.exe` and `curl.exe`. Choose the command for your target platform. The macOS command cross-compiles the engine on Windows.

```powershell
.\desktop\core\Build-Core.ps1 -Target windows-amd64 -Fetch
.\desktop\core\Build-Core.ps1 -Target darwin-arm64 -Fetch
```

The script copies WirePilot’s [go.mod](core/go.mod) and [go.sum](core/go.sum) into the build directory. Go uses these files to select module versions and verify downloaded modules. With `-Fetch`, the script can download Go 1.26.12, the [hiddify-sing-box](https://github.com/hiddify/hiddify-sing-box/tree/0a02b7729f6a211436bb8bdcd8696c283eb27767) and [wireguard-go](https://github.com/hiddify/wireguard-go/tree/b12022450359150cfb54790bc7316dee899e2336) source archives, and the remaining Go dependencies.

The script verifies the archives, applies the monitoring and timeout patches, checks the patched files, runs local tests, and compares the executable’s SHA-256 hash against the target manifest in [core](core). The private outbound in [wireguard.go](core/wireguard.go) uses the pinned AmneziaWG library and an in-process network stack. A stock sing-box binary is incompatible with this build.

- The output files are `artifacts/core-windows-amd64/sing-box.exe` and `artifacts/core-darwin-arm64/sing-box`. The source files and build tools remain in those directories. Only the core executable goes into the application package.
- Without `-Fetch`, the script uses the cache in `artifacts/core-cache`. Dependencies vary by target, so the first build for each target may need network access.
- Use a new output directory for each rebuild. Both `-Cache` and `-Destination` take absolute paths.

## Windows x64

Install the `x86_64-pc-windows-msvc` Rust toolchain, Visual Studio Build Tools for C++, and the Windows SDK. The application uses WebView2 at runtime. Run the UI build commands above, then fetch the dependencies for both Cargo packages.

```powershell
cargo fetch --locked --target x86_64-pc-windows-msvc
cargo fetch --locked --target x86_64-pc-windows-msvc --manifest-path desktop/src-tauri/Cargo.toml
```

In addition to the Windows engine, the build needs 19 third-party files. With 7-Zip installed in its default location or `7z.exe` on your `PATH`, run the [preparation script](installer/windows/Prepare.ps1).

```powershell
.\desktop\installer\windows\Prepare.ps1
```

The script downloads pinned archives into `artifacts/download-cache`, extracts the files without running the vendor installers, and verifies the hashes of both the archives and the final files. To supply the inputs manually, prepare the following two directories.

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

### Windows installer

The directory above is a portable build. To create the installer as well, run [Package.ps1](installer/windows/Package.ps1) against that same directory. The script verifies the kit manifest, downloads the pinned NSIS compiler into the cache if needed, and packages the listed files. Use an unused absolute output path with the exact product version in the filename.

```powershell
$kit = Join-Path $PWD 'artifacts\WirePilot-windows-amd64'
$version = (Get-Item -LiteralPath "$kit\WirePilot.exe").VersionInfo.ProductVersion
$output = Join-Path $PWD "artifacts\WirePilot-$version-windows-x64.exe"
.\desktop\installer\windows\Package.ps1 -Kit $kit -OutputFile $output
```

The [installer](installer/windows/WirePilot.nsi) targets 64-bit Program Files and adds a Start menu shortcut for all users. Building it does not install or run WirePilot.

## macOS arm64

You need a Mac with Apple silicon, Rust for `aarch64-apple-darwin`, the Command Line Tools with Swift, `pkg-config` on your `PATH`, and a Git checkout with at least one commit. The app targets macOS 13.0. Use a build path with no spaces or symbolic links for OpenConnect. To override `artifacts`, set `WIREPILOT_BUILD_ROOT` to an absolute path for all build steps.

1. Copy the `sing-box` binary built for Darwin to `artifacts/core-darwin-arm64/sing-box` on the Mac. Restore the executable bit if the transfer stripped it.
2. Run the checks with `--setup` to download npm and Cargo dependencies. Subsequent runs without this flag use the local cache. To run browser tests with Chrome installed, set `WIREPILOT_BROWSER=chrome`.
3. Build and package the app from the same commit. Choose **one** packaging mode per output directory. The following commands match the full installer build.

```bash
bash desktop/check-macos.sh --setup
bash desktop/build-macos.sh
bash desktop/openconnect/package-macos.sh --installer --built-from-source
```

The [packaging script](openconnect/package-macos.sh) accepts two independent options.

- `--installer` adds a single `WirePilot-<version>-macos-arm64.pkg` containing the app, matching VPN helper and original signed ProxyBridge app. The script expands the finished package and checks its contents, permissions, code signatures and handling of existing installations. Omit the option for the separate app and helper only.
- `--built-from-source` invokes the [OpenConnect build script](openconnect/build-macos.sh) with `--fetch`. It verifies the source archives for OpenConnect 9.21 and OpenSSL 3.5.10 and uses the hash of the CLI compiled during this invocation. SDK and compiler versions can affect the output. Use a fresh build root if an existing CLI differs.

Without `--built-from-source`, packaging requires `artifacts/oc/openconnect` to match the pinned binary hash. To build this CLI separately, run `bash desktop/openconnect/build-macos.sh --fetch` before packaging. Omitting `--fetch` uses cached sources. Investigate unexpected hash mismatches before changing a pin.

For an offline `--installer` build, place [ProxyBridge-v4.3.0-Universal-Installer.pkg](https://github.com/InterceptSuite/ProxyBridge/releases/tag/v4.3.0_Macos) directly in the build root. With both flags, the [preparation script](installer/macos/prepare-proxybridge.sh) downloads it if absent. It verifies the package SHA-256, the pinned executable and the signatures of the app and extension, then extracts the bundle without running the vendor installer. The [installer check](installer/macos/check-proxybridge.sh) runs in a temporary directory.

The [app build script](build-macos.sh) creates `WirePilot.app` and `WirePilot.zip` in `artifacts/tmp.noindex/WirePilot-<version>-<commit>`. The standalone ZIP supports explicit proxy use on its own. For per-app interception with that ZIP, install ProxyBridge 4.3.0 separately in `/Applications`.

Packaging verifies the ZIP and its bundled executables against SHA256SUMS.txt and contents.sha256. The final version directory contains the app, ZIP and installers. Packaging removes its temporary expansions and retires the standalone staging copy only when the final app matches. The staged ZIP remains available for repackaging. To test cleanup on macOS, run `bash desktop/tests/macos-stage.sh` from the repository root.

The finished package is in `artifacts/WirePilot-<version>`. Run `shasum -a 256 -c SHA256SUMS.txt` from that directory to verify it.

For a manual app deployment, install the matching `WirePilotVPN.pkg` if you need OpenConnect. The helper checks the app’s CDHash. After installing the combined package, use the combined installer for all upgrades and rollbacks. End the VPN session and quit WirePilot before replacing either component.

The app has an ad hoc signature. The installer has no publisher signature. The build scripts do not perform notarization. See [Releases and updates](../docs/releases.md) for the separate update signature and publication workflow.
