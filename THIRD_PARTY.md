# Third-party components

The [MIT License](LICENSE) covers WirePilot's original source code and documentation. Third-party components have their own copyright holders and license terms. This repository contains no prebuilt executables, VPN libraries, or drivers.

## Transport engine

WirePilot runs the transport engine in a separate process. `desktop/core/Build-Core.ps1` specifies the exact versions, checksums, and patches applied during the build.

- [hiddify-sing-box](https://github.com/hiddify/hiddify-sing-box/blob/0a02b7729f6a211436bb8bdcd8696c283eb27767/LICENSE) includes sing-box code © 2022 nekohasekai, licensed under GPL-3.0-or-later. The license file also includes a notice about use of the name. The WirePilot build changes monitoring behavior and the DNS and TLS timeouts. It uses a custom entry point and supports a limited set of protocols. The compiled Go binary includes third-party code.
- [hiddify-core v4.1.0](https://github.com/hiddify/hiddify-core/blob/v4.1.0/LICENSE.md) supplies the Go module graph and checksums. Its license file sets out additional terms, including restrictions on commercial use. A module can appear in the graph without being compiled into the binary. Check the contents of the actual build.
- The fork uses [wireguard-go](https://github.com/hiddify/wireguard-go/blob/b12022450359150cfb54790bc7316dee899e2336/LICENSE) through a Go module replacement. Retain the notices required by each module's license.

## Traffic interception and VPN

| Component | How WirePilot uses it |
|---|---|
| [ProxyBridge](https://github.com/InterceptSuite/ProxyBridge) | On Windows, WirePilot loads ProxyBridgeCore 4.4.0. On macOS, it uses a separate installation of ProxyBridge 4.3.0. Check the terms for the exact release that supplied the files. |
| [WinDivert](https://reqrypt.org/windivert.html) | The Windows package includes the driver and DLL. Check the license and package contents for version 2.2. |
| [OpenConnect](https://www.infradead.org/openconnect/licence.html) | A separate VPN client licensed under LGPL 2.1. The Windows build ships with third-party DLLs, including GnuTLS and Nettle. The macOS build uses [OpenSSL](https://openssl-library.org/source/license/). |
| [Wintun](https://www.wintun.net/) | A signed DLL for Windows. The vendor's archive contains separate terms for the prebuilt DLLs. |
| Cisco Secure Client | WirePilot can use a separate installation of Cisco Secure Client. WirePilot does not bundle it. |

## Application and user interface

The two `Cargo.lock` files list Rust dependencies. `desktop/package-lock.json` lists UI dependencies. The UI build copies the notices for React, React DOM, Scheduler, Tauri API, Lucide, Inter, country-flag-icons, and world-atlas into both `notices.txt` and the offline demo. Third-party product names indicate compatibility.

## Before distributing binaries

For each platform, check the license for the exact version of every component in the release. Gather the required notices and corresponding source code, including modifications and build instructions. Confirm that you have permission to distribute each component in the form you intend to use. This list helps with that review. It does not grant distribution rights.
