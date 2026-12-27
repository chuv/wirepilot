# Third-party components

The [MIT License](LICENSE) covers WirePilot's original source code and documentation. Third-party components have their own copyright holders and license terms. This repository contains no prebuilt executables, VPN libraries, or drivers.

## Transport engine

WirePilot runs the transport engine in a separate process. WirePilot’s `desktop/core/go.mod` specifies module versions and replacements, and `desktop/core/go.sum` records module checksums. `desktop/core/Build-Core.ps1` pins and verifies the source archives for the two local replacements and applies the patches described below.

- [hiddify-sing-box](https://github.com/hiddify/hiddify-sing-box/blob/0a02b7729f6a211436bb8bdcd8696c283eb27767/LICENSE) includes sing-box code © 2022 nekohasekai, licensed under GPL-3.0-or-later. The license file also includes a notice about use of the name. The WirePilot build changes monitoring behavior and the DNS and TLS timeouts. It uses a custom entry point and supports a limited set of protocols. The compiled Go binary includes third-party code.
- The fork uses [wireguard-go](https://github.com/hiddify/wireguard-go/blob/b12022450359150cfb54790bc7316dee899e2336/LICENSE) through a Go module replacement. Retain the notices required by each module's license.

The WireGuard provider uses [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go/tree/v3.1.20261221) and the [gVisor network stack](https://github.com/google/gvisor). WirePilot registers a userspace outbound for a single peer. No WireGuard service, kernel module or additional network driver is installed.

## Traffic interception and VPN

| Component | How WirePilot uses it |
|---|---|
| [ProxyBridge](https://github.com/InterceptSuite/ProxyBridge) | On Windows, WirePilot loads ProxyBridgeCore 4.4.0. The full macOS package includes the unmodified signed app and network extension from [4.3.0 for macOS](https://github.com/InterceptSuite/ProxyBridge/releases/tag/v4.3.0_Macos). Its [MIT notice](desktop/installer/macos/ProxyBridge-LICENSE.md) ships in WirePilot.app/Contents/Resources. |
| [WinDivert](https://reqrypt.org/windivert.html) | The Windows package includes the driver and DLL. Check the license and package contents for version 2.2. |
| [OpenConnect](https://www.infradead.org/openconnect/licence.html) | A separate VPN client licensed under LGPL 2.1. The Windows build ships with third-party DLLs, including GnuTLS and Nettle. The macOS build uses [OpenSSL](https://openssl-library.org/source/license/). |
| [Wintun](https://www.wintun.net/) | A signed DLL for Windows. The vendor's archive contains separate terms for the prebuilt DLLs. |
| Cisco Secure Client | WirePilot can use a separate installation of Cisco Secure Client. WirePilot does not bundle it. |

## Application and user interface

The two `Cargo.lock` files list Rust dependencies. The desktop importer decodes PNG images locally with [png](https://github.com/image-rs/image-png) and reads QR codes with [quircs](https://github.com/dignifiedquire/quircs). It reads WireGuard archives with [zip](https://github.com/zip-rs/zip2) and compressed Amnezia client exports with [flate2](https://github.com/rust-lang/flate2-rs). `desktop/package-lock.json` lists UI dependencies. The UI build copies the notices for React, React DOM, Scheduler, Tauri API, Lucide, Inter, country-flag-icons, and world-atlas into both `notices.txt` and the offline demo. Third-party product names indicate compatibility.

## Before distributing binaries

For each platform, check the license for the exact version of every component in the release. Gather the required notices and corresponding source code, including modifications and build instructions. Confirm that you have permission to distribute each component in the form you intend to use. This list helps with that review. It does not grant distribution rights.
