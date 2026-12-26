# WirePilot

WirePilot routes selected apps through a proxy on Windows x64 and Macs with Apple silicon. Other apps keep using the operating system’s routes. You can connect to a VPN independently and leave the system proxy settings unchanged.

![WirePilot’s Russian-language dashboard showing two demo providers and four per-app routing rules](docs/overview.png)

## Try the offline demo

You only need Node.js 24 and npm. Run these commands from the repository root.

```sh
npm --prefix desktop ci --ignore-scripts --no-audit --no-fund
npm --prefix desktop run build
```

Open `desktop/dist-preview/WirePilot.html` in a browser. Reorder the providers, add an app rule, or simulate a failure of the primary server. The demo simulates all connections. Leave your real subscriptions and keys out of it.

## Features

- **Local proxy.** HTTP CONNECT and SOCKS5 share a single port on `127.0.0.1`. WirePilot looks for a free port starting at 2316.
- **Provider import.** Import subscriptions and server configurations for VLESS, VMess, Trojan, Shadowsocks, Hysteria2, and TUIC. Supported options vary by protocol.
- **Failover.** WirePilot checks the active connection over HTTPS. If it fails, WirePilot tries backup servers in order. You choose when to switch back to the primary server.
- **Per-app routing.** The first enabled rule that matches an app determines whether its traffic goes through the proxy or follows the direct route.
- **Optional VPN.** Control an existing Cisco Secure Client installation or use OpenConnect with a compatible VPN and a client certificate.

## Build and run

The [build guide](desktop/BUILD.md) lists the tools and input files for each platform and explains how to verify their checksums. You’ll need to build or obtain the drivers and third-party binaries separately.

Builds are experimental. Windows builds lack a publisher signature, and macOS builds have not been notarized by Apple. There is no public update channel yet.

| Feature | Windows x64 | macOS 13+ arm64 |
|---|---|---|
| Local proxy | Run `WirePilot.exe` with the matching `bin` directory alongside it. | Open `WirePilot.app`. |
| Per-app rules | Intercepting TCP and UDP over IPv4 requires administrator privileges, ProxyBridgeCore, and WinDivert. | To intercept TCP over IPv4, install ProxyBridge 4.3.0 separately and approve its network extension. |
| OpenConnect | Uses the bundled Windows client and a certificate from the current user’s certificate store. | Install `WirePilotVPN.pkg` from the same release. Update the app and the package together. |

**Check the dashboard switches before importing a server.** WirePilot may connect as soon as you add the first available server. To use only the explicit proxy, turn off interception and enter the address shown on the dashboard in your app’s proxy settings.

Starting WirePilot at login and connecting automatically are separate settings. To quit completely, open the WirePilot menu from the Windows system tray or the macOS menu bar.

### Routing limits

WirePilot cannot guarantee that all direct traffic is blocked. IPv6, DNS, local networks, existing sockets, and process failures can all affect which route a connection takes. On macOS, interception does not cover UDP. On Windows, WirePilot creates temporary firewall rules for TCP port 34010 and UDP port 34011. Connecting to a VPN can change system routes and DNS settings.

The connection log shows connections and matching rules. Verify the actual network path independently.

## Data and network requests

- **Subscriptions.** When you add or refresh a subscription, the [downloader](desktop/src-tauri/src/imports/download.rs) contacts the supplied URL over HTTPS using the operating system’s routes, without an explicit proxy. The request includes the WirePilot version. Latency checks may open a direct TCP connection to the provider’s server.
- **Health checks.** On connection and roughly every two minutes while connected, WirePilot sends an [HTTPS HEAD request](desktop/src-tauri/src/health.rs) through the selected proxy to `www.gstatic.com/generate_204`. Some response errors trigger a second request to `www.microsoft.com`. Connection failures may trigger extra checks.
- **Provider DNS.** In automatic mode, WirePilot first asks the system resolver for the provider server’s address. If an eligible hostname fails to resolve, WirePilot may retry through Cloudflare DNS over HTTPS (`1.1.1.1`) before connecting to the server. To disable this fallback, select the system resolver in the provider’s DNS settings. This setting does not control DNS lookups by other apps.
- **Local storage.** Windows protects imported provider data with DPAPI. On macOS, the encryption keys are stored in Keychain. WirePilot stores interface settings and rules separately in WebView local storage. Copies of the app with the same identifier may share user data.
- **Bug reports.** Configurations, connection logs, and screenshots can expose addresses, paths, and secrets. Use synthetic examples when reporting issues. See the [security policy](SECURITY.md).

## Development

[Core and process management](src/) · [Interface](desktop/src/) · [Native Tauri code](desktop/src-tauri/src/) · [Transport](desktop/core/) · [OpenConnect](desktop/openconnect/) · [Testing and contributing](CONTRIBUTING.md)

## License

WirePilot’s original code is available under the [MIT License](LICENSE). Engines, libraries, and drivers have [separate license terms](THIRD_PARTY.md). Check the terms for the exact versions in your build before distributing binaries.
