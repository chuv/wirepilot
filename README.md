# WirePilot

WirePilot routes selected apps through a proxy on Windows x64 and Macs with Apple silicon. Other apps keep using the operating system’s routes. You can connect to a VPN independently and leave the system proxy settings unchanged.

![WirePilot’s Russian-language dashboard showing two demo providers and four per-app routing rules](docs/overview.png)

## Features

- **Local proxy.** HTTP CONNECT and SOCKS5 share a single port on `127.0.0.1`. WirePilot looks for a free port starting at 2316.
- **Provider import.** Copy providers from installed apps, paste a link or open a configuration file or QR code. WirePilot supports VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, WireGuard and AmneziaWG. You can also import compatible AmneziaVPN client exports. See [supported formats and limits](docs/import.md).
- **Failover.** WirePilot checks the active connection over HTTPS. If it fails, WirePilot tries backup servers in order. You choose when to switch back to the primary server.
- **Per-app routing.** The first enabled rule that matches an app determines whether its traffic goes through the proxy or follows the direct route. [Copy application rules](docs/import.md#application-rules) from ProxyBridge 3 or 4 and Proxifier on Windows and macOS.
- **Optional VPN.** Control an existing Cisco Secure Client installation or use OpenConnect with a compatible VPN and a client certificate.

## Install and run

Download the installer for your platform from the [latest stable release](https://github.com/chuv/wirepilot/releases/latest) or [build from source](desktop/BUILD.md). If you run a version older than 0.7.4, install the new version manually once to get in-app updates.

Verify the download before running it. Neither installer has an OS publisher signature. The macOS app has an ad hoc signature and has not been notarized by Apple. Keep OS protections enabled. See the [release guide](docs/releases.md) for verification and rollback instructions.

| | Windows x64 | macOS 13+ on Apple silicon |
|---|---|---|
| Installer filename ends in | `-windows-x64.exe` | `-macos-arm64.pkg` |
| First launch | Approve the administrator prompt for setup, then open WirePilot from the Start menu. | Install the app and VPN helper together, then open `/Applications/WirePilot.app`. |
| Per-app rules | TCP and UDP interception over IPv4 requires administrator privileges. The installer includes ProxyBridgeCore and WinDivert. | The full installer includes ProxyBridge 4.3.0 for TCP and UDP over IPv4. Approve its network extension and network configuration when prompted. |
| OpenConnect | Uses a client certificate from the current user’s certificate store. | Uses a client certificate in Keychain. Always update the app and its matching helper together. |

Since 0.7.5 the Mac installer adds the original signed `/Applications/ProxyBridge.app` only if that path is free. Quit a running copy before enabling per-app rules. WirePilot starts it when needed. See [existing installations](docs/releases.md#proxybridge-on-macos) if your copy is incompatible.

### Connecting and stopping

**The first provider you add may connect immediately.** After a successful HTTPS check, WirePilot opens the local HTTP and SOCKS5 port. The dashboard shows its actual status. For explicit proxy use, enter the displayed address in your app and leave per-app proxy rules disabled.

Enabling the first **Through proxy** rule starts interception when the route is ready. Disabling the last one releases interception and leaves the explicit proxy available. On macOS, approve ProxyBridge before the first use. Editing active Mac rules or changing the VPN may require a temporary release. During that gap new connections can go directly. WirePilot asks for confirmation and tries to restore the rules afterwards.

By default, WirePilot reconnects to an available provider on launch. Starting at login and connecting the work VPN at launch are separate preferences. Earlier choices to start offline, keep the port closed or withhold permission for interception are respected until you change them.

Pause providers to keep them out of the connection order across restarts. To stop the proxy and interception for the current session, use **Settings → End session**. This leaves your work VPN alone. To quit completely, open the WirePilot menu in the Windows system tray or macOS menu bar.

### Updates

In the desktop app, open **Settings → Updates** to check manually or change the two automatic update options. By default, WirePilot checks for a newer stable release at startup and every six hours, then downloads and verifies the installer in the background. The offline demo skips these checks.

**Installation requires confirmation.** Save your work first. WirePilot exits and stops the local proxy, traffic interception, and its built-in OpenConnect VPN. Active connections may drop. Follow the prompts in the system installer.

On macOS, an in-app update tries to reopen the verified copy in Applications. If you started the installer manually or updated from 0.8.0 or earlier, reopen WirePilot yourself. Keychain can ask for your login password when a different build reads a saved profile. See [Keychain access and reopening](docs/releases.md#macos-keychain-and-reopening).

### Routing limits

WirePilot cannot guarantee that all direct traffic is blocked. IPv6, DNS, local networks, existing sockets, and process failures can all affect which route a connection takes. On Windows, WirePilot creates temporary firewall rules for TCP port 34010 and UDP port 34011. Connecting to a VPN can change system routes and DNS settings.

On macOS, choose **TCP and UDP**, **TCP** or **UDP** when editing an application rule. New rules cover both protocols. Existing TCP rules keep their original scope. UDP requires a provider that can relay datagrams. A successful HTTPS check only tests TCP.

[ProxyBridge selects a UDP flow by process](https://github.com/InterceptSuite/ProxyBridge/blob/v4.3.0_Macos/MacOS/ProxyBridge/extension/AppProxyProvider.swift#L981-L1046) before it knows the destination. WirePilot checks each intercepted datagram and forwards only public IPv4 destinations using the default route. It drops intercepted packets for IPv6, local networks, explicit routes and reserved services such as DNS. If an app needs direct UDP to a local or work network, choose **TCP** for that app. A **Direct** rule keeps the matching traffic on the system route.

The connection log shows TCP connections and matching rules. Verify the actual network path independently.

## Data and network requests

- **Updates.** The [updater](desktop/src-tauri/src/updates.rs) requests the signed manifest and installer from `github.com` over HTTPS and follows redirects to the release asset host. It uses system routes without an explicit proxy and requires no GitHub account or token.
- **Subscriptions.** When you confirm an uncached subscription or explicitly refresh a saved one, the [downloader](desktop/src-tauri/src/imports/download.rs) contacts the supplied URL over HTTPS using the operating system’s routes, without an explicit proxy. The request includes the WirePilot version. Latency checks may open a direct TCP connection to the provider’s server.
- **Health checks.** On connection and roughly every two minutes while connected, WirePilot sends an [HTTPS HEAD request](desktop/src-tauri/src/health.rs) through the selected proxy to `www.gstatic.com/generate_204`. Some response errors trigger a second request to `www.microsoft.com`. Connection failures may trigger extra checks.
- **WireGuard and AmneziaWG.** These providers run inside the proxy without installing an OS tunnel. Names sent to the proxy use the profile’s DNS through that peer. If no resolver is configured, WirePilot uses Cloudflare inside the tunnel when allowed by the peer. See [routing and DNS limits](docs/import.md#wireguard-and-amnezia).
- **Provider DNS.** In automatic mode, WirePilot first asks the system resolver for the provider server’s address. If an eligible hostname fails to resolve, WirePilot may retry through Cloudflare DNS over HTTPS (`1.1.1.1`) before connecting to the server. To disable this fallback, select the system resolver in the provider’s DNS settings. This setting does not control DNS lookups by other apps.
- **Local storage.** Windows protects imported provider data with DPAPI. On macOS, the encryption keys are stored in Keychain. WirePilot stores interface settings and rules separately in WebView local storage. Copies of the app with the same identifier may share user data.
- **Bug reports.** Configurations, connection logs, and screenshots can expose addresses, paths, and secrets. Use synthetic examples when reporting issues. See the [security policy](SECURITY.md).

## Development

### Try the offline demo

Run the following commands with Node.js 24 and npm, then open `desktop/dist-preview/WirePilot.html`. This standalone browser fixture uses synthetic data and simulates connections for UI tests. It has no access to the native provider store. The desktop app has no mode selector.

```sh
npm --prefix desktop ci --ignore-scripts --no-audit --no-fund
npm --prefix desktop run build
```

[Core and process management](src/) · [Interface](desktop/src/) · [Native Tauri code](desktop/src-tauri/src/) · [Transport](desktop/core/) · [OpenConnect](desktop/openconnect/) · [Testing and contributing](CONTRIBUTING.md) · [Releases](docs/releases.md)

## License

WirePilot’s original code is available under the [MIT License](LICENSE). Engines, libraries, and drivers have [separate license terms](THIRD_PARTY.md). Check the terms for the exact versions in your build before distributing binaries.
