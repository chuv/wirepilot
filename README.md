# <img src="desktop/src-tauri/icons/icon.png" width="38" alt=""> WirePilot

**Route selected apps through a proxy on Windows and macOS.** WirePilot lets you choose which apps use a provider and which follow the system route. It can switch to a backup when the connection fails and return when the preferred provider is stable. Your system proxy stays unchanged, and you can manage a work VPN separately.

[Download the latest release](https://github.com/chuv/wirepilot/releases/latest) · [Mac installation guide](docs/install-macos.md) · [Supported providers](docs/import.md)

![WirePilot in English showing automatic return enabled below the backup provider, an active work VPN, three applications using the proxy and Chrome using the direct route](docs/overview.png)

## Install

Open [GitHub Releases](https://github.com/chuv/wirepilot/releases/latest) and expand **Assets**. Download the installer for your platform and `SHA256SUMS.txt`. [Verify the download](docs/releases.md#verify-a-manual-download) before running it.

| Platform | Choose the file ending in | Install and open |
|---|---|---|
| **Windows x64** | `-windows-x64.exe` | Run setup, approve the administrator prompt and open **WirePilot** from Start. |
| **macOS 13+ · Apple silicon** | `-macos-arm64.pkg` | Install the full package, then open **Applications → WirePilot**. [Follow the illustrated Mac guide](docs/install-macos.md) for the security prompts and network extension. |

> [!IMPORTANT]
> **Neither installer has an OS publisher signature.** Windows may show an unknown publisher warning. The Mac app is ad hoc signed and has no Apple notarization. A matching checksum confirms the bytes match the release, but cannot establish who published it. The [signed update manifest](docs/releases.md#verify-a-manual-download) provides a separate verification method with a trusted key.
>
> Keep system protections enabled. Stop if verification fails or the OS reports malware. See [Microsoft SmartScreen](https://learn.microsoft.com/en-us/windows/security/operating-system-security/virus-and-threat-protection/microsoft-defender-smartscreen/) and [Apple’s explanation of Mac warnings](https://support.apple.com/en-us/102445).

## Set up your first route

1. **Providers → Add provider.** Paste a link, open a configuration or QR code, or copy providers from [installed clients](docs/import.md). The first provider may connect immediately.
2. **Overview → Connection order.** Select the primary provider and add backups in the order you want WirePilot to try them. All proxied apps share this connection.
3. **Applications → Add application.** Choose **Through proxy** or **Direct**. The first enabled match wins. You can also [import rules from ProxyBridge 3, ProxyBridge 4 or Proxifier](docs/import.md#application-rules). Copies stay independent of the source app.

The interface starts in Russian on Russian-language systems and English everywhere else. Change it in **Settings → Language** or **Настройки → Язык интерфейса** without reconnecting.

### What can I connect?

- **Proxy providers.** VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, WireGuard, AmneziaWG and compatible AmneziaVPN client exports. WireGuard-based providers run inside WirePilot without installing a system VPN. [Formats and limitations](docs/import.md)
- **Apps with their own proxy settings.** Enter the address shown on Overview. HTTP CONNECT and SOCKS5 share a local port on `127.0.0.1`, starting at 2316. Per-app rules are optional for these clients.
- **Selected websites.** We recommend the [SmartProxy browser extension](https://github.com/salarcode/SmartProxy#download-from-store). In SmartProxy, choose SOCKS5, enter `127.0.0.1` and the active port from **Overview**, then add rules for the sites you want. Leave browser interception off so WirePilot doesn't also proxy sites that SmartProxy sends directly.
- **Work VPN.** Control Cisco Secure Client or connect separately with OpenConnect and a client certificate from the Windows certificate store or macOS Keychain. A work VPN can change system routes and DNS.

### How automatic switching works

On the first connection to a new multi-server subscription, WirePilot tries up to three servers in order. It remembers the first server that passes an HTTPS check. Choosing a server yourself pins that selection. To check other servers without switching, open **Providers → Server** and use **HTTPS** or **Check all**. [Details and exceptions](docs/import.md#checking-servers)

WirePilot checks the active route over HTTPS about every two minutes. If an automatic check fails while the proxy engine is running, WirePilot keeps the route in place and checks it again after **15 seconds**. A second failure starts a search for a working backup. On startup or during a manual route check, WirePilot can try backups immediately.

WirePilot keeps the current engine running until a replacement passes its HTTPS check. If the engine stops, forwarding pauses until a route passes. If no route works, WirePilot retries after **30 seconds**, starting with the current provider, then trying providers below it and finally those above it. This recovery runs even with automatic return off. Paused providers keep their places and are skipped.

**Return to higher-priority providers** is on by default. You can turn it off on **Overview**, below the provider list in **Connection order**. While a backup is working, WirePilot tests up to three higher-priority providers per round without sending your applications’ traffic through them. A candidate needs six consecutive successful checks (about 12 minutes) and a final HTTPS check before it takes over. A provider that fails again within 15 minutes must wait 15 minutes before return checks resume. Repeated failures extend the wait to 30 and then 60 minutes.

The local port stays the same. Existing connections may drop during a switch. WirePilot requests a system notification after an automatic switch. Your OS controls banners and sounds. Turning off automatic return leaves failover and manual switching available.

### Running and stopping

- The first enabled proxy rule starts interception when the route is ready. Turning off the last one leaves the local proxy available. On Windows, interception requires administrator privileges and uses the included ProxyBridgeCore and WinDivert components.
- You can start, quit and restart apps while interception is active. Rules apply to new connections. On Windows, **Substring** checks the full path, including the filename, even if the preview showed zero matches. For example, `editor.exe` also matches `my-editor.exe`. Choose **EXE name** to match just the filename or use an exact path to select one copy. Windows selectors use ASCII and ignore case. On macOS, choose the app bundle or an executable by its full path.
- On macOS, quit the standalone ProxyBridge interface before applying rules. WirePilot starts the verified ProxyBridge 4.3.0 app when needed. The installer preserves an [existing copy](docs/releases.md#proxybridge-on-macos). You can import rules before installing a compatible version.
- By default WirePilot reconnects at launch. Starting at login and connecting the work VPN at startup are separate preferences. Earlier choices to start offline, close the port or withhold permission for interception are respected.
- **Settings → End session** stops the proxy and interception, leaving the work VPN alone. Closing the window keeps WirePilot running. Quit from the Windows system tray or macOS menu bar to also stop the built-in OpenConnect tunnel.

### Connections and traffic

**Log → Connections** groups TCP and UDP observations by executable path or Mac app bundle. To find an app that needs a rule, select **No rule** and run the app while the log is visible. You can filter by protocol. Click **+** to create a rule for the observed path, or the pencil to edit an existing rule. A TCP-only rule leaves the app's UDP sockets visible under **No rule**.

Expand a row to see processes and endpoints. The two counts show observations in the latest snapshot and in the filtered history. Choose **Timeline** for a continuous list. WirePilot remembers the view. Snapshots run every two seconds while this tab is visible and keep up to 500 observations in memory. Short-lived sockets can be missed.

An open UDP socket can be idle. Windows reports the local endpoint and owner. macOS can also report the peer of a connected UDP socket. **UDP · via proxy** identifies a destination WirePilot forwarded a datagram to during the sampling interval. These observations are separate from socket rows because the relay does not know the original PID or local port. A Windows rule label alone cannot be used as an executable path. The log keeps up to 256 distinct app and UDP destination pairs per interval in memory and discards pending observations on pause.

**Traffic** shows apps or providers with the highest total usage first. Click a column heading to sort by name, share, download, upload or total. Click again to reverse the order. Expand an app to see its providers, or a provider to see its apps. The same sort order applies to the expanded rows.

**Now** shows the average rate over ten seconds. Totals cover 5 minutes, 1 hour, 24 hours, 7 days, 30 days or 365 days. The two shortest totals include the current minute, the 24-hour total includes the current hour, and longer ranges include the current UTC day. Counting continues when you leave the page or hide the window.

- WirePilot counts bytes forwarded at its proxy, including intercepted TCP and UDP. The public proxy port counts TCP, including local negotiation. Explicit SOCKS5 UDP datagrams bypass these counters. Direct connections, the separate work VPN, route probes and provider tunnel overhead are excluded. Your provider's usage figures can differ.
- Intercepted traffic follows the matching app rule and the active provider at transfer time. Identical filenames are combined. Windows substring rules group matching apps under one label. If more than 32 Windows proxy rules are configured, 31 get individual counters, prioritizing enabled rules when applied. The others share **Unknown application** and keep their routes. Explicit clients whose socket owner cannot be confirmed also appear there.
- **Clear traffic history** removes the local totals for all periods without stopping the proxy. This is separate from clearing the log.

### Troubleshooting OpenConnect

Open **Log → Events** to distinguish DNS, connection, timeout, TLS and certificate failures. On Windows, WirePilot checks the gateway through Windows PowerShell before starting OpenConnect. A separate interceptor can affect that check. If a warning appears, check its rules for `powershell.exe` and `openconnect.exe`. The warning alone does not establish why a connection failed.

Events include the failure category, elapsed time and a Windows error number when available. They omit exception text, gateway addresses, certificates and credentials. Older Windows logs can show `oc_trust` for any failure during the TLS handshake.

### Updates

In **Settings → Updates**, choose whether to check for releases at startup and every six hours, and whether to download verified installers automatically. Both options start enabled. **Installation always requires confirmation** and stops the running session. Versions before 0.7.4 require one manual update.

On a Mac, reopen WirePilot yourself after a manual install or an update from 0.8.0 or earlier. Later in-app updates try to reopen the verified app automatically. Keychain may ask for access after an update. [Keychain access and reopening](docs/releases.md#macos-keychain-and-reopening)

## Routing limits

**WirePilot cannot guarantee that all direct traffic is blocked.** New connections can go directly when rules pause during a VPN change or an edit on macOS. IPv6, DNS, local networks, existing sockets, and process failures can all affect which route a connection takes. On Windows, WirePilot creates temporary firewall rules for TCP port 34010 and UDP port 34011. Connecting to a VPN can change system routes and DNS settings.

On macOS, choose **TCP and UDP**, **TCP** or **UDP** when editing an application rule. New rules cover both protocols. Existing TCP rules keep their original scope. UDP requires a provider that can relay datagrams. A successful HTTPS check only tests TCP.

[ProxyBridge selects a UDP flow by process](https://github.com/InterceptSuite/ProxyBridge/blob/v4.3.0_Macos/MacOS/ProxyBridge/extension/AppProxyProvider.swift#L981-L1046) before it knows the destination. WirePilot checks each intercepted datagram and forwards only public IPv4 destinations using the default route. It drops intercepted UDP traffic to IPv6 addresses, local networks, destinations with explicit routes and reserved ports, with one exception for DNS.

For a standard single-question DNS query intercepted on UDP port 53, WirePilot replies locally with the DNS truncation flag (`TC`). This asks the client to retry over TCP to the same DNS server using the system route. WirePilot does not send the query to the proxy provider.

If DNS fails because the client ignores truncated replies or TCP port 53 is unavailable, choose **TCP** for the app. This also helps apps that need direct UDP access to local or work networks. It leaves all of the app's UDP traffic on the system route. A **Direct** rule keeps all matching traffic on the system route.

The rule column in the log describes how a new connection would be handled. Verify the actual network path independently.

<details>
<summary><strong>Data, storage and network requests</strong></summary>


- **Updates.** The [updater](desktop/src-tauri/src/updates.rs) requests the signed manifest and installer from `github.com` over HTTPS and follows redirects to the release asset host. It uses system routes without an explicit proxy and requires no GitHub account or token.
- **Subscriptions.** When you confirm an uncached subscription or explicitly refresh a saved one, the [downloader](desktop/src-tauri/src/imports/download.rs) contacts the supplied URL over HTTPS using the operating system’s routes, without an explicit proxy. The request includes the WirePilot version. Some providers also require a [device ID](docs/import.md#subscription-downloads). WirePilot asks before sending one. [VLESS without TLS](docs/import.md#vless-without-tls) exposes your access ID and requires separate confirmation.
- **Health checks.** WirePilot sends an [HTTPS HEAD request](desktop/src-tauri/src/health.rs) through the server being tested to `www.gstatic.com/generate_204`. A timeout, network or TLS failure, or rejected HTTP response can trigger a second request to `www.microsoft.com`. Checks run on connection, about every two minutes while connected, on manual tests and during [automatic switching and recovery](#how-automatic-switching-works). Connection errors can trigger extra checks. WirePilot tests candidates on isolated connections. A candidate that would reuse the active WireGuard key pair is unavailable even for a manual switch. End the current session first to use that pair with a different server.
- **WireGuard and AmneziaWG.** These providers run inside the proxy without installing an OS tunnel. Names sent to the proxy use the profile’s DNS through that peer. If no resolver is configured, WirePilot uses Cloudflare inside the tunnel when allowed by the peer. See [routing and DNS limits](docs/import.md#wireguard-and-amnezia).
- **Provider DNS.** In automatic mode, WirePilot first asks the system resolver for the provider server’s address. If an eligible hostname fails to resolve, WirePilot may retry through Cloudflare DNS over HTTPS (`1.1.1.1`) before connecting to the server. To disable this fallback, select the system resolver in the provider’s DNS settings. This setting does not control DNS lookups by other apps.
- **Local storage.** Windows protects imported provider data with DPAPI. On macOS, the encryption keys are stored in Keychain. WirePilot stores interface settings and rules separately in WebView local storage. Copies of the app with the same identifier may share user data.
- **Traffic history.** WirePilot stores time buckets, app names or rule labels, local provider IDs and byte counts in `traffic-v1.jsonl` in the local app data directory. It keeps up to 365 UTC days and excludes full paths, destinations and packet contents. Changes are saved about every two minutes and on normal exit. A crash can lose the latest interval.
- **Bug reports.** Configurations, connection logs, and screenshots can expose addresses, paths, and secrets. Use synthetic examples when reporting issues. See the [security policy](SECURITY.md).

</details>

## Development

[Build from source](desktop/BUILD.md) · [Verification and rollback](docs/releases.md) · [Contributing](CONTRIBUTING.md)

### Try the offline demo

Run the following commands with Node.js 24 and npm, then open `desktop/dist-preview/WirePilot.html`. This standalone browser fixture uses synthetic data and simulates connections for UI tests. It has no access to the native provider store. The desktop app has no mode selector.

```sh
npm --prefix desktop ci --ignore-scripts --no-audit --no-fund
npm --prefix desktop run build
```

[Core and process management](src/) · [Interface](desktop/src/) · [Native Tauri code](desktop/src-tauri/src/) · [Transport](desktop/core/) · [OpenConnect](desktop/openconnect/) · [Testing and contributing](CONTRIBUTING.md) · [Releases](docs/releases.md)

## License

WirePilot’s original code is available under the [MIT License](LICENSE). Engines, libraries, and drivers have [separate license terms](THIRD_PARTY.md). Check the terms for the exact versions in your build before distributing binaries.
