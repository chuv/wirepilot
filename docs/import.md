# Copying providers and application rules to WirePilot

Open **Providers → Add provider**. You can paste a link, load an export, or ask WirePilot to search for installed applications. The search runs locally when you request it. You can also select a portable client's data directory.

## What gets copied

| Source | Supported input |
|---|---|
| Hiddify | SQLite profile list and matching JSON files in `configs`. For portable installations, select the folder containing `db.sqlite` or its parent with `data`. |
| v2rayN | `guiConfigs/guiNDB.db` using the v8 subscription and profile layout. Enabled subscriptions keep their cached servers. Manually added servers are separate. Additional subscription URLs appear without a second copy of the shared cache. |
| Clash Verge Rev | `profiles.yaml` and YAML files under `profiles`. Only local and remote profiles are considered. |
| V2rayU on macOS | Locally saved server and subscription lists. |
| Happ, INCY, v2RayTun, Hiddify, Clash | Open import links from the client or provider. For encrypted or private links, request a standard HTTPS subscription or an export from your provider. |
| WireGuard and AmneziaWG | A client `.conf` with one peer, a ZIP of such files, a text export or a QR code. Both fixed and ranged AmneziaWG headers are supported. |
| AmneziaVPN | A client `vpn://` link or self-hosted JSON/`.vpn` export with saved WireGuard, AmneziaWG or compatible Xray client settings. |
| Outline | Shadowsocks keys, `ssconf` links to HTTPS resources, and simple Shadowsocks JSON. |

A client may use a different storage layout. If its profiles are missing, try selecting the data folder or exporting the servers as text. Close the other app and repeat the search if its database is busy. WirePilot never starts the other app.

**Review the selection.** New profiles with cached servers are preselected. Existing copies and subscriptions that require a download start unchecked. A repeat import replaces an existing copy only when you select it. Pause the active provider or switch to another one first. If you have no providers yet, check which one will be used first. It may connect after import. Add backups separately.

WirePilot stores an independent encrypted copy of each selected record. Editing or deleting the original client configuration has no effect on a saved provider. A copied subscription retains its own HTTPS URL for manual refresh. Refresh contacts the provider directly and may count as a device activation. Changes made by the provider, including revocation, still apply. Refreshing a subscription can replace local edits. Failed downloads, HTML pages and empty results leave the saved servers in place. If the selected server no longer matches exactly, review the proposed replacement before saving. Cancel to keep your old copy.

### Compatibility and skipped entries

WirePilot imports individual servers. It rejects recognized proxy chains and routed load balancers because using an intermediate server on its own could change your exit. Client routing rules, DNS policies and local listeners stay in the original app. A list can contain independent working servers alongside unsupported entries. When available, the summary separates duplicates, provider notices, unsupported settings and malformed entries. Older copies and some app caches only have a total.

- For VLESS, VMess and Trojan WebSocket share links with TLS, an explicit server name takes priority. If omitted, WirePilot can use the DNS name in the WebSocket Host header. The HTTP header keeps its port. Certificate verification remains enabled.
- Supported variants include Outline Shadowsocks keys with `outline=1`, Hysteria2 connections with upload and download rates, and INCY imports containing a Base64 WireGuard client file. Hysteria2 port hopping, custom REALITY `spiderX` paths and additional verification keys require a different configuration.
- Send each subscription as a single HTTPS URL or an open client import link. Encode embedded URLs with multiple query parameters when using a wrapper such as `hiddify://install-sub?url=…`. Nested import actions and automatic downloads from server lists are unsupported.

### Checking servers

On the first connection to a new subscription, WirePilot tries up to three servers in list order before the configured backups. It saves the first successful HTTPS result as your selection. This search excludes paused providers, subscriptions containing WireGuard or AmneziaWG, and unencrypted VLESS. Existing selections stay pinned. Select a server manually to stop automatic selection even before the first successful connection.

In **Providers → Server**, use **HTTPS** on a row or filter the list and choose **Check matches**. A check sends a real request through the selected server without switching your apps to it. Up to four tests run at once. Stop cancels queued tests. Requests already in progress may finish. Results show time to the first response and do not establish UDP support. The active WireGuard peer uses its existing tunnel. Another profile with the same key pair may show as busy.

For manual tests using a successful system DNS lookup, WirePilot uses one public IP address. A domain-based gRPC transport without TLS cannot be tested this way because the transport would lose its original authority. The saved connection stays unchanged.

### Subscription downloads

Add each HTTPS subscription separately. A list of server links is a local document. WirePilot never follows additional subscription URLs found inside it. If the download fails, the error distinguishes timeouts, certificate problems, access restrictions, invalid responses and device limits. A timeout alone does not establish that the subscription has expired.

Some providers require a [device ID (HWID)](https://docs.rw/features/hwid-device-limit/). WirePilot sends the first request without an ID. If the server explicitly requests one, you can approve a second request or cancel. Registration can use a device slot even if you cancel later. An account at its limit may require removing an old device through the provider.

- The ID comes from a random local seed and the HTTPS origin (host and port). WirePilot does not read hardware serial numbers. Links on the same origin share an ID, even when a subscription token changes.
- Approval applies to this subscription and its manual refreshes. The ID stays stable across app updates while the local data remains intact. If local data is lost or replaced, refresh stops before sending a different ID. Removing a local subscription does not unregister the device with the provider.
- WirePilot also asks for approval when an uncached client import or a manual refresh first requires an ID. Declining keeps the previous plan. A batch that fails before saving rolls back the new local copies. This cannot undo registration with the provider.

### VLESS without TLS

Prefer TLS or REALITY. With unencrypted VLESS over TCP, the [access ID is sent in the request header](https://github.com/XTLS/Xray-core/blob/main/proxy/vless/encoding/encoding.go). Anyone who captures it can use it to connect. HTTPS protects the subscription download only.

WirePilot recognizes an explicit VLESS link with a port, `type=tcp` or `type=raw`, `encryption=none` and `security=none`. Paste it directly or import a list of these links, including a Base64 subscription. Review the warning before saving. The provider starts paused, so enable it manually when ready. Mixed lists keep compatible protected alternatives and skip unencrypted VLESS entries. Editing or refreshing a protected provider cannot switch it to unencrypted VLESS.

## Application rules

Use **Applications → Import rules → Find on this computer**. Select a saved profile, review its applications and routes, then add the checked entries. WirePilot appends independent rules in order. Editing or removing the original profile has no effect after import. A second search never updates your saved rules automatically. All proxy rules use the WirePilot provider queue. Proxy addresses, credentials and provider lists stay in the source app.

| Source | Windows | macOS |
|---|---|---|
| ProxyBridge 3 | Saved `config.json` in the ProxyBridge data folder | Saved rules in ProxyBridge preferences |
| ProxyBridge 4 | `.pbprofile` files in the profiles folder, with the active profile first | The current working rules and saved profiles in ProxyBridge preferences |
| Proxifier | User `.ppx` profiles in Proxifier and Proxifier4, plus shared `Default.ppx` | Proxifier 3 profiles in the app container and older profiles in Application Support |

The search runs locally on request. macOS may ask for access to other apps' data. You can also use **Choose file** to open a local ProxyBridge JSON export or profile, or a Proxifier XML profile for the same platform. Files are limited to 1 MiB and 512 selectors. Use a full ProxyBridge 4 profile when a rule refers to a particular proxy. If ProxyBridge 3 shows rules that are missing from disk, save or export them first.

- Windows accepts exact executable names and full local EXE paths. TCP and combined TCP/UDP rules are supported. UDP-only rules are skipped on Windows.
- On macOS, process names and bundle identifiers must resolve to a single local executable. WirePilot checks Applications, Utilities and common command-line directories. A main executable rule may miss traffic from separate helpers or system services. An explicit ProxyBridge `.app/*` pattern includes nested processes. Check the paths in the preview. Rules can be imported without a compatible interception engine. Applying them requires ProxyBridge 4.3.0 and your permission.
- Proxifier rules use TCP. When ProxyBridge identifies an HTTP proxy, a combined rule imports as TCP. macOS can also import UDP-only rules for compatible routes.
- WirePilot skips global defaults, address or port filters, blocks, chains and unsupported wildcards. If an omitted condition could affect subsequent rules, the new rules start disabled. Review the skipped items before enabling them. Existing rules retain priority. The plan holds up to 64 rules.

## WireGuard and Amnezia

Use **Add provider** for these profiles. WirePilot creates an in-process network stack for the selected provider. Only applications routed to the proxy and clients explicitly using its port send traffic through this stack. No system VPN adapter, system route, DNS server or proxy setting is installed by the new transport. OpenConnect remains a separate work VPN.

- The client configuration needs an interface address and private key, plus one peer with its public key, endpoint and allowed IPs. The peer stays fixed. The importer accepts standard WireGuard and supported AmneziaWG settings through 3.1, including a preshared key, keepalive and MTU. Keep the original application disconnected while using the same WireGuard client identity. The server may move an active session to the most recent client.
- For multiple servers, choose a ZIP with one `.conf` per server. It is read in memory and becomes one provider with selectable servers. Up to 128 entries, 128 KiB per profile and 2 MiB in total after decompression are supported. Encrypted archives, system hooks, multi-peer configurations and protected operating-system stores are unsupported.
- The provider DNS preference on the dashboard applies to the peer hostname. Destination names passed to the proxy are resolved inside the tunnel using the profile's DNS servers. When the list is empty, the in-tunnel default is Cloudflare (`1.1.1.1` or `2606:4700:4700::1111`) only if reachable through the configured peer. Names resolved by the application itself remain outside this mechanism.
- WirePilot preserves `AllowedIPs`. A restricted profile may import successfully and still fail the internet health check if it does not route the test sites or a DNS server. Local and private destinations remain excluded. WirePilot does not silently widen the peer's routes.
- AmneziaVPN is an export format here. Choose a client sharing key, never server management credentials. The copy keeps the supported connection parameters. A server login, remote account, private management key or automatic provisioning API is not needed. Unsupported containers are skipped with a warning if any usable server remains.

## Formats and limits

- Paste an individual URI, a list of links, Base64 or URL-safe Base64. JSON exports can contain sing-box outbounds or Xray profiles, including arrays and both nested and flat server settings. A single-peer WireGuard endpoint in sing-box JSON and inline WireGuard proxies in Clash YAML are also supported. Clash and Mihomo YAML must include inline proxy entries.
- Use files up to 2 MiB. For QR codes, choose a PNG file or paste an image into the input. The image must contain a single code and be at most 2048 × 2048 pixels. Decoding happens locally.
- Supported proxy protocols include VLESS, VMess, Trojan, Shadowsocks, Hysteria2 (including `hy2`) and TUIC. Tested VLESS combinations include REALITY with Vision and TLS with WebSocket, gRPC or basic XHTTP. Advanced transport settings and plugins may be unsupported. Identical links that differ only by display name are merged. Different credentials on the same host and port remain separate.
- Only validated server options reach the transport engine. WirePilot does not run scripts, follow nested provider URLs, read external certificate paths or apply another client's DNS, routing, proxy group or tunnel policy. A single supported inline server CA is scoped to the corresponding outbound. It does not change system trust.
- HTTP subscriptions and subscriptions pointing to private or loopback addresses are rejected. Loopback proxy endpoints are also rejected. Review skipped servers before relying on an import.
- OpenVPN profiles and Amnezia account-only keys are unsupported. The separate work VPN feature uses Cisco Secure Client or OpenConnect.

Parsing a profile confirms its format. Check connectivity on the dashboard and verify the actual network path for the apps you route.
