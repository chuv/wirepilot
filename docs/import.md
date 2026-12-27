# Copying providers to WirePilot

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

WirePilot stores an independent encrypted copy of each selected record. Editing or deleting the original client configuration has no effect on a saved provider. A copied subscription retains its own HTTPS URL for manual refresh. Refresh contacts the provider directly and may count as a device activation. Changes made by the provider, including revocation, still apply. Refreshing a subscription can replace local edits. Failed downloads, HTML pages and empty results leave the saved servers in place.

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
