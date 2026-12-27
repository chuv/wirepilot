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
| Outline | Shadowsocks keys, `ssconf` links to HTTPS resources, and simple Shadowsocks JSON. |

A client may use a different storage layout. If its profiles are missing, try selecting the data folder or exporting the servers as text. Close the other app and repeat the search if its database is busy. WirePilot never starts the other app.

**Review the selection.** New profiles with cached servers are preselected. Existing copies and subscriptions that require a download start unchecked. A repeat import replaces an existing copy only when you select it. Pause the active provider or switch to another one first. If you have no providers yet, check which one will be used first. It may connect after import. Add backups separately.

WirePilot stores an independent encrypted copy of each selected record. Editing or deleting the original client configuration has no effect on a saved provider. A copied subscription retains its own HTTPS URL for manual refresh. Refresh contacts the provider directly and may count as a device activation. Changes made by the provider, including revocation, still apply. Refreshing a subscription can replace local edits. Failed downloads, HTML pages and empty results leave the saved servers in place.

## Formats and limits

- Paste an individual URI, a list of links, Base64 or URL-safe Base64. JSON exports can contain sing-box outbounds or Xray profiles, including arrays and both nested and flat server settings. Clash and Mihomo YAML must include inline proxy entries.
- Use files up to 2 MiB. For QR codes, choose a PNG file or paste an image into the input. The image must contain a single code and be at most 2048 × 2048 pixels. Decoding happens locally.
- Supported proxy protocols include VLESS, VMess, Trojan, Shadowsocks, Hysteria2 (including `hy2`) and TUIC. Tested VLESS combinations include REALITY with Vision and TLS with WebSocket, gRPC or basic XHTTP. Advanced transport settings and plugins may be unsupported. Identical links that differ only by display name are merged. Different credentials on the same host and port remain separate.
- Only validated server options reach the transport engine. WirePilot does not run scripts, follow nested provider URLs, read external certificate paths or apply another client's DNS, routing, proxy group or tunnel policy. A single supported inline server CA is scoped to the corresponding outbound. It does not change system trust.
- HTTP subscriptions and subscriptions pointing to private or loopback addresses are rejected. Loopback proxy endpoints are also rejected. Review skipped servers before relying on an import.
- WireGuard, AmneziaWG, AmneziaVPN exports, OpenVPN profiles and ZIP archives are unsupported. A QR code containing such a profile does not make it compatible. The separate work VPN feature uses Cisco Secure Client or OpenConnect.

Parsing a profile confirms its format. Check connectivity on the dashboard and verify the actual network path for the apps you route.
