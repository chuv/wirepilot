# Install WirePilot on macOS

You need a Mac with **Apple silicon**, macOS 13 or later and administrator approval. If you’re upgrading manually, disconnect OpenConnect and quit WirePilot from the menu bar first.

## 1. Download and check the package

From **Assets** on the [latest WirePilot release](https://github.com/chuv/wirepilot/releases/latest), download the file ending in **`-macos-arm64.pkg`** and `SHA256SUMS.txt`.

In Terminal, type `shasum -a 256`, add a space, drag the downloaded package into the window and press **Return**. Compare the entire result before the filename with the hash for that exact file in `SHA256SUMS.txt`. **Stop if they differ.**

> [!IMPORTANT]
> The installer has no Apple Developer ID signature. WirePilot has an ad hoc signature and Apple hasn’t notarized it. A matching checksum alone can’t identify the publisher. For stronger verification, [check the signed release manifest](releases.md#verify-a-manual-download) with a previously trusted key fingerprint.

## 2. Open the installer

Double-click the verified package in Finder. If Installer opens, continue to step 3. The illustrations below show the relevant controls. Their layout varies by macOS version.

If macOS can’t verify the developer or check the package for malicious software, proceed **only if you trust the source and have verified the download**. Keep Gatekeeper enabled. **Stop** if macOS reports damage, malware or a threat to your computer.

1. Dismiss the warning. Open **System Settings → Privacy & Security** and scroll to **Security**.
2. Check that the warning names your WirePilot package. Choose **Open Anyway** and confirm when prompted.

![Illustration of the Security section in Privacy & Security with Open Anyway beside the WirePilot package](macos/open-anyway.svg)

The option appears for [about an hour after the first attempt](https://support.apple.com/guide/mac-help/mh40616/mac). On a managed Mac, contact your administrator if it’s unavailable. [Apple’s guide shows the different warnings](https://support.apple.com/en-us/102445).

## 3. Install and launch WirePilot

In Installer, choose **Continue → Install** and approve the installation. Open **WirePilot** in **Finder → Applications**. The full package installs the app and its matching privileged OpenConnect helper together.

Add a provider in **Providers**. The first provider can connect immediately. If you only need the local HTTP or SOCKS5 proxy, use the address on the dashboard in your app’s proxy settings. You can skip step 4.

## 4. Allow routing for selected apps

Quit the standalone ProxyBridge app if it’s running. In WirePilot, open **Applications**, add a **Through proxy** rule and confirm that WirePilot may apply it. WirePilot starts ProxyBridge in the background.

When macOS asks for approval, open **System Settings**.

- **macOS 15 and later** — In **General → Login Items & Extensions**, find **Network Extensions** under **Extensions**. Choose **By Categories** if needed, then turn on **ProxyBridge**.
- **macOS 13 and 14** — In **Privacy & Security**, scroll to **Security** and choose **Allow** beside the ProxyBridge extension notice.

![Illustration of General, Login Items & Extensions and the switch for ProxyBridge in Network Extensions](macos/network-extension.svg)

Approve ProxyBridge’s request to add a network configuration. If WirePilot timed out while you were in Settings, apply the rules again. Reopen the selected app so it makes new connections. [ProxyBridge’s approval guide](https://proxybridge.interceptsuite.com/docs/installation-macos/) includes screenshots.

**Already have ProxyBridge?** The installer adds the signed ProxyBridge 4.3.0 app only when `/Applications/ProxyBridge.app` is absent. If your copy is incompatible, [install the supported version](releases.md#proxybridge-on-macos) and restart WirePilot.
