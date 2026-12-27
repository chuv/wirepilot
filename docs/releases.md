# Releases and updates

Get the [latest stable release](https://github.com/chuv/wirepilot/releases/latest) from GitHub. Version 0.7.4 introduced the updater. If you have an earlier build, install a release manually once to join the stable channel.

## Install a release

Download the installer for your platform from a published stable release. The names below use 0.7.4 as an example.

| Platform | File | What setup installs |
|---|---|---|
| Windows x64 | `WirePilot-0.7.4-windows-x64.exe` | WirePilot and its helpers in `Program Files\WirePilot Desktop`, plus a Start menu shortcut for all users |
| macOS 13+ on Apple silicon | `WirePilot-0.7.4-macos-arm64.pkg` | `/Applications/WirePilot.app`, the matching OpenConnect helper under `/Library/PrivilegedHelperTools`, and its launch daemon |

Both installers need administrator approval. **Neither has an OS publisher signature.** The macOS application has an ad hoc signature and lacks Apple notarization. Windows or macOS may warn about or block installation. Keep system protections enabled. The update signature described below authenticates the installer bytes independently of these OS checks.

Before installing manually, disconnect the built-in VPN and quit WirePilot from the system tray or menu bar. Closing the main window can leave the app running.

- **Windows.** Start WirePilot from the Start menu. Setup tries to preserve the current user’s sign-in choice, including an elevated scheduled task. If setup reports a migration warning, review the startup settings before your next sign-in. Uninstalling keeps settings and protected copies.
- **macOS.** Open the copy in `/Applications`. If you previously ran an unpacked copy elsewhere, check your login items and shortcuts. The helper accepts the app build it was packaged with. Always replace both together using the full installer.

### ProxyBridge on macOS

Starting with 0.7.5, the full installer adds the original signed [ProxyBridge 4.3.0](https://github.com/InterceptSuite/ProxyBridge/releases/tag/v4.3.0_Macos) to `/Applications` when `ProxyBridge.app` is absent. This works offline. Installation leaves any existing copy, other file or symbolic link at that path untouched. It also leaves `/usr/local/bin/proxybridge` alone. Updating or rolling back WirePilot leaves ProxyBridge installed.

You can import and edit application rules with an older version installed. WirePilot checks the signature and the expected executable hash before enabling interception. If an incompatible copy is present, manage it separately and install the supported version before restarting WirePilot. Users of the 0.7.4 installer or the standalone app ZIP need to install ProxyBridge themselves for per-app interception.

Quit the standalone ProxyBridge interface before using per-app rules. WirePilot starts the bundled app in command-line mode. On first use, [approve the ProxyBridge extension and network configuration](install-macos.md#4-allow-routing-for-selected-apps) in macOS when prompted. Retry enabling the rules if approval took longer than the startup timeout. The explicit proxy and OpenConnect work without these approvals.

### Verify a manual download

For a quick integrity check, compare the SHA-256 hash of your installer against `SHA256SUMS.txt` from the release. On Windows, use `Get-FileHash -Algorithm SHA256` with the installer path. On macOS, use `shasum -a 256`. A checksum downloaded alongside the file cannot establish who published it.

For signature verification, use a trusted checkout of the matching WirePilot version with a previously trusted [public key fingerprint](../desktop/update-signing.sha256). Put **both** installers, `update.json`, and `SHA256SUMS.txt` in a directory called `release`. From the checkout root, run this command with Node.js 24.

```sh
node tools/release.mjs verify v0.7.4 release
```

Verification needs no private key. The command checks the version, signing key, signature, expected filenames, file formats, lengths, and hashes. The source ZIP is outside the signed update manifest.

## Update an installed copy

In the desktop app, open **Settings → Updates**. Both automatic options default to on. The offline demo does not contact the update service.

- **Automatic checks** run at startup and every six hours while the app is running. You can also check manually.
- **Background downloads** fetch the installer for your platform after a check finds a newer stable version. Turn this off to download only when you choose. To avoid automatic update requests entirely, turn off both options.
- **Installation** always requires confirmation. You can leave a downloaded update pending while you work. Save anything that depends on the network before confirming. WirePilot exits and stops the proxy, traffic interception, and the built-in OpenConnect session. Finish the update in the system installer.

On Windows, setup tries to restart WirePilot after an in-app update. Check your version, startup settings and connections after installation.

**If setup disappears after confirmation in WirePilot 0.8.1 or 0.8.2 on Windows**, follow the manual installation steps above. Verify the installer, quit WirePilot from the system tray if it is still running, then run the installer directly. You can install over your existing copy. Open WirePilot from the Start menu afterward. These versions can close setup when they stop their background processes.

### macOS Keychain and reopening

An update started in WirePilot closes the old app and opens the system installer. For up to 30 minutes a one-time process running as the same user waits for a new receipt for the expected version. It checks the installed bundle in `/Applications`, its signature and the executable hash from the verified package before asking macOS to open it. Cancellation does not start the app. The process removes its own temporary package after installation or cancellation. If the installer is still open at timeout, it leaves the package alone. There is no permanent login item for this task.

Open `/Applications/WirePilot.app` yourself after a manual installation or when updating **from 0.8.0 or earlier**. Those versions have no relaunch process. The full installer replaces the app at this single location. If Spotlight shows other copies, check the paths of unpacked ZIPs and local builds.

The Keychain item `dev.wirepilot.desktop.work-vpn.v1` protects the saved OpenConnect profile. The macOS dialog asks for the login keychain password. WirePilot never receives that password. After a successful read, reconnects in the same process reuse the unchanged gateway, group and certificate fingerprint. Editing or removing the profile, changing its encrypted record or quitting the app invalidates this copy. Each connection still authenticates with the selected certificate.

Check the app and item before granting access. [Allow Once and Always Allow](https://support.apple.com/guide/keychain-access/kyca1243/mac) have different lifetimes. To let the same trusted build reopen that profile across launches, choose **Always Allow** for that item. An [ad hoc signature identifies a specific build](https://developer.apple.com/documentation/technotes/tn3127-inside-code-signing-requirements). After an update macOS may ask again. Provider keys and the certificate's private key have separate permissions.

### Network access and trust

The [native updater](../desktop/src-tauri/src/updates.rs) uses the system curl executable and OS routes without an explicit proxy. It fetches `https://github.com/chuv/wirepilot/releases/latest/download/update.json`, then downloads the selected installer from the matching `vX.Y.Z` release. Requests may follow HTTPS redirects to GitHub’s asset hosts, such as `release-assets.githubusercontent.com`. No personal token or GitHub login is required.

WirePilot verifies the Ed25519 signature against the public key fingerprint built into the app. It accepts a newer numeric `X.Y.Z` version for `dev.wirepilot.desktop`, checks the installer’s signed size and SHA-256 digest, and repeats the file check before launch. The size limit is 128 MiB per installer. An invalid signature or mismatched file blocks installation.

### Recovery

If a check fails, confirm that a stable release and its assets exist and are reachable. If verification fails, stop and investigate the release before retrying. Do not bypass the checks.

The updater does not automatically roll back or offer downgrades. To revert, quit WirePilot and run a previously verified full installer for the older version. Keep a safe backup of relevant settings. An older version may not understand newer settings, and reinstalling binaries does not restore prior user data.

## Publish a stable release

The [Release workflow](../.github/workflows/release.yml) has two entry points. A manual run on `main` rehearses the builds. Pushing a new stable tag in `chuv/wirepilot` starts the publication path. **A successful tag run publishes automatically.** The workflow uses a temporary draft to upload the files and then publishes it without waiting for manual approval.

### Signing setup

The signing job expects an Actions secret named `WIREPILOT_UPDATE_PRIVATE_KEY`. Its value is standard base64 of the Ed25519 private key encoded as PKCS#8 DER. Keep the key outside the repository and restrict access to the release workflow and tag creation. The [signing tool](../tools/release.mjs) checks the lowercase SHA-256 digest of the 32 raw public key bytes against `desktop/update-signing.sha256`. Only the signing step receives the private key.

`update.json` contains three standard base64 fields, `payload`, `signature`, and `public_key`. The signature covers the exact decoded payload bytes. The UTF-8 JSON payload identifies schema 1, the product, the version without the leading `v`, and the size in bytes and SHA-256 digest for each installer.

**Plan key changes before shipping.** Existing clients trust their embedded fingerprint. Replacing the secret and fingerprint together does not establish a chain of trust for those clients. A key change requires a migration authenticated by the currently trusted key or a separately verified manual installation.

### Rehearse on main

1. Update the version in `desktop/package.json`, both root entries in `desktop/package-lock.json`, `desktop/src-tauri/tauri.conf.json`, `desktop/src-tauri/Cargo.toml`, and the `wirepilot-desktop` entry in `desktop/src-tauri/Cargo.lock`.
2. Run `node tools/release.mjs validate v0.7.4`, `node --test tools/release.test.mjs`, and the [project checks](../CONTRIBUTING.md) for the candidate commit. Substitute the intended tag in all examples.
3. In **Actions → Release → Run workflow**, select `main` and the Apple silicon runner. The workflow builds both transport engines on Windows, tests both platforms, and packages the installers. A manual run uploads temporary workflow artifacts without signing an update manifest or creating a GitHub Release.
4. On isolated test systems, check clean installation, upgrade with the app initially running, cancellation, startup settings, and rollback. Verify the selected and control apps’ network paths independently. Confirm the [third-party distribution requirements](../THIRD_PARTY.md) before pushing a tag. The generated source ZIP covers tracked repository files only. Arrange any additional notices, corresponding sources, patches, and build materials required by the bundled components before publication.

### Tag and publish

Tag the exact tested tip of `main` with a new `vX.Y.Z` tag. The workflow validates the version and checks that the tag and `main` still resolve to the same commit before signing. Keep `main` on that commit during the build. Use a new version for corrections instead of replacing published files.

The publish job downloads the two installers without running them. It signs and verifies the manifest, archives the tagged source tree, and attaches five files to the release. The two installers use the names in the table above. The other three files are `WirePilot-0.7.4-source.zip`, `update.json`, and `SHA256SUMS.txt`. The checksum file lists both installers and the manifest. The job publishes the draft and marks the release as latest.

After publication, verify the downloaded files and test an update from a previously trusted build when one is available. If a job stops after creating the draft, inspect its contents and the workflow failure before publishing or retrying.
