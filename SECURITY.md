# Security

## Report a vulnerability

If private vulnerability reporting is enabled for this repository on GitHub, go to **Security → Report a vulnerability**. Otherwise, ask the maintainers for a private reporting channel. Keep the details of the vulnerability out of public discussions.

Include the version or commit, operating system and CPU architecture, affected component, expected behavior, and minimal steps to reproduce the issue using synthetic data. For networking issues, describe the routes taken by the app under test and the control app, and explain how you verified each route.

Do not attach real subscriptions, QR codes, configurations, keys, certificates, application databases, dumps, raw logs, or screenshots of live connections. A subscription link can grant access to your account. If a link has been exposed, revoke it through your provider and generate a new one.

## Before running WirePilot

- Verify the source of the code, installers, and helper tools. A checksum from the same untrusted archive cannot establish the publisher's identity on its own.
- Start with the [offline demo](README.md#try-the-offline-demo). Use a separate test system the first time you try networking features. An app running with administrator privileges can affect how other apps connect.
- Keep operating system protections enabled when running unsigned builds. Do not mix files from different releases. The macOS VPN helper checks the signature of a specific app build.
- Keep secrets outside the source tree. Before submitting changes, review the staged files and your branch history as described in the [contributing guide](CONTRIBUTING.md).
