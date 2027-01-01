<div align="center">

<img src="docs/images/cleargate-icon.png" width="108" height="108" alt="ClearGate Icon" />

# ClearGate

**Minimalist macOS utility to unlock "damaged" apps cleanly — and exit with zero background residue.**

![macOS 13+](https://img.shields.io/badge/macOS-13.0%2B-007AFF?style=flat-square&logo=apple&logoColor=white)
![Swift 5.10](https://img.shields.io/badge/Swift-5.10-F05138?style=flat-square&logo=swift&logoColor=white)
![Languages](https://img.shields.io/badge/Languages-8-34C759?style=flat-square)
![Offline](https://img.shields.io/badge/Network-100%25%20Offline-5856D6?style=flat-square)
[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-FF3B30?style=flat-square)](https://mitnc.net/)

**English** · [简体中文](docs/README.zh-Hans.md) · [繁體中文](docs/README.zh-Hant.md) · [日本語](docs/README.ja.md) · [한국어](docs/README.ko.md) · [Deutsch](docs/README.de.md) · [Français](docs/README.fr.md) · [Español](docs/README.es.md)

</div>

---

## Screenshots

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/screenshots/en/01-home.png" width="440" alt="ClearGate Drop Canvas" />
      <br />
      <sub><b>Drop & Unlock</b> — Clean, distraction-free entry</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/screenshots/en/02-unlock.png" width="440" alt="ClearGate Smart Inspection" />
      <br />
      <sub><b>Instant Inspection</b> — Quarantine, signature & architecture check</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="docs/screenshots/en/03-success.png" width="440" alt="ClearGate Unlock Completed" />
      <br />
      <sub><b>Open App & Quit Cleanly</b> — Leaves zero background process</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/screenshots/en/04-inspector.png" width="440" alt="ClearGate Transparent Command Inspector" />
      <br />
      <sub><b>Transparent Commands</b> — Auditable steps with signature preservation</sub>
    </td>
  </tr>
</table>

<div align="center">
  <img src="docs/screenshots/en/05-settings.png" width="440" alt="ClearGate Settings & Privacy Cleanup" />
  <br />
  <sub><b>Native Settings</b> — Global shortcuts, Finder integration, Incognito Mode & one-click local cleanup</sub>
</div>

---

## Key Features

- **One-Click Unlock & Clean Exit** — Drop any `.app`, `.dmg`, `.pkg`, framework, plugin, or Mach-O binary, click once to unlock, open the app, and exit completely. Menu bar residency is **off by default**.
- **Minimal-Destruction Smart Repair** — When an app's existing signature is already intact and valid, ClearGate skips destructive re-signing and only clears `uchg` locks and `com.apple.quarantine`, keeping original Developer ID, notarization, TCC, and Keychain trust intact. Unsigned or tampered bundles are repaired bottom-up with automatic restricted-entitlement sanitization.
- **Read-Only DMG Copy & Unlock** — Detects apps inside mounted read-only disk images (DMGs) and provides a one-click **Copy to Applications & Unlock** workflow with atomic staging, explicit overwrite confirmation, and Trash-first replacement when writable.
- **Multi-Target Batch Queue** — Drop multiple apps at once to unlock all items sequentially with live progress (`X / N`), unified completion summary, and selective retry for failed items.
- **Apple Silicon Rosetta 2 Detection** — Automatically detects Intel-only (`x86_64`) apps on Apple Silicon Macs missing Rosetta 2 and provides guided installation via Apple's `softwareupdate`.
- **Transparent Command Inspection** — Every underlying command (`chflags`, `xattr`, `chmod`, `codesign`) is previewed before running and logged with exit codes, timing, and one-click copy.
- **Privacy & Self-Cleanup** — Runs 100% offline with zero telemetry. Includes **Incognito Mode** (records no repair history) and **Clear All Local Data & Quit** to wipe preferences, history, bridge tokens, Login Item, and Finder extension registration cleanly before uninstalling.
- **Native macOS Integration & 8 Languages** — Embedded Finder right-click extension, macOS Services menu, customizable global shortcuts (`⌥⌘S` / `⌃⌥⌘R`), token-authenticated `cleargate://` URL scheme, and built-in support for English, Simplified Chinese, Traditional Chinese, Japanese, Korean, German, French, and Spanish.

---

## Requirements & Build

- **macOS 13.0 (Ventura)** or later
- **Xcode / Swift 5.10+** Command Line Tools

```bash
# Run the full unit test suite (28 tests)
swift test

# Build ClearGate.app directly in the repository root
bash Scripts/build_app.sh

# Build and atomically install to /Applications/ClearGate.app
bash Scripts/build_app.sh --install

# Optional: sign with your own Developer ID certificate (Hardened Runtime + timestamp)
SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" bash Scripts/build_app.sh
```

> **Note:** Default builds use Ad-Hoc signing (`-`) with Hardened Runtime for local development and personal use.

---

## Security & Under the Hood

ClearGate wraps standard macOS system tools transparently without hidden daemons or system directory modifications:

| Step | Underlying macOS Tool | Purpose |
| :--- | :--- | :--- |
| Unlock file flags | `/usr/bin/chflags -RP -- nouchg` | Clears user-immutable (`uchg`) locks |
| Remove quarantine | `/usr/bin/xattr -rds com.apple.quarantine --` | Strips macOS download quarantine attribute |
| Restore execute bit | `/bin/chmod -h -- +x` | Restores missing executable permissions on binaries |
| Verify / Bottom-up sign | `/usr/bin/codesign` | Preserves valid signatures; re-signs broken/unsigned bundles bottom-up |
| Copy DMG app | `/usr/bin/ditto` + `renamex_np` | Stages privately in `0700`, strips SUID/SGID, installs atomically |
| Rosetta 2 (optional) | `/usr/sbin/softwareupdate --install-rosetta` | Installs Rosetta 2 only after explicit SLA confirmation |

**Security boundaries built in:**
- Rejects protected system roots (`/`, `/System`, `/Applications`, `$HOME`, `/dev`, etc.), symlinks, FIFOs/devices, SUID/SGID binaries, and `Info*.plist` `CFBundleExecutable` path traversal.
- Batches privileged operations into a single macOS administrator prompt with root-side TOCTOU re-validation.
- Protects `cleargate://` auto-execution with a per-user `0600` local bridge token so untrusted external links can only inspect targets, never silently modify or launch apps.

---

## Clean Uninstall

1. Open ClearGate → **Settings** → **Privacy & Cleanup** → click **Clear & Quit**.
2. Drag `ClearGate.app` to the Trash and empty the Trash.

All local preferences, history, bridge tokens, Login Item, and embedded Finder integrations are removed with zero residue.

---

## License

ClearGate is licensed under the **[MIT + No Capture License (MITNC-1.1)](https://mitnc.net/)** (`SPDX-License-Identifier: LicenseRef-MITNC-1.1`). See [LICENSE](LICENSE) for the full text.
