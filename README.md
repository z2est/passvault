<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="design/brand/app-icon-dark.png">
  <img src="design/brand/app-icon-light.png" alt="PassVault" width="128" height="128">
</picture>

# PassVault

**A personal secrets manager that never leaves your devices.**

Passwords, `.env` variables, credential files and notes in one encrypted vault.<br>
No cloud, no account, no telemetry, no auto-update.

[![CI](https://github.com/z2est/passvault/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/z2est/passvault/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/z2est/passvault?label=release&color=2ea44f)](https://github.com/z2est/passvault/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/z2est/passvault/total?color=2ea44f)](https://github.com/z2est/passvault/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
[![Platform: macOS Apple Silicon](https://img.shields.io/badge/platform-macOS%2011%2B%20%C2%B7%20Apple%20Silicon-lightgrey?logo=apple)](https://github.com/z2est/passvault/releases/latest)
[![Chrome Web Store](https://img.shields.io/chrome-web-store/v/lnilkcdnhbmhbihemmlijccnlakglljd?label=Chrome%20Web%20Store&logo=googlechrome&logoColor=white&color=4285F4)](https://chromewebstore.google.com/detail/passvault/lnilkcdnhbmhbihemmlijccnlakglljd)

[![Rust](https://img.shields.io/badge/Rust-1.100-orange?logo=rust)](rust-toolchain.toml)
[![Tauri 2](https://img.shields.io/badge/Tauri-2-24C8DB?logo=tauri&logoColor=white)](https://tauri.app)
[![Svelte 5](https://img.shields.io/badge/Svelte-5-FF3E00?logo=svelte&logoColor=white)](https://svelte.dev)
[![TypeScript](https://img.shields.io/badge/TypeScript-6-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org)
[![pnpm](https://img.shields.io/badge/pnpm-workspace-F69220?logo=pnpm&logoColor=white)](pnpm-workspace.yaml)
[![Chrome MV3](https://img.shields.io/badge/Chrome-Manifest%20V3-4285F4?logo=googlechrome&logoColor=white)](extension/manifest.json)

[![Network: local only](https://img.shields.io/badge/network-local%20only-success)](#security-design)
[![Telemetry: none](https://img.shields.io/badge/telemetry-none-success)](#security-design)
[![OpenSSL: none](https://img.shields.io/badge/OpenSSL-none-success)](deny.toml)
[![Crypto: RustCrypto](https://img.shields.io/badge/crypto-RustCrypto-informational)](https://github.com/RustCrypto)

[**Download**](https://github.com/z2est/passvault/releases/latest) ·
[Chrome extension](https://chromewebstore.google.com/detail/passvault/lnilkcdnhbmhbihemmlijccnlakglljd) ·
[Website](https://passvault.dev) ·
[Features](#features) ·
[Security design](#security-design) ·
[Build from source](#build-from-source) ·
[Roadmap](#roadmap) ·
[한국어](README.ko.md)

</div>

---

## Why PassVault

Many developers keep passwords, API keys and `.env` files in plain-text notes because password
managers feel heavy and cloud vaults feel risky. PassVault aims to be as quick as a notepad —
search, copy, done — while keeping everything encrypted on your own machines.

- **Local only, by construction.** There is no server and no network code outside device-to-device
  sync (not shipped yet). The app does not update itself and does not phone home.
- **Built for developer secrets.** Environment variables and credential files are first-class
  item types, not notes with a lock icon.
- **Standard cryptography only.** Argon2id, XChaCha20-Poly1305, HKDF-SHA256 and BIP39, all from
  RustCrypto crates. Nothing home-made.
- **Quiet interface.** Dark and light themes, Korean and English.

## Features

Available in the macOS desktop app today:

| Feature | What it does |
|---|---|
| **Four item types** | Logins, environment variables (pasted and exported as `.env` text), files up to 20 MB, and notes |
| **Master password + recovery key** | A 24-word BIP39 recovery key is shown once at setup and checked by re-entering three random words |
| **Search and copy** | Virtualized list, instant search, separate copy for username and password |
| **Clipboard hygiene** | Cleared after 30 seconds (configurable) only if it still holds the copied value; marked as concealed and transient so clipboard managers skip it |
| **Automatic locking** | After 10 minutes idle (configurable), and immediately on sleep, screen lock or user switch |
| **Password change and key rotation** | Re-wraps the vault key, or replaces it entirely when a leak is suspected |
| **Encrypted backups** | Export and restore, with merge into an existing vault |
| **Notepad import** | Import secrets from a plain-text file, pick what to keep, then get guidance to clean up the original |
| **Outside-change detection** | Watches the vault folder and refuses to overwrite a file changed by something else |
| **Conflict-free data model** | A custom state-based CRDT keeps every edit, ready for device-to-device sync |

<!--
## Screenshots

Add screenshots here, for example:
<p align="center">
  <img src="assets/screenshots/main-dark.png" width="45%" alt="Main screen, dark">
  <img src="assets/screenshots/main-light.png" width="45%" alt="Main screen, light">
</p>
-->

> Screenshots are coming soon.

## Download

Official builds of the macOS app are published only on this repository's
[**Releases**](https://github.com/z2est/passvault/releases/latest), signed with a Developer ID and notarized by
Apple. Do not install the app from anywhere else. The official website is
[passvault.dev](https://passvault.dev).

- Requires an Apple Silicon Mac (M1 or later) with macOS 11 or later. There is no Intel build yet.
- **Signing Team ID**: `6YQ436K769`

**Install and verify**

1. Download `PassVault-<version>-arm64.dmg` and the `.sha256` file with the same name into one folder. In Terminal,
   from that folder, check the checksum. It must print `OK`.

   ```bash
   shasum -a 256 -c PassVault-0.2.1-arm64.dmg.sha256
   ```

2. Open the `.dmg`, and before dragging anything, check the signing team. It must print `TeamIdentifier=6YQ436K769`.
   A valid signature from another team is not PassVault.

   ```bash
   codesign -dv "/Volumes/PassVault 0.2.1/PassVault.app" 2>&1 | grep TeamIdentifier
   ```

3. Drag PassVault to Applications, eject the `.dmg`, and check Gatekeeper. It must print `accepted` and
   `source=Notarized Developer ID`.

   ```bash
   spctl --assess --type execute --verbose=4 /Applications/PassVault.app
   ```

4. Open PassVault from the Applications folder.

If any check fails, or macOS says the app is from an "unidentified developer" or "is damaged and can't be opened",
do not open it. Delete the file.

**Chrome extension**

Install it from the [**Chrome Web Store**](https://chromewebstore.google.com/detail/passvault/lnilkcdnhbmhbihemmlijccnlakglljd).
It finds the logins saved for the current site and asks the desktop app to copy them. It never receives passwords.

1. Install PassVault 0.2.1 or later on the same Mac, and unlock it.
2. In PassVault, open **Settings → Browser extension** and turn on **Connect browser extension**. It is off by default.
3. Click the PassVault icon in the Chrome toolbar.

Chrome updates the extension on its own. The desktop app still never updates itself.

## Security design

```
master password ──NFKC──▶ Argon2id ──▶ password KEK ─┐
                                                      ├─ wraps ─▶ vault key (256-bit, random)
24-word recovery key ──▶ HKDF ──▶ recovery KEK ──────┘                │
                                                                       ├─ HKDF ─▶ item key
                                                                       └─ HKDF ─▶ blob key
```

| Purpose | Algorithm |
|---|---|
| Password → key | Argon2id, default 256 MiB, 3 passes, 4 lanes. Values read from a file must stay within fixed bounds |
| Encryption | XChaCha20-Poly1305 with random 192-bit nonces |
| Key derivation | HKDF-SHA256, one key per purpose |
| Recovery key | BIP39 English, 24 words, 256-bit entropy (no PBKDF2 seed step) |
| Context binding | Vault ID, key generation, purpose and item ID in the AAD, so ciphertext cannot be moved elsewhere |

**What PassVault does**

- Secret fields stay encrypted in memory while the vault is open and are decrypted only for a copy or reveal.
- Key memory is locked against swapping, guarded, and zeroized after use. Core dumps are disabled.
- Locking destroys and recreates the web view so typed secrets do not survive in renderer memory.
- Saves are atomic (temp file, fsync, rename) and the vault lives in a folder that is not cloud-synced.
- The macOS app uses Hardened Runtime with no extra entitlements.
- The supply chain is checked with `cargo deny` and `cargo audit`. Network crates are banned outside Tauri
  internals and the future sync crate. JS dependencies never run install scripts, and a new version is
  picked only after it has been public for 7 days.

**What it cannot do**

- Malware running as your user while the vault is unlocked can read keys from memory. This limit is shared
  by every password manager.
- If both the master password and the recovery key are lost, the vault cannot be recovered. This is by design.

## Build from source

**Requirements**

- macOS on Apple Silicon (the desktop app currently targets macOS; Windows support is in progress)
- [rustup](https://rustup.rs). The toolchain (Rust 1.100.1) is pinned in `rust-toolchain.toml`.
- Node.js 22 (`>=22.12.0 <23`)
- pnpm 12.28.0 (`corepack enable` picks it up from `package.json`)
- Xcode Command Line Tools

**Run the app**

```bash
pnpm install --frozen-lockfile --ignore-scripts
pnpm tauri dev
```

**Run the checks**

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
pnpm lint && pnpm check && pnpm test
```

`scripts/check.sh` runs everything above plus the dependency-graph rules, `cargo deny`, `cargo audit`,
the end-to-end extension test and the Playwright visual tests. It also needs `cargo-deny`, `cargo-audit`
and a local Playwright Chromium.

GitHub Actions runs `scripts/check.sh --ci` on macOS for every push to `main` and every pull request. The
`--ci` mode skips the end-to-end extension test, `cargo audit` and the Playwright visual tests.

**Build a macOS app bundle**

```bash
scripts/build-macos.sh
```

This produces an ad-hoc signed `PassVault.app` with Hardened Runtime under
`target/aarch64-apple-darwin/release/bundle/macos/`. Developer ID signing and notarization are done by
`scripts/release-macos.sh` with the maintainer's certificate.

## Project structure

```
.
├── crates/
│   ├── types/           shared types (no crypto)
│   ├── core/            vault format, key derivation, encryption, protected memory, storage
│   ├── crdt/            conflict-free data model (never decrypts)
│   ├── crdt-scenarios/  scenario tests that combine core and crdt
│   ├── sync/            device-to-device sync (placeholder)
│   └── host/            Chrome native messaging host
├── app/
│   ├── src/             desktop UI (Svelte 5)
│   ├── src-tauri/       desktop app (Tauri 2, Rust)
│   └── tests/           Playwright visual and breakage tests
├── ui/                  Svelte components shared by the app and the extension
├── extension/           Chrome extension (Manifest V3)
├── design/              design tokens, icons and brand images used by the build
└── scripts/             checks, macOS build and release scripts
```

Dependencies flow one way: `types ← core ← sync`, `types ← crdt ← sync`, and the app uses all of them.
The extension host depends on none of the vault crates. `scripts/check.sh` enforces these rules.

## Roadmap

| Platform | Status |
|---|---|
| macOS desktop (Apple Silicon) | **Released** ([latest](https://github.com/z2est/passvault/releases/latest)) |
| Windows desktop | Planned |
| Chrome extension | **Released** ([Chrome Web Store](https://chromewebstore.google.com/detail/passvault/lnilkcdnhbmhbihemmlijccnlakglljd); needs the macOS app 0.2.1 or later) |
| Wi-Fi sync between devices | Planned (QR pairing, Noise channel) |
| iOS | Planned |
| Android | Planned |

Out of scope for the first version: cloud sync, sharing and team features, web form autofill, and CLI
environment injection.

## Contributing

Issues and pull requests are welcome. Please run the checks above before opening a pull request. Example
data must never contain real accounts or secrets; use `dev@example.com` for email addresses.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this
project by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any
additional terms or conditions.
