<p align="center">
  <img src="docs/voidvault-banner.png" alt="VoidVault" width="100%" />
</p>

<p align="center">
  <a href="README.md">English</a> ·
  <a href="README.ru.md">Русский</a> ·
  <a href="README.uk.md">Українська</a> ·
  <a href="README.de.md">Deutsch</a> ·
  <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  Local password and 2FA manager. Rust + Slint. No network. No WebView. No cloud.
</p>

<p align="center">
  <code>v1.0.0</code> · largest release · Linux / Android / Windows
</p>

---

## Release

| Platform | Artifact |
|---|---|
| Android arm64-v8a | `VoidVault-1.0.0-android-arm64-v8a.apk` |
| Windows x86_64 | `VoidVault-1.0.0-windows-x86_64.exe` / `.zip` |
| Debian / Ubuntu | `VoidVault-1.0.0-linux-amd64.deb` |
| Fedora / RHEL / openSUSE | `VoidVault-1.0.0-linux-x86_64.rpm` |
| Other Linux distros | `VoidVault-1.0.0-linux-x86_64.tar.gz` |

## v1.0.0

### Platform
- Native Android app (`NativeActivity`, arm64-v8a) built from the same codebase as desktop.
- One UI stack: Slint. One crypto/storage stack: Rust.
- Desktop builds: Linux binary / RPM / DEB / tar.gz / Windows exe.

### Android protection
- `FLAG_SECURE` blocks screenshots, screen recording, and recent-app preview. Re-applied on `InitWindow`, `Resume`, `WindowResized`, `GainedFocus`.
- `android:allowBackup="false"`. Cloud backup and device transfer disabled (`data_extraction_rules.xml`, `backup_rules.xml`).
- `usesCleartextTraffic="false"`. Network security config with no trusted CAs.
- No `INTERNET` permission in the manifest.
- Database stored in app-private storage (`0700/0600`).

### Crypto and memory
- Argon2id: `64 MiB`, `6` iterations, `parallelism 4`, `32`-byte key.
- AES-256-GCM per field. AAD binds ciphertext to record ID and field name.
- Master key lives in process memory only and is wiped on lock/exit.
- Memory guard: `mlock`/`VirtualLock` (where available) + secure wipe.
- x86_64 Linux/Android: hand-written ASM routines for wipe / cache-line flush / fences / constant-time compare / secure copy.
- Best-effort process hardening: `PR_SET_DUMPABLE=0`, core dumps disabled.

### Behavior
- Panic lock: `Ctrl+Shift+L`.
- Paranoia mode: lock on focus loss/minimize (10 s grace period).
- Clipboard auto-clear after 10 seconds (only when the value still belongs to the app). Clipboard is an OS-shared surface; avoid it for high-risk secrets when possible.
- Optional Linux screen protection: `VOIDVAULT_PROTECT_SCREEN=1`.

## Storage

- Linux: `~/.local/share/com.voidvault.vault/voidvault.sqlite3` (or `$XDG_DATA_HOME/...`)
- Android: app-private storage (`.../files/voidvault.sqlite3`)
- Override: `VOIDVAULT_DB=/path/to/vault.sqlite3`

Data format is compatible with the existing DB schema (`nonce || ciphertext`, base64).

## Build

### Linux

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```

Debian/Ubuntu dependencies:

```bash
sudo apt-get install -y \
  libfontconfig1-dev libxkbcommon-dev libwayland-dev \
  libx11-dev libxcursor-dev libxi-dev libxrandr-dev libgl1-mesa-dev
```

### Android

```bash
rustup target add aarch64-linux-android
cargo install cargo-ndk

export ANDROID_HOME=$HOME/Android/Sdk
export ANDROID_NDK_HOME=$HOME/Android/Sdk/ndk/27.0.12077973
export JAVA_HOME=$HOME/.local/opt/jdk17

bash packaging/android/build-apk.sh
```

Output: `target/android/voidvault-arm64-v8a.apk`

### Windows (cross-build)

```bash
cargo xwin build --release --target x86_64-pc-windows-msvc
```

## Architecture

```text
src/
  lib.rs                shared runtime: UI, state, Android entry
  main.rs               desktop entrypoint
  vault_core.rs         Argon2id, AES-256-GCM, SQLite, TOTP, generator
  memguard.rs           Rust wrapper over C/C++/ASM memory guard
ui/
  app.slint             native UI
  fonts/                Space Grotesk / Space Mono
native/
  asmguard_x86_64.S     x86-64 secure wipe / fence / flush / ct compare
  memguard.c            mlock / VirtualLock
  memguard.cpp          secure zeroization
android/
  app/src/main/         manifest + resources
packaging/
  android/build-apk.sh  APK build
```

## Security notes

- New vaults use Argon2id `t=6` by default. Existing vaults keep their stored KDF parameters.
- Field values are encrypted. SQLite metadata/schema remains visible to someone with file access.
- Clipboard is convenient but unsafe on compromised systems; 10 s auto-clear reduces exposure but does not remove it.
- x86_64 uses hand-written ASM wipe/fence routines; other targets use volatile zeroization with compiler barriers.

MIT License
