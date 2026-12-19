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
  Lokaler Passwort- und 2FA-Manager. Rust + Slint. Kein Netzwerk. Kein WebView. Keine Cloud.
</p>

<p align="center">
  <code>v1.0.0</code> · größtes Release · Linux / Android / Windows
</p>

---

## Release

| Plattform | Artefakt |
|---|---|
| Android arm64-v8a | `VoidVault-1.0.0-android-arm64-v8a.apk` |
| Windows x86_64 | `VoidVault-1.0.0-windows-x86_64.exe` / `.zip` |
| Debian / Ubuntu | `VoidVault-1.0.0-linux-amd64.deb` |
| Fedora / RHEL / openSUSE | `VoidVault-1.0.0-linux-x86_64.rpm` |
| Andere Linux-Distributionen | `VoidVault-1.0.0-linux-x86_64.tar.gz` |

## v1.0.0

- Native Android-App (`NativeActivity`, arm64-v8a) aus derselben Codebasis wie Desktop.
- Android-Schutz: `FLAG_SECURE`, `allowBackup=false`, Cloud/Device-Transfer deaktiviert, `usesCleartextTraffic=false`, keine `INTERNET`-Berechtigung, Datenbank im privaten App-Speicher (`0700/0600`).
- Kryptografie: Argon2id (`64 MiB`, `6`, `p=4`, `32`-Byte-Schlüssel) + AES-256-GCM mit AAD pro Feld.
- Speicher: Schlüssel nur im RAM, Wipe bei Lock/Exit, `mlock`/`VirtualLock` (wenn verfügbar), ASM-Guard auf x86_64 Linux/Android.
- Verhalten: Panic Lock `Ctrl+Shift+L`, Paranoia-Modus (10 s Verzögerung), Clipboard-Auto-Clear nach 10 s (Zwischenablage ist OS-geteilt), optional `VOIDVAULT_PROTECT_SCREEN=1`.

## Speicherung

- Linux: `~/.local/share/com.voidvault.vault/voidvault.sqlite3`
- Android: privater App-Speicher (`.../files/voidvault.sqlite3`)
- Override: `VOIDVAULT_DB=/path/to/vault.sqlite3`

## Build

```bash
cargo build --release
bash packaging/android/build-apk.sh
cargo xwin build --release --target x86_64-pc-windows-msvc
```

Lizenz: MIT
