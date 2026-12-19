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
  Локальний менеджер паролів і 2FA. Rust + Slint. Без мережі. Без WebView. Без хмари.
</p>

<p align="center">
  <code>v1.0.0</code> · найбільший реліз · Linux / Android / Windows
</p>

---

## Реліз

| Платформа | Артефакт |
|---|---|
| Android arm64-v8a | `VoidVault-1.0.0-android-arm64-v8a.apk` |
| Windows x86_64 | `VoidVault-1.0.0-windows-x86_64.exe` / `.zip` |
| Debian / Ubuntu | `VoidVault-1.0.0-linux-amd64.deb` |
| Fedora / RHEL / openSUSE | `VoidVault-1.0.0-linux-x86_64.rpm` |
| Інші Linux-дистрибутиви | `VoidVault-1.0.0-linux-x86_64.tar.gz` |

## v1.0.0

- Нативний Android-застосунок (`NativeActivity`, arm64-v8a) на спільному коді з desktop.
- Захист Android: `FLAG_SECURE`, `allowBackup=false`, вимкнені cloud/device transfer, `usesCleartextTraffic=false`, без дозволу `INTERNET`, база у private storage (`0700/0600`).
- Криптографія: Argon2id (`64 MiB`, `6`, `p=4`, ключ `32` байти) + AES-256-GCM з AAD для кожного поля.
- Пам'ять: ключ лише в RAM, wipe при блокуванні/виході, `mlock`/`VirtualLock` (де доступно), ASM-guard на x86_64 Linux/Android.
- Поведінка: panic lock `Ctrl+Shift+L`, параноя-режим (затримка 10 с), автоочищення буфера обміну через 10 с (буфер обміну — спільний ресурс ОС), опційний `VOIDVAULT_PROTECT_SCREEN=1`.

## Сховище

- Linux: `~/.local/share/com.voidvault.vault/voidvault.sqlite3`
- Android: private app storage (`.../files/voidvault.sqlite3`)
- Перевизначення: `VOIDVAULT_DB=/path/to/vault.sqlite3`

## Збірка

```bash
cargo build --release
bash packaging/android/build-apk.sh
cargo xwin build --release --target x86_64-pc-windows-msvc
```

Ліцензія: MIT
