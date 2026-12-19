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
  Локальный менеджер паролей и 2FA. Rust + Slint. Без сети. Без WebView. Без облака.
</p>

<p align="center">
  <code>v1.0.0</code> · крупнейший релиз · Linux / Android / Windows
</p>

---

## Релиз

| Платформа | Артефакт |
|---|---|
| Android arm64-v8a | `VoidVault-1.0.0-android-arm64-v8a.apk` |
| Windows x86_64 | `VoidVault-1.0.0-windows-x86_64.exe` / `.zip` |
| Debian / Ubuntu | `VoidVault-1.0.0-linux-amd64.deb` |
| Fedora / RHEL / openSUSE | `VoidVault-1.0.0-linux-x86_64.rpm` |
| Другие Linux-дистрибутивы | `VoidVault-1.0.0-linux-x86_64.tar.gz` |

## v1.0.0

### Платформа
- Нативное Android-приложение (`NativeActivity`, arm64-v8a) на общем коде с desktop.
- Один UI-стек: Slint. Один crypto/storage-стек: Rust.
- Desktop-сборки: Linux binary / RPM / DEB / tar.gz / Windows exe.

### Защита Android
- `FLAG_SECURE` блокирует скриншоты, запись экрана и preview в recent apps. Флаг повторно применяется на `InitWindow`, `Resume`, `WindowResized`, `GainedFocus`.
- `android:allowBackup="false"`. Cloud backup и device transfer отключены (`data_extraction_rules.xml`, `backup_rules.xml`).
- `usesCleartextTraffic="false"`. Network security config без доверенных CA.
- В манифесте нет разрешения `INTERNET`.
- База хранится в private storage приложения (`0700/0600`).

### Криптография и память
- Argon2id: `64 MiB`, `6` итераций, `parallelism 4`, ключ `32` байта.
- AES-256-GCM для полей. AAD привязан к ID записи и имени поля.
- Мастер-ключ живёт только в памяти процесса и обнуляется при блокировке/выходе.
- Memory guard: `mlock`/`VirtualLock` (где доступно) + безопасное обнуление.
- x86_64 Linux/Android: ручные ASM-рутины для wipe / cache-line flush / fences / constant-time compare / secure copy.
- Best-effort hardening процесса: `PR_SET_DUMPABLE=0`, отключение core dumps.

### Поведение
- Panic lock: `Ctrl+Shift+L`.
- Режим паранойи: блокировка при потере фокуса/сворачивании (задержка 10 с).
- Буфер обмена очищается через 10 секунд (если значение всё ещё принадлежит приложению). Буфер обмена — общий ресурс ОС; для критичных секретов лучше избегать копирования.
- Опциональная защита экрана на Linux: `VOIDVAULT_PROTECT_SCREEN=1`.

## Хранение

- Linux: `~/.local/share/com.voidvault.vault/voidvault.sqlite3` (или `$XDG_DATA_HOME/...`)
- Android: private app storage (`.../files/voidvault.sqlite3`)
- Переопределение: `VOIDVAULT_DB=/path/to/vault.sqlite3`

Формат данных совместим с существующей схемой БД (`nonce || ciphertext`, base64).

## Сборка

### Linux

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```

Зависимости Debian/Ubuntu:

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

Результат: `target/android/voidvault-arm64-v8a.apk`

### Windows (cross-build)

```bash
cargo xwin build --release --target x86_64-pc-windows-msvc
```

## Архитектура

```text
src/
  lib.rs                общий runtime: UI, состояние, Android entry
  main.rs               desktop entrypoint
  vault_core.rs         Argon2id, AES-256-GCM, SQLite, TOTP, генератор
  memguard.rs           Rust-обёртка над C/C++/ASM memory guard
ui/
  app.slint             нативный UI
  fonts/                Space Grotesk / Space Mono
native/
  asmguard_x86_64.S     x86-64 secure wipe / fence / flush / ct compare
  memguard.c            mlock / VirtualLock
  memguard.cpp          безопасное обнуление
android/
  app/src/main/         manifest + resources
packaging/
  android/build-apk.sh  сборка APK
```

## Примечания по безопасности

- Для новых vault используется Argon2id `t=6` по умолчанию. Существующие vault сохраняют свои сохранённые параметры KDF.
- Значения полей шифруются. Метаданные/структура SQLite остаются видимыми тому, кто получил доступ к файлу.
- Буфер обмена удобен, но небезопасен на скомпрометированной системе; автоочистка через 10 с снижает риск, но не убирает его.
- На x86_64 используются ручные ASM-рутины wipe/fence; на других целях — volatile zeroization с compiler barriers.

Лицензия: MIT
