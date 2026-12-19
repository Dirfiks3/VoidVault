<p align="center">
  <img src="docs/logo.png" alt="VoidVault" width="96" />
</p>

# VoidVault

Локальный менеджер паролей и 2FA. Rust + Slint. Без сети, без WebView, без облака.

`v1.0.0` — крупнейшее обновление проекта: общий нативный код для Linux и Android, защита на уровне Android-платформы, усиленное хранение ключа в памяти.

## Состав релиза

| Платформа | Артефакт |
|---|---|
| Android arm64-v8a | `VoidVault-1.0.0-android-arm64-v8a.apk` |
| Windows x86_64 | `VoidVault-1.0.0-windows-x86_64.exe` / `.zip` |
| Debian / Ubuntu | `VoidVault-1.0.0-linux-amd64.deb` |
| Fedora / RHEL / openSUSE | `VoidVault-1.0.0-linux-x86_64.rpm` |
| Другие Linux-дистрибутивы | `VoidVault-1.0.0-linux-x86_64.tar.gz` |

## Что изменилось в v1.0.0

### Платформа
- Нативное Android-приложение (`NativeActivity`, arm64-v8a) на общем коде с desktop.
- Один UI-стек: Slint. Один crypto/storage-стек: Rust.
- Desktop-сборка сохранена: Linux binary / RPM / DEB / tar.gz.

### Защита Android
- `FLAG_SECURE` блокирует скриншоты, запись экрана и preview в recent apps. Флаг повторно применяется на `InitWindow`, `Resume`, `WindowResized`, `GainedFocus`.
- `android:allowBackup="false"`. Cloud backup и device transfer отключены (`data_extraction_rules.xml`, `backup_rules.xml`).
- `usesCleartextTraffic="false"`. Network security config без доверенных CA.
- В манифесте нет разрешения `INTERNET`.
- База хранится в private storage приложения (`0700/0600`).

### Криптография и память
- Argon2id: `64 MiB`, `3` итерации, `parallelism 4`, ключ `32` байта.
- AES-256-GCM для полей. AAD привязан к ID записи и имени поля.
- Мастер-ключ живёт только в памяти процесса и обнуляется при блокировке/выходе.
- Memory guard: `mlock`/`VirtualLock` (где доступно) + безопасное обнуление.
- На x86_64 Linux/Android: ручные ASM-рутины для wipe / cache-line flush / fences / constant-time compare / secure copy.
- Best-effort hardening процесса: `PR_SET_DUMPABLE=0`, отключение core dumps.

### Поведение
- Panic lock: `Ctrl+Shift+L`.
- Режим паранойи: блокировка при потере фокуса/сворачивании.
- Буфер обмена очищается через 10 секунд (если значение всё ещё принадлежит приложению).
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

## Примечание

VoidVault — локальный инструмент. Итоговая безопасность зависит от ОС, настроек устройства, шифрования диска и физического доступа.

Лицензия: MIT
