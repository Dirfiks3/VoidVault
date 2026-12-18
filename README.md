# VoidVault

Локальный офлайн-менеджер паролей на чистом Rust.

**v1.0.0 — крупнейшее обновление VoidVault.** Приложение стало по-настоящему нативным и кроссплатформенным: один код на Rust + Slint теперь работает на Linux desktop и Android, без Tauri, без WebView и без Node.js. На Android добавлена собственная защита на уровне системы: запрет скриншотов/записи экрана, запрет backup/извлечения данных, отсутствие сетевых разрешений и изолированное хранение в private storage приложения.

## Что нового в v1.0.0 (крупнейшее обновление)

- **Android-версия нативного приложения** — тот же Rust/Slint интерфейс и то же криптоядро, собранные как Android `NativeActivity` (`arm64-v8a` APK).
- **Защита Android на уровне системы** — `FLAG_SECURE` блокирует скриншоты, запись экрана и preview в recent apps; защита повторно применяется при resume/focus/window events.
- **Приватность по умолчанию** — `android:allowBackup="false"`, отключённые cloud backup/device transfer (`dataExtractionRules`/`fullBackupContent`), `usesCleartextTraffic="false"`, network security config без доверенных CA.
- **Ноль сетевых разрешений** — в Android-манифесте нет `INTERNET`: приложение офлайн по архитектуре, а не только по обещанию.
- **Изолированное хранилище** — база создаётся во внутреннем private storage приложения (`/data/user/0/com.voidvault.vault/files/...`), с Unix-права доступа `0700/0600`.
- **Усиление рантайма** — best-effort hardening процесса (`PR_SET_DUMPABLE=0`, отключение core dumps), блокировка секретов в памяти и безопасное обнуление.
- **Оптимизация под мобильные экраны** — адаптивные ограничения окна/панелей для Android и компактных экранов.
- **Нативное ядро без веб-слоя** — Slint UI, Rust crypto/storage, C/C++/ASM FFI для memory guard.

## Безопасность

### Криптография
- **Argon2id** (`64 MiB`, `3` итерации, parallelism `4`, ключ 32 байта) для вывода мастер-ключа.
- **AES-256-GCM** для шифрования полей; каждое поле шифруется отдельно.
- **AAD** привязывает шифртекст к ID записи и имени поля.
- Формат хранения совместим с существующей схемой БД (`nonce || ciphertext`, base64) — текущий vault открывается без миграции.

### Защита памяти
- Мастер-ключ не хранится на диске и живёт только в памяти процесса.
- Буфер ключа блокируется в RAM (`mlock`/`VirtualLock` где доступно) и обнуляется при `lock`/drop.
- На Linux/Android x86_64 используются ручные asm-рутины (`native/asmguard_x86_64.S`) для secure wipe / cache-line flush / fences / constant-time compare / secure copy.
- Расшифрованные значения не пишутся в логи.

### Защита Android
- `FLAG_SECURE` запрещает скриншоты/запись экрана и защищает содержимое в recent apps.
- Backup/Device Transfer/Cloud Backup отключены.
- Нет разрешения на интернет и нет cleartext traffic.
- База хранится в private app storage.
- Буфер обмена очищается по таймеру (best-effort) и чувствительные данные стираются при блокировке.

### Защита desktop
- Panic lock: `Ctrl+Shift+L` мгновенно блокирует хранилище и стирает чувствительные данные.
- Режим паранойи: при потере фокуса/сворачивании (когда включён) выполняется блокировка.
- Опциональная защита экрана на Linux/X11/Wayland через `VOIDVAULT_PROTECT_SCREEN=1`.
- Временное копирование пароля в буфер обмена с автоочисткой через 10 секунд.

> VoidVault — локальный инструмент. Безопасность также зависит от ОС, прав пользователя, шифрования диска и физического доступа к устройству.

## Платформы

| Платформа | Статус | Артефакт |
|---|---|---|
| Linux x86_64 (desktop) | ✅ основной нативный таргет | `voidvault` / RPM |
| Android arm64-v8a | ✅ нативный APK (NativeActivity + Slint) | `voidvault-android-arm64-v8a.apk` |

## Сборка

### Linux (desktop)

Требуется Rust toolchain (stable).

```bash
cargo check
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release
```

Бинарник: `target/release/voidvault`.

#### Зависимости Linux (Debian/Ubuntu)

```bash
sudo apt-get install -y \
  libfontconfig1-dev libxkbcommon-dev libwayland-dev \
  libx11-dev libxcursor-dev libxi-dev libxrandr-dev libgl1-mesa-dev
```

### Android (APK)

Требования: Android SDK/NDK, JDK 17, Rust target `aarch64-linux-android`, `cargo-ndk`.

```bash
rustup target add aarch64-linux-android
cargo install cargo-ndk

export ANDROID_HOME=$HOME/Android/Sdk
export ANDROID_NDK_HOME=$HOME/Android/Sdk/ndk/27.0.12077973
export JAVA_HOME=$HOME/.local/opt/jdk17

bash packaging/android/build-apk.sh
```

APK: `target/android/voidvault-arm64-v8a.apk`

## Архитектура

```text
.
├── src/
│   ├── lib.rs              # общий runtime: UI, состояние, Android entry (android_main)
│   ├── main.rs             # тонкий desktop entrypoint
│   ├── vault_core.rs       # Argon2id, AES-256-GCM, SQLite, TOTP, генератор
│   └── memguard.rs         # безопасная Rust-обёртка над C/C++/ASM guard
├── ui/
│   ├── app.slint           # нативный UI (Nothing/AMOLED стиль)
│   └── fonts/              # встроенные Space Grotesk / Space Mono
├── native/
│   ├── asmguard_x86_64.S   # ручной x86-64 memory guard (wipe/fence/flush/ct compare)
│   ├── asmguard.h
│   ├── memguard.c          # mlock / VirtualLock
│   ├── memguard.cpp        # безопасное обнуление + барьеры
│   └── memguard.h
├── android/
│   └── app/src/main/       # AndroidManifest + resources (no backup, no cleartext, no network)
├── packaging/
│   └── android/build-apk.sh
└── .github/workflows/      # CI + release (Linux + Android)
```

## Хранилище

- Linux: `~/.local/share/com.voidvault.vault/voidvault.sqlite3` (или `$XDG_DATA_HOME/...`)
- Android: private app storage (`.../files/voidvault.sqlite3`)
- Переопределение пути: `VOIDVAULT_DB=/path/to/vault.sqlite3`

## Лицензия

MIT
