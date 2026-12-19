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
  本地密码与 2FA 管理器。Rust + Slint。无网络。无 WebView。无云端。
</p>

<p align="center">
  <code>v1.0.0</code> · 最大版本更新 · Linux / Android / Windows
</p>

---

## 发布文件

| 平台 | 文件 |
|---|---|
| Android arm64-v8a | `VoidVault-1.0.0-android-arm64-v8a.apk` |
| Windows x86_64 | `VoidVault-1.0.0-windows-x86_64.exe` / `.zip` |
| Debian / Ubuntu | `VoidVault-1.0.0-linux-amd64.deb` |
| Fedora / RHEL / openSUSE | `VoidVault-1.0.0-linux-x86_64.rpm` |
| 其他 Linux 发行版 | `VoidVault-1.0.0-linux-x86_64.tar.gz` |

## v1.0.0

- 原生 Android 应用（`NativeActivity`，arm64-v8a），与桌面端共用同一套代码。
- Android 保护：`FLAG_SECURE`、`allowBackup=false`、禁用云备份/设备迁移、`usesCleartextTraffic=false`、无 `INTERNET` 权限、数据库位于应用私有存储（`0700/0600`）。
- 加密：Argon2id（`64 MiB`、`6` 次迭代、`p=4`、`32` 字节密钥）+ AES-256-GCM（每个字段带 AAD）。
- 内存：主密钥仅存在于进程内存，锁定/退出时清除；`mlock`/`VirtualLock`（可用时）；x86_64 Linux/Android 使用 ASM 内存保护例程。
- 行为：紧急锁定 `Ctrl+Shift+L`、失焦锁定模式（10 秒延迟）、剪贴板 10 秒自动清除（剪贴板为系统共享资源）、可选 `VOIDVAULT_PROTECT_SCREEN=1`。

## 存储位置

- Linux：`~/.local/share/com.voidvault.vault/voidvault.sqlite3`
- Android：应用私有存储（`.../files/voidvault.sqlite3`）
- 覆盖路径：`VOIDVAULT_DB=/path/to/vault.sqlite3`

## 构建

```bash
cargo build --release
bash packaging/android/build-apk.sh
cargo xwin build --release --target x86_64-pc-windows-msvc
```

许可证：MIT
