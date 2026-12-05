import { useState } from "react";
import { Button, Icon, Toggle, cx } from "../../components/ui";
import { api } from "../../lib/ipc";
import { useVaultStore } from "../../store/vaultStore";

const OPTIONS = [1, 5, 15, 30];
const CLIP_OPTIONS = [15, 30, 60];

export function SettingsPanel() {
  const status = useVaultStore((state) => state.status);
  const setAutoLock = useVaultStore((state) => state.setAutoLock);
  const setClipboardSeconds = useVaultStore((state) => state.setClipboardSeconds);
  const setScreenShield = useVaultStore((state) => state.setScreenShield);
  const lock = useVaultStore((state) => state.lock);
  const notify = useVaultStore((state) => state.notify);
  const clipboardLeft = useVaultStore((state) => state.clipboardLeft);
  const screenShield = status?.screenShield ?? true;
  const [oskDefault, setOskDefault] = useState(() => {
    try { return localStorage.getItem("voidvault.osk") === "1"; } catch { return false; }
  });

  return (
    <div className="mx-auto w-full max-w-3xl">
      <div className="flex flex-col gap-1">
        <h2 className="text-xl text-[var(--void-text)]">Настройки</h2>
        <p className="text-sm text-[var(--void-text-muted)]">Локальные параметры хранилища</p>
      </div>

      <div className="mt-6 grid gap-4">
        <section className="glass rounded-xl p-6">
          <div className="flex items-center gap-2">
            <Icon name="clock" className="text-[var(--void-text-muted)]" />
            <h3 className="text-sm text-[var(--void-text)]">Автоблокировка</h3>
          </div>
          <p className="mt-2 text-xs text-[var(--void-text-secondary)]">
            Хранилище блокируется при бездействии и при сворачивании окна.
          </p>
          <div className="mt-4 grid grid-cols-4 gap-2">
            {OPTIONS.map((minutes) => (
              <button
                key={minutes}
                onClick={() => void setAutoLock(minutes)}
                className={cx(
                  "h-10 rounded-lg border text-sm transition-colors",
                  status?.autoLockMinutes === minutes
                    ? "border-[var(--void-line-strong)] bg-[var(--void-raised)] text-[var(--void-text)]"
                    : "border-[var(--void-line)] bg-[var(--void-inset)] text-[var(--void-text-muted)] hover:text-[var(--void-text-secondary)]",
                )}
              >
                {minutes} мин
              </button>
            ))}
          </div>
        </section>

        <section className="glass rounded-xl p-6">
          <div className="flex items-center gap-2">
            <Icon name="copy" className="text-[var(--void-text-muted)]" />
            <h3 className="text-sm text-[var(--void-text)]">Очистка буфера</h3>
          </div>
          <p className="mt-2 text-xs text-[var(--void-text-secondary)]">
            Скопированные пароли автоматически удаляются из буфера через выбранное время.
          </p>
          <div className="mt-4 grid grid-cols-3 gap-2">
            {CLIP_OPTIONS.map((seconds) => (
              <button
                key={seconds}
                onClick={() => void setClipboardSeconds(seconds)}
                className={cx(
                  "h-10 rounded-lg border text-sm transition-colors",
                  status?.clipboardSeconds === seconds
                    ? "border-[var(--void-line-strong)] bg-[var(--void-raised)] text-[var(--void-text)]"
                    : "border-[var(--void-line)] bg-[var(--void-inset)] text-[var(--void-text-muted)] hover:text-[var(--void-text-secondary)]",
                )}
              >
                {seconds} с
              </button>
            ))}
          </div>
        </section>

        <section className="glass rounded-xl p-6">
          <div className="flex items-center gap-2">
            <Icon name="eyeOff" className="text-[var(--void-text-muted)]" />
            <h3 className="text-sm text-[var(--void-text)]">Защита экрана</h3>
          </div>
          <p className="mt-2 text-xs leading-relaxed text-[var(--void-text-secondary)]">
            Окно исключается из скриншотов и записи экрана: WDA_EXCLUDEFROMCAPTURE в Windows и
            FLAG_SECURE на Android.
          </p>
          <div className="mt-4">
            <Toggle
              checked={screenShield}
              onChange={(value) => void setScreenShield(value)}
              label="Защита от захвата экрана"
            />
          </div>
          <p className="mt-2 text-xs leading-relaxed text-[var(--void-text-muted)]">
            Не защищает от фотосъёмки, внешних камер и инструментов с правами администратора.
          </p>

          <div className="mt-5 border-t border-[var(--void-line)] pt-4">
            <div className="flex items-center gap-2">
              <Icon name="key" className="text-[var(--void-text-muted)]" />
              <h4 className="text-sm text-[var(--void-text)]">Защита от кейлогеров (ПК / Android)</h4>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-[var(--void-text-secondary)]">
              Включите экранную клавиатуру на экране разблокировки: ввод пароля кликами/тапами снижает риск перехвата физическими и программными кейлогерами (Windows/Linux/Android).
            </p>
            <div className="mt-4">
              <Toggle
                checked={oskDefault}
                onChange={(value) => {
                  setOskDefault(value);
                  try { localStorage.setItem("voidvault.osk", value ? "1" : "0"); } catch {}
                  notify(value ? "Экранная клавиатура будет включаться по умолчанию" : "Экранная клавиатура по умолчанию выключена");
                }}
                label="Включать экранную клавиатуру по умолчанию"
              />
            </div>
          </div>

          <div className="mt-4 rounded-lg border border-[var(--void-line)] bg-[var(--void-inset)] p-4">
            <div className="text-xs text-[var(--void-text-secondary)]">Горячие клавиши</div>
            <div className="mono mt-3 grid grid-cols-1 gap-2 text-xs text-[var(--void-text-muted)] sm:grid-cols-2">
              <span>Ctrl/Cmd + K — поиск</span>
              <span>Ctrl/Cmd + N — новая запись</span>
              <span>Ctrl/Cmd + L — заблокировать</span>
              <span>Ctrl/Cmd + Shift + X — panic lock</span>
            </div>
          </div>
        </section>

        <section className="glass rounded-xl p-6">
          <div className="flex items-center gap-2">
            <Icon name="shield" className="text-[var(--void-text-muted)]" />
            <h3 className="text-sm text-[var(--void-text)]">Безопасность</h3>
          </div>
          <dl className="mono mt-4 grid grid-cols-2 gap-y-3 text-xs">
            <dt className="text-[var(--void-text-muted)]">KDF</dt>
            <dd className="text-right text-[var(--void-text-secondary)]">{status?.kdf?.algorithm ?? "—"}</dd>
            <dt className="text-[var(--void-text-muted)]">Память</dt>
            <dd className="text-right text-[var(--void-text-secondary)]">
              {status?.kdf ? `${Math.round(status.kdf.memoryKib / 1024)} MiB` : "—"}
            </dd>
            <dt className="text-[var(--void-text-muted)]">Итерации</dt>
            <dd className="text-right text-[var(--void-text-secondary)]">{status?.kdf?.iterations ?? "—"}</dd>
            <dt className="text-[var(--void-text-muted)]">Шифрование</dt>
            <dd className="text-right text-[var(--void-text-secondary)]">AES-256-GCM</dd>
            <dt className="text-[var(--void-text-muted)]">Файл ключа</dt>
            <dd className="text-right text-[var(--void-text-secondary)]">
              {status?.keyfileRequired ? "обязателен" : "нет"}
            </dd>
            <dt className="text-[var(--void-text-muted)]">Буфер</dt>
            <dd className="text-right text-[var(--void-text-secondary)]">{status?.clipboardSeconds ?? 30}с автоочистка</dd>
            <dt className="text-[var(--void-text-muted)]">Записей</dt>
            <dd className="text-right text-[var(--void-text-secondary)]">{status?.itemCount ?? 0}</dd>
          </dl>
          <div className="mt-4 flex flex-wrap gap-2">
            <Button variant="danger" size="sm" onClick={() => void lock()}>
              <Icon name="lock" />
              Заблокировать сейчас
            </Button>
            <Button
              size="sm"
              onClick={async () => {
                await api.clearClipboard();
                notify("Буфер очищен");
              }}
              disabled={!clipboardLeft}
            >
              Очистить буфер {clipboardLeft ? `(${clipboardLeft}с)` : ""}
            </Button>
            <Button
              size="sm"
              variant="ghost"
              onClick={async () => {
                try { await api.clearClipboard(); } catch {}
                await lock();
                notify("Panic lock: хранилище заблокировано");
              }}
            >
              <Icon name="shield" />
              Panic Lock
            </Button>
          </div>
        </section>

        <section className="glass rounded-xl p-6">
          <div className="flex items-center gap-2">
            <Icon name="offline" className="text-[var(--void-text-muted)]" />
            <h3 className="text-sm text-[var(--void-text)]">О приложении</h3>
          </div>
          <p className="mt-3 text-xs leading-relaxed text-[var(--void-text-secondary)]">
            VoidVault 0.7.0. Данные хранятся только в локальной SQLite-базе приложения.
            Никаких аккаунтов, синхронизации, облака и телеметрии.
          </p>
          <div className="mt-4 rounded-lg border border-[var(--void-line)] bg-[var(--void-inset)] p-4">
            <div className="text-xs text-[var(--void-text-secondary)]">Активные защиты</div>
            <div className="mt-2 grid gap-1 text-[11px] text-[var(--void-text-muted)]">
              <span>• Argon2id + AES-256-GCM, ключи в памяти zeroize/mlock</span>
              <span>• Автоблокировка, lock-on-blur/hidden, очистка буфера при закрытии</span>
              <span>• Защита от захвата экрана (Windows/Android), блок drag&drop</span>
              <span>• Экранная клавиатура (анти-кейлогер), panic lock, аудит паролей</span>
            </div>
          </div>
          <div className="mt-4 flex items-center gap-3 border-t border-[var(--void-line)] pt-4">
            <img src="/logo.png" alt="" className="h-8 w-8 rounded-lg border border-[var(--void-line)] object-cover" />
            <span className="mono text-xs text-[var(--void-text-muted)]">VoidVault · только локально</span>
          </div>
        </section>
      </div>
    </div>
  );
}
