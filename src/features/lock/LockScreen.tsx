import { motion } from "motion/react";
import { useEffect, useState } from "react";
import { KeyfilePicker } from "../../components/KeyfilePicker";
import { OnScreenKeyboard } from "../../components/OnScreenKeyboard";
import { Button, Icon, TextInput } from "../../components/ui";
import { api, errorMessage } from "../../lib/ipc";
import { useVaultStore } from "../../store/vaultStore";
import type { PasswordAssessment } from "../../types";

export function LockScreen() {
  const status = useVaultStore((state) => state.status);
  const createVault = useVaultStore((state) => state.createVault);
  const unlock = useVaultStore((state) => state.unlock);

  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [keyfilePath, setKeyfilePath] = useState("");
  const [visible, setVisible] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [assessment, setAssessment] = useState<PasswordAssessment | null>(null);
  const [osk, setOsk] = useState(() => {
    try { return localStorage.getItem("voidvault.osk") === "1"; } catch { return false; }
  });
  const [oskTarget, setOskTarget] = useState<"password" | "confirm">("password");

  const isCreate = !status?.exists;
  const keyfileRequired = status?.keyfileRequired ?? false;
  const bits = assessment?.entropyBits ?? 0;
  const strength = Math.min(100, bits);

  useEffect(() => {
    if (!isCreate || !password) {
      setAssessment(null);
      return;
    }
    let cancelled = false;
    const timer = window.setTimeout(() => {
      void api
        .passwordStrength(password)
        .then((result) => {
          if (!cancelled) setAssessment(result);
        })
        .catch(() => undefined);
    }, 120);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [password, isCreate]);

  async function submit() {
    setError("");
    if (password.length < 8) {
      setError("Минимум 8 символов");
      return;
    }
    if (isCreate && password !== confirm) {
      setError("Пароли не совпадают");
      return;
    }
    if (!isCreate && keyfileRequired && !keyfilePath) {
      setError("Выберите файл ключа");
      return;
    }
    setBusy(true);
    try {
      if (isCreate) await createVault(password, keyfilePath || undefined);
      else await unlock(password, keyfilePath || undefined);
      setPassword("");
      setConfirm("");
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex min-h-full items-center justify-center px-5 py-16 sm:px-8">
      <motion.div
        initial={{ opacity: 0, y: 8 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.2, ease: "easeOut" }}
        className="glass w-full max-w-md rounded-xl p-6 sm:p-8"
      >
        <div className="flex flex-col items-center text-center">
          <img src="/logo.png" alt="VoidVault" className="h-12 w-12 rounded-lg border border-[var(--void-line)] object-cover" />
          <h1 className="mt-4 text-2xl text-[var(--void-text)]">VoidVault</h1>
          <p className="mt-2 max-w-xs text-sm leading-relaxed text-[var(--void-text-secondary)]">
            Локальное хранилище паролей и 2FA. Без облака, аккаунтов и телеметрии.
          </p>
        </div>

        <div className="mt-6 flex items-center gap-2 border-b border-[var(--void-line)] pb-3">
          <Icon name="shield" className="text-[var(--void-text-muted)]" />
          <span className="text-sm text-[var(--void-text-secondary)]">
            {isCreate ? "Новое хранилище" : "Разблокировка"}
          </span>
        </div>

        <div className="mt-6 flex flex-col gap-4">
          <div className="flex flex-col gap-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs text-[var(--void-text-secondary)]">Мастер-пароль</span>
              <button type="button" onClick={() => setOsk((v) => { const n=!v; try{localStorage.setItem("voidvault.osk", n?"1":"0");}catch{} return n; })} className={"text-[10px] transition-colors " + (osk ? "text-[#b8aeff]" : "text-[var(--void-text-muted)] hover:text-[var(--void-text-secondary)]")}>
                {osk ? "Скрыть клавиатуру" : "Экранная клавиатура"}
              </button>
            </div>
            <div className="relative">
              <TextInput
                type={visible ? "text" : "password"}
                value={password}
                onFocus={() => setOskTarget("password")}
                onChange={(event) => { if (!osk) setPassword(event.target.value); }}
                onKeyDown={(event) => {
                  if (osk && event.key.length === 1) { event.preventDefault(); return; }
                  if (event.key === "Enter") void submit();
                }}
                placeholder={isCreate ? "Минимум 8 символов" : "Введите мастер-пароль"}
                autoFocus
                readOnly={osk}
                autoComplete={isCreate ? "new-password" : "current-password"}
                className="pr-11"
              />
              <button
                type="button"
                aria-label={visible ? "Скрыть пароль" : "Показать пароль"}
                onClick={() => setVisible((value) => !value)}
                className="absolute right-2 top-1/2 flex h-8 w-8 -translate-y-1/2 items-center justify-center text-[var(--void-text-muted)] transition-colors hover:text-[var(--void-text)]"
              >
                <Icon name={visible ? "eyeOff" : "eye"} />
              </button>
            </div>
          </div>

          {isCreate && (
            <>
              <div className="flex flex-col gap-2">
                <span className="text-xs text-[var(--void-text-secondary)]">Подтверждение</span>
                <TextInput
                  type={visible ? "text" : "password"}
                  value={confirm}
                  onFocus={() => setOskTarget("confirm")}
                  onChange={(event) => { if (!osk) setConfirm(event.target.value); }}
                  onKeyDown={(event) => {
                    if (osk && event.key.length === 1) { event.preventDefault(); return; }
                    if (event.key === "Enter") void submit();
                  }}
                  placeholder="Повторите мастер-пароль"
                  readOnly={osk}
                  autoComplete="new-password"
                />
              </div>

              <div className="flex flex-col gap-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-[var(--void-text-muted)]">Энтропия</span>
                  <span className="mono text-[var(--void-text-secondary)]">
                    {Math.round(bits)} бит · {assessment?.label ?? "—"}
                  </span>
                </div>
                <div className="h-1 w-full overflow-hidden rounded-full bg-[var(--void-raised)]">
                  <div
                    className="h-full w-full origin-left rounded-full bg-[var(--void-accent)] transition-transform duration-200 ease-linear"
                    style={{ transform: `scaleX(${strength / 100})` }}
                  />
                </div>
              </div>
            </>
          )}

          {(isCreate || keyfileRequired) && (
            <KeyfilePicker
              value={keyfilePath}
              onChange={setKeyfilePath}
              badge={isCreate ? "необязательно" : "обязателен"}
              hint={
                isCreate
                  ? "Содержимое файла смешивается с мастер-паролем через SHA-256. Сам файл не копируется и не хранится — без него хранилище не открыть."
                  : "Нужен тот же файл, который использовался при создании хранилища."
              }
            />
          )}

          {error && (
            <p className="flex items-center gap-2 text-sm text-[var(--void-text)]">
              <Icon name="x" />
              {error}
            </p>
          )}

          {osk && (
            <OnScreenKeyboard
              onKey={(ch) => {
                if (oskTarget === "confirm" && isCreate) setConfirm((v) => v + ch);
                else setPassword((v) => v + ch);
              }}
              onBackspace={() => {
                if (oskTarget === "confirm" && isCreate) setConfirm((v) => v.slice(0, -1));
                else setPassword((v) => v.slice(0, -1));
              }}
              onClear={() => {
                if (oskTarget === "confirm" && isCreate) setConfirm("");
                else setPassword("");
              }}
              onEnter={() => void submit()}
            />
          )}

          <Button variant="primary" onClick={() => void submit()} disabled={busy} className="w-full">
            {busy
              ? isCreate
                ? "Создание..."
                : "Разблокировка..."
              : isCreate
                ? "Создать хранилище"
                : "Разблокировать"}
          </Button>
        </div>

        <div className="mt-6 flex items-center justify-center gap-2 text-xs text-[var(--void-text-muted)]">
          <Icon name="offline" />
          Argon2id · AES-256-GCM · локально
        </div>
      </motion.div>
    </div>
  );
}
