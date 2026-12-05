import { useState } from "react";
import { motion } from "motion/react";
import { Button, Icon, cx } from "../../components/ui";
import { api, errorMessage } from "../../lib/ipc";
import { useVaultStore } from "../../store/vaultStore";
import type { SecurityAudit, SecurityIssue } from "../../types";

function severityLabel(sev: string) {
  if (sev === "high") return "Высокий";
  if (sev === "medium") return "Средний";
  return "Низкий";
}

function severityClass(sev: string) {
  if (sev === "high") return "border-red-500/30 bg-red-500/10 text-red-200";
  if (sev === "medium") return "border-amber-500/30 bg-amber-500/10 text-amber-100";
  return "border-[var(--void-line)] bg-[var(--void-inset)] text-[var(--void-text-secondary)]";
}

function scoreTone(score: number) {
  if (score >= 85) return { label: "Отлично", color: "text-emerald-300" };
  if (score >= 65) return { label: "Хорошо", color: "text-[#b8aeff]" };
  if (score >= 40) return { label: "Риск", color: "text-amber-200" };
  return { label: "Опасно", color: "text-red-300" };
}

function issueIcon(kind: string): "shield" | "key" | "clock" | "copy" | "x" {
  if (kind === "reused") return "copy";
  if (kind === "old") return "clock";
  if (kind === "missing_totp") return "shield";
  if (kind === "weak" || kind === "short" || kind === "common" || kind === "empty_password") return "key";
  return "x";
}

function Stat({ label, value, bad }: { label: string; value: number; bad?: boolean }) {
  return (
    <div className="rounded-lg border border-[var(--void-line)] bg-[var(--void-inset)] p-4">
      <div className="text-xs text-[var(--void-text-muted)]">{label}</div>
      <div className={cx("mono mt-2 text-2xl", bad && value > 0 ? "text-amber-200" : "text-[var(--void-text)]")}>
        {value}
      </div>
    </div>
  );
}

export function AuditPanel() {
  const notify = useVaultStore((s) => s.notify);
  const openItem = useVaultStore((s) => s.openItem);
  const [audit, setAudit] = useState<SecurityAudit | null>(null);
  const [busy, setBusy] = useState(false);

  async function run() {
    setBusy(true);
    try {
      const result = await api.securityAudit();
      setAudit(result);
      notify("Аудит безопасности завершён");
    } catch (e) {
      notify(errorMessage(e), "error");
    } finally {
      setBusy(false);
    }
  }

  const tone = audit ? scoreTone(audit.score) : null;

  return (
    <div className="mx-auto w-full max-w-5xl">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div className="flex flex-col gap-1">
          <h2 className="text-xl text-[var(--void-text)]">Аудит безопасности</h2>
          <p className="text-sm text-[var(--void-text-muted)]">
            Локальная проверка хранилища: слабые, повторяющиеся и устаревшие пароли. Данные никуда не отправляются.
          </p>
        </div>
        <Button variant="primary" onClick={() => void run()} disabled={busy}>
          <Icon name={busy ? "refresh" : "audit"} className={busy ? "h-4 w-4 animate-spin" : "h-4 w-4"} />
          {busy ? "Проверка..." : audit ? "Проверить снова" : "Запустить аудит"}
        </Button>
      </div>

      {!audit && !busy && (
        <div className="glass mt-6 flex flex-col items-center rounded-xl px-6 py-14 text-center">
          <div className="flex h-14 w-14 items-center justify-center rounded-2xl border border-[var(--void-line)] bg-[var(--void-inset)] text-[var(--void-accent)]">
            <Icon name="shield" className="h-6 w-6" />
          </div>
          <p className="mt-4 text-sm text-[var(--void-text)]">Хранилище ещё не проверялось</p>
          <p className="mt-2 max-w-md text-xs leading-relaxed text-[var(--void-text-muted)]">
            VoidVault проанализирует пароли локально на устройстве: найдёт слабые, повторяющиеся, старые и распространённые пароли, а также логины без 2FA.
          </p>
        </div>
      )}

      {audit && (
        <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="mt-6 flex flex-col gap-4">
          <div className="grid gap-4 lg:grid-cols-[280px_minmax(0,1fr)]">
            <section className="glass rounded-xl p-6">
              <div className="text-xs text-[var(--void-text-muted)]">Оценка безопасности</div>
              <div className="mt-3 flex items-end gap-3">
                <div className={cx("mono text-5xl", tone?.color)}>{audit.score}</div>
                <div className="pb-1 text-sm text-[var(--void-text-secondary)]">/ 100</div>
              </div>
              <div className={cx("mt-2 text-sm", tone?.color)}>{tone?.label}</div>
              <div className="mt-4 h-1.5 w-full overflow-hidden rounded-full bg-[var(--void-raised)]">
                <div
                  className="h-full w-full origin-left rounded-full bg-[var(--void-accent)] transition-transform duration-300"
                  style={{ transform: `scaleX(${audit.score / 100})` }}
                />
              </div>
              <p className="mt-4 text-xs leading-relaxed text-[var(--void-text-muted)]">
                Проверено записей: <span className="text-[var(--void-text-secondary)]">{audit.totalItems}</span>. 
                Чем выше оценка, тем устойчивее ваше хранилище к взлому и утечкам.
              </p>
            </section>

            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <Stat label="Слабые" value={audit.weakPasswords} bad />
              <Stat label="Повторы" value={audit.reusedPasswords} bad />
              <Stat label="Распространённые" value={audit.commonPasswords} bad />
              <Stat label="Короткие" value={audit.shortPasswords} bad />
              <Stat label="Без 2FA" value={audit.missingTotp} bad />
              <Stat label="Старые (>180 дн.)" value={audit.oldPasswords} bad />
              <Stat label="Пустые секреты" value={audit.emptyPasswords} bad />
              <Stat label="Всего записей" value={audit.totalItems} />
            </div>
          </div>

          <section className="glass rounded-xl p-6">
            <div className="flex items-center justify-between gap-3">
              <div>
                <h3 className="text-sm text-[var(--void-text)]">Найденные проблемы</h3>
                <p className="mt-1 text-xs text-[var(--void-text-muted)]">
                  {audit.issues.length === 0 ? "Проблем не найдено — отличная работа." : `Найдено: ${audit.issues.length}`}
                </p>
              </div>
            </div>

            {audit.issues.length > 0 && (
              <div className="mt-4 flex flex-col gap-2">
                {audit.issues.map((issue: SecurityIssue, index: number) => (
                  <div
                    key={`${issue.kind}-${issue.id}-${index}`}
                    className="flex flex-col gap-3 rounded-lg border border-[var(--void-line)] bg-[var(--void-inset)] p-4 sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="flex min-w-0 items-start gap-3">
                      <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[var(--void-line)] bg-black/20 text-[var(--void-text-secondary)]">
                        <Icon name={issueIcon(issue.kind)} />
                      </div>
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="truncate text-sm text-[var(--void-text)]">{issue.title || "Запись"}</span>
                          <span className={cx("rounded border px-2 py-0.5 text-[10px]", severityClass(issue.severity))}>
                            {severityLabel(issue.severity)}
                          </span>
                        </div>
                        <p className="mt-1 text-xs text-[var(--void-text-muted)]">{issue.detail}</p>
                      </div>
                    </div>
                    {issue.id && (
                      <Button size="sm" onClick={() => void openItem(issue.id)} className="shrink-0">
                        Открыть
                      </Button>
                    )}
                  </div>
                ))}
              </div>
            )}
          </section>
        </motion.div>
      )}
    </div>
  );
}
