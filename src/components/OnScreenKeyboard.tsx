import { useMemo, useState } from "react";
import { cx } from "./ui";

const ROWS = [
  "1234567890",
  "qwertyuiop",
  "asdfghjkl",
  "zxcvbnm",
];
const SYMS = "!@#$%^&*()-_=+[]{};:,.?/";

function shuffle<T>(arr: T[]): T[] {
  const a = [...arr];
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

export function OnScreenKeyboard({
  onKey,
  onBackspace,
  onClear,
  onEnter,
  className,
}: {
  onKey: (ch: string) => void;
  onBackspace: () => void;
  onClear: () => void;
  onEnter?: () => void;
  className?: string;
}) {
  const [upper, setUpper] = useState(false);
  const [symbols, setSymbols] = useState(false);
  const [seed, setSeed] = useState(0);

  const layout = useMemo(() => {
    void seed;
    const source = symbols ? [SYMS.slice(0, 10), SYMS.slice(10, 20), SYMS.slice(20), ""] : ROWS;
    return source.map((row) => shuffle(row.split("").filter(Boolean)));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [symbols, seed]);

  function press(ch: string) {
    onKey(upper && !symbols ? ch.toUpperCase() : ch);
    // light randomization after each press makes shoulder-surfing/keylogger inference harder
    if (seed % 3 === 2) setSeed((s) => s + 1);
  }

  const keyClass =
    "h-10 min-w-0 rounded-lg border border-[var(--void-line)] bg-[var(--void-inset)] text-sm text-[var(--void-text)] transition-colors active:bg-[var(--void-raised)] hover:border-[var(--void-line-strong)]";

  return (
    <div className={cx("rounded-xl border border-[var(--void-line)] bg-[var(--void-surface)] p-3", className)}>
      <div className="mb-2 flex items-center justify-between gap-2">
        <span className="text-[11px] text-[var(--void-text-muted)]">Экранная клавиатура (анти-кейлогер)</span>
        <div className="flex gap-2">
          <button type="button" onClick={() => setSymbols((v) => !v)} className="rounded border border-[var(--void-line)] px-2 py-1 text-[10px] text-[var(--void-text-secondary)] hover:text-[var(--void-text)]">
            {symbols ? "ABC" : "#+="}
          </button>
          <button type="button" onClick={() => setUpper((v) => !v)} className={cx("rounded border px-2 py-1 text-[10px]", upper ? "border-[var(--void-accent)] text-[#b8aeff]" : "border-[var(--void-line)] text-[var(--void-text-secondary)]")}>
            Shift
          </button>
          <button type="button" onClick={() => setSeed((s) => s + 1)} className="rounded border border-[var(--void-line)] px-2 py-1 text-[10px] text-[var(--void-text-secondary)] hover:text-[var(--void-text)]">
            Перемешать
          </button>
        </div>
      </div>
      <div className="flex flex-col gap-2">
        {layout.map((row, i) => (
          <div key={i} className="flex justify-center gap-1.5">
            {row.map((ch) => (
              <button key={`${seed}-${i}-${ch}`} type="button" onClick={() => press(ch)} className={cx(keyClass, "flex-1 max-w-12")}> 
                {upper && !symbols ? ch.toUpperCase() : ch}
              </button>
            ))}
          </div>
        ))}
        <div className="flex gap-1.5">
          <button type="button" onClick={onClear} className={cx(keyClass, "px-3 text-xs text-[var(--void-text-secondary)]")}>Очистить</button>
          <button type="button" onClick={() => onKey(" ")} className={cx(keyClass, "flex-1 text-xs text-[var(--void-text-muted)]")}>Пробел</button>
          <button type="button" onClick={onBackspace} className={cx(keyClass, "px-3 text-xs text-[var(--void-text-secondary)]")}>⌫</button>
          {onEnter && <button type="button" onClick={onEnter} className={cx(keyClass, "px-3 text-xs text-[#b8aeff]")}>Ввод</button>}
        </div>
      </div>
    </div>
  );
}
