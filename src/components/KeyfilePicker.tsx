import { open } from "@tauri-apps/plugin-dialog";
import { Button } from "./ui";

export function KeyfilePicker({
  value,
  onChange,
  label = "Файл ключа",
  badge,
  hint,
}: {
  value: string;
  onChange: (path: string) => void;
  label?: string;
  badge?: string;
  hint?: string;
}) {
  const name = value ? value.split(/[\\/]/).pop() || value : "";

  async function choose() {
    const path = await open({
      title: "Выбрать файл ключа",
      multiple: false,
    });
    if (path) onChange(path);
  }

  return (
    <div className="flex flex-col gap-2">
      <div className="flex items-center justify-between gap-2">
        <span className="flex items-center gap-2 text-xs text-[var(--void-text-secondary)]">
          {label}
          {badge && (
            <span className="eyebrow rounded border border-[var(--void-line)] px-1.5 py-0.5">
              {badge}
            </span>
          )}
        </span>
        {value && (
          <button
            type="button"
            onClick={() => onChange("")}
            className="text-xs text-[var(--void-text-muted)] transition-colors hover:text-[var(--void-text)]"
          >
            Убрать
          </button>
        )}
      </div>
      <div className="flex gap-2">
        <div className="mono flex h-10 min-w-0 flex-1 items-center truncate rounded-lg border border-[var(--void-line)] bg-[var(--void-inset)] px-3 text-xs text-[var(--void-text-secondary)]">
          {name || "Файл не выбран"}
        </div>
        <Button type="button" className="h-10 shrink-0" onClick={() => void choose()}>
          Выбрать
        </Button>
      </div>
      {hint && (
        <p className="text-xs leading-relaxed text-[var(--void-text-muted)]">{hint}</p>
      )}
    </div>
  );
}
