import { useEffect, useMemo, useState, type KeyboardEvent } from "react";
import { useNavigate } from "@tanstack/react-router";
import { CornerDownLeft, Search } from "lucide-react";
import { useTranslation } from "@ca/i18n";
import { cn, Dialog, DialogContent, DialogDescription, DialogTitle, Kbd } from "@ca/ui";
import { NAV_ITEMS } from "../nav";

/** ⌘K / Ctrl+K quick navigation. Grows into global search (users, apps) in Phase 6. */
export function CommandPalette({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);

  useEffect(() => {
    const onKey = (e: globalThis.KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        onOpenChange(!open);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onOpenChange]);

  const results = useMemo(() => {
    const q = query.trim().toLowerCase();
    return NAV_ITEMS.filter((i) => !q || t(`console.nav.${i.key}`).toLowerCase().includes(q) || i.key.includes(q));
  }, [query, t]);

  function go(index: number) {
    const item = results[index];
    if (!item) return;
    onOpenChange(false);
    setQuery("");
    setActive(0);
    void navigate({ to: item.path });
  }

  function onKeyDown(e: KeyboardEvent<HTMLInputElement>) {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setActive((a) => Math.min(a + 1, results.length - 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActive((a) => Math.max(a - 1, 0));
    } else if (e.key === "Enter") {
      e.preventDefault();
      go(active);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent aria-describedby={undefined} className="mt-[14vh]">
        <DialogTitle className="sr-only">{t("console.header.search")}</DialogTitle>
        <DialogDescription className="sr-only">{t("console.header.searchPlaceholder")}</DialogDescription>
        <div className="flex items-center gap-3 border-b px-4">
          <Search className="size-4 text-muted-foreground" />
          <input
            autoFocus
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActive(0);
            }}
            onKeyDown={onKeyDown}
            placeholder={t("console.header.searchPlaceholder")}
            className="h-14 flex-1 bg-transparent text-[0.95rem] outline-none placeholder:text-muted-foreground"
            role="combobox"
            aria-expanded
            aria-controls="cmdk-list"
            aria-activedescendant={results[active] ? `cmdk-${results[active].key}` : undefined}
          />
          <Kbd>Esc</Kbd>
        </div>
        <ul id="cmdk-list" role="listbox" className="max-h-80 overflow-y-auto p-2">
          {results.length === 0 ? (
            <li className="px-3 py-8 text-center text-sm text-muted-foreground">{t("console.header.noResults")}</li>
          ) : (
            results.map((item, i) => (
              <li
                key={item.key}
                id={`cmdk-${item.key}`}
                role="option"
                aria-selected={i === active}
                onMouseEnter={() => setActive(i)}
                onClick={() => go(i)}
                className={cn(
                  "flex cursor-pointer items-center gap-3 rounded-lg px-3 py-2.5 text-sm",
                  i === active ? "bg-muted" : null,
                )}
              >
                <item.icon className="size-4 text-muted-foreground" />
                <span className="flex-1">{t(`console.nav.${item.key}`)}</span>
                {i === active ? <CornerDownLeft className="size-3.5 text-muted-foreground" /> : null}
              </li>
            ))
          )}
        </ul>
      </DialogContent>
    </Dialog>
  );
}
