import { useState } from "react";
import { Link, Outlet } from "@tanstack/react-router";
import { PanelLeftClose, PanelLeftOpen, Search } from "lucide-react";
import { setLanguage, useLocale, useTranslation, type Locale } from "@ca/i18n";
import { Badge, Button, cn, Kbd, LanguageSwitcher, LogoMark, ThemeToggle } from "@ca/ui";
import { useAdminMeta } from "../lib/meta";
import { NAV } from "../nav";
import { CommandPalette } from "./CommandPalette";

export function AppShell() {
  const { t } = useTranslation();
  const locale = useLocale();
  const meta = useAdminMeta();
  const [collapsed, setCollapsed] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);

  const env = meta.data?.environment;
  const envTone = env === "production" ? "danger" : env === "development" ? "warning" : "neutral";

  return (
    <div className="flex min-h-dvh">
      <aside
        className={cn(
          "sticky top-0 hidden h-dvh shrink-0 flex-col border-r bg-sidebar transition-[width] duration-300 md:flex",
          collapsed ? "w-[4.5rem]" : "w-64",
        )}
      >
        <div className="flex h-16 items-center gap-2.5 px-4">
          <LogoMark className="size-8 shrink-0" />
          {!collapsed ? (
            <div className="min-w-0 leading-tight">
              <p className="truncate text-sm font-semibold">{meta.data?.product_name ?? "Central Auth"}</p>
              <p className="truncate text-xs text-muted-foreground">{t("console.brand")}</p>
            </div>
          ) : null}
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-2" aria-label={t("console.brand")}>
          {NAV.map((group) => (
            <div key={group.key} className="mb-5">
              {!collapsed ? (
                <p className="mb-1.5 px-3 text-[0.7rem] font-medium uppercase tracking-wider text-muted-foreground/80">
                  {t(`console.nav.${group.key}`)}
                </p>
              ) : null}
              <ul className="grid gap-0.5">
                {group.items.map((item) => (
                  <li key={item.key}>
                    <Link
                      to={item.path}
                      activeOptions={{ exact: item.path === "/" }}
                      title={collapsed ? t(`console.nav.${item.key}`) : undefined}
                      className={cn(
                        "group flex items-center gap-3 rounded-lg px-3 py-2 text-sm text-muted-foreground transition-colors",
                        "hover:bg-muted hover:text-foreground",
                        "data-[status=active]:bg-primary/10 data-[status=active]:font-medium data-[status=active]:text-primary",
                        collapsed ? "justify-center px-0" : null,
                      )}
                    >
                      <item.icon className="size-[1.1rem] shrink-0" />
                      {!collapsed ? <span className="flex-1 truncate">{t(`console.nav.${item.key}`)}</span> : null}
                      {!collapsed && item.phase > 0 ? (
                        <span className="text-[0.65rem] text-muted-foreground/60">P{item.phase}</span>
                      ) : null}
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </nav>

        <div className="border-t p-3">
          <Button
            variant="ghost"
            size="sm"
            className={cn("w-full justify-start text-muted-foreground", collapsed ? "justify-center" : null)}
            onClick={() => setCollapsed((c) => !c)}
            aria-label={collapsed ? t("console.nav.expand") : t("console.nav.collapse")}
          >
            {collapsed ? <PanelLeftOpen /> : <PanelLeftClose />}
            {!collapsed ? t("console.nav.collapse") : null}
          </Button>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-16 items-center gap-3 border-b bg-background/75 px-4 backdrop-blur-xl sm:px-6">
          <LogoMark className="size-7 md:hidden" />
          <button
            type="button"
            onClick={() => setPaletteOpen(true)}
            className="flex h-9 w-full max-w-sm items-center gap-2 rounded-md border bg-card/60 px-3 text-sm text-muted-foreground transition-colors hover:bg-muted"
          >
            <Search className="size-4" />
            <span className="flex-1 text-left">{t("console.header.search")}</span>
            <Kbd>⌘</Kbd>
            <Kbd>K</Kbd>
          </button>
          <div className="ml-auto flex items-center gap-1.5">
            {env ? (
              <Badge tone={envTone} className="hidden sm:inline-flex">
                <span className="size-1.5 rounded-full bg-current" />
                {t(`console.header.environment.${env}`)}
              </Badge>
            ) : null}
            <LanguageSwitcher
              title={t("common.language")}
              value={locale}
              onChange={(v) => setLanguage(v as Locale)}
              options={[
                { value: "ja", label: t("common.languages.ja") },
                { value: "en", label: t("common.languages.en") },
              ]}
            />
            <ThemeToggle
              labels={{
                title: t("common.theme.title"),
                system: t("common.theme.system"),
                light: t("common.theme.light"),
                dark: t("common.theme.dark"),
              }}
            />
          </div>
        </header>

        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-8 sm:px-6 lg:px-8">
          <Outlet />
        </main>
      </div>

      <CommandPalette open={paletteOpen} onOpenChange={setPaletteOpen} />
    </div>
  );
}
