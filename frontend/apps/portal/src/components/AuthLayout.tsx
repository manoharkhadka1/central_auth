import type { ReactNode } from "react";
import { Fingerprint, Network, ShieldCheck, ShieldEllipsis } from "lucide-react";
import { useTranslation } from "@ca/i18n";
import { Aurora, Badge, Logo, LogoMark } from "@ca/ui";
import { FALLBACK_PRODUCT, useMeta } from "../lib/meta";
import { TopControls } from "./TopControls";

/**
 * Split-screen auth layout: an animated aurora brand panel on the left (from
 * the lg breakpoint) and the form column on the right. On small screens —
 * including the LINE in-app browser — the aurora becomes a soft backdrop
 * behind a single centred card.
 */
export function AuthLayout({ children }: { children: ReactNode }) {
  const { t } = useTranslation();
  const meta = useMeta();
  const product = meta.data?.product_name ?? FALLBACK_PRODUCT;

  const features = [
    { icon: Fingerprint, key: "passkeys" },
    { icon: ShieldEllipsis, key: "mfa" },
    { icon: Network, key: "sso" },
  ] as const;

  return (
    <div className="grid min-h-dvh lg:grid-cols-[minmax(0,1.08fr)_minmax(0,1fr)]">
      <aside className="relative hidden overflow-hidden lg:flex">
        <Aurora />
        <div className="relative z-10 flex w-full flex-col justify-between gap-8 p-10 xl:p-14">
          <Logo name={product} />

          <div className="max-w-xl animate-fade-up">
            <Badge tone="primary" className="mb-5 glass">
              {t("portal.hero.eyebrow")}
            </Badge>
            {/* auto-phrase: break Japanese at phrase boundaries, never mid-word. */}
            <h2 className="whitespace-pre-line text-balance text-[clamp(2.25rem,3.3vw,3.4rem)] font-semibold leading-[1.12] tracking-tight [word-break:auto-phrase]">
              {t("portal.hero.headline")}
            </h2>
            <p className="mt-5 max-w-lg text-base leading-relaxed text-foreground/75 [word-break:auto-phrase] xl:text-lg">{t("portal.hero.sub")}</p>

            {/* Dropped on short viewports so the panel never overflows. */}
            <ul className="mt-8 grid gap-2.5 [@media(max-height:760px)]:hidden">
              {features.map(({ icon: Icon, key }) => (
                <li key={key} className="glass flex items-start gap-4 rounded-xl p-3.5">
                  <span className="grid size-10 shrink-0 place-items-center rounded-lg bg-primary/15 text-primary">
                    <Icon className="size-5" />
                  </span>
                  <span>
                    <span className="block font-medium">{t(`portal.hero.features.${key}.title`)}</span>
                    <span className="mt-0.5 block text-sm text-foreground/70">{t(`portal.hero.features.${key}.body`)}</span>
                  </span>
                </li>
              ))}
            </ul>
          </div>

          <p className="flex items-center gap-2 text-sm text-foreground/70">
            <ShieldCheck className="size-4 text-success" />
            {t("portal.hero.secured")}
          </p>
        </div>
      </aside>

      <main className="relative flex min-h-dvh flex-col">
        <Aurora grid={false} className="opacity-35 lg:hidden" />
        <header className="relative z-10 flex items-center justify-between p-4 sm:p-6">
          <span className="lg:invisible">
            <LogoMark />
          </span>
          <TopControls />
        </header>

        <div className="relative z-10 flex flex-1 items-center justify-center px-4 pb-10 sm:px-6">
          <div className="w-full max-w-[25rem] animate-fade-up">{children}</div>
        </div>

        <footer className="relative z-10 flex flex-wrap items-center justify-center gap-x-4 gap-y-1 p-6 text-xs text-muted-foreground">
          <span>
            © {new Date().getFullYear()} {product}
          </span>
          {meta.data ? <span>{t("common.version", { version: meta.data.version })}</span> : null}
        </footer>
      </main>
    </div>
  );
}
