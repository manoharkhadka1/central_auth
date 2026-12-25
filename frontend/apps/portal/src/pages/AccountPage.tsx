import { useEffect } from "react";
import { useNavigate, useSearch } from "@tanstack/react-router";
import { ArrowRight, Clock, KeyRound, LayoutGrid, LogOut, MonitorSmartphone, ShieldAlert, ShieldCheck } from "lucide-react";
import { useLocale, useTranslation } from "@ca/i18n";
import { Alert, Badge, Button, Card, CardContent, CardHeader, CardTitle, LogoMark, Skeleton } from "@ca/ui";
import { TopControls } from "../components/TopControls";
import { SecuritySection } from "../components/security/SecuritySection";
import { useSecurity } from "../lib/security";
import { FALLBACK_PRODUCT, useMeta } from "../lib/meta";
import { hardNavigate } from "../lib/nav";
import { continueURL, safeRequestId, useAuthorizeRequest } from "../lib/oidc";
import { useSession, useSignOut } from "../lib/session";

const AMR_LABELS = ["pwd", "hwk", "otp", "email", "recovery", "mfa", "fed"] as const;

function initials(name: string, email: string | undefined): string {
  const src = name.trim() || email || "?";
  const parts = src.split(/\s+/).filter(Boolean);
  const chars = parts.length > 1 ? [parts[0]![0], parts[1]![0]] : Array.from(src).slice(0, 2);
  return chars.join("").toUpperCase();
}

export function AccountPage() {
  const { t } = useTranslation();
  const locale = useLocale();
  const meta = useMeta();
  const session = useSession();
  const signOut = useSignOut();
  const navigate = useNavigate();
  const product = meta.data?.product_name ?? FALLBACK_PRODUCT;

  useEffect(() => {
    if (session.data === null) void navigate({ to: "/login", search: { return_to: "/account" } });
  }, [session.data, navigate]);

  // An application requires two-step verification this account doesn't have yet.
  const search = useSearch({ strict: false }) as { mfa_required?: string };
  const mfaRequired = safeRequestId(search.mfa_required);

  const fmt = (iso: string) =>
    new Intl.DateTimeFormat(locale === "ja" ? "ja-JP" : "en-GB", { dateStyle: "medium", timeStyle: "short" }).format(new Date(iso));
  const fmtDate = (iso: string) => new Intl.DateTimeFormat(locale === "ja" ? "ja-JP" : "en-GB", { dateStyle: "long" }).format(new Date(iso));

  async function onSignOut() {
    await signOut();
    void navigate({ to: "/login" });
  }

  const info = session.data;
  const upcoming = [
    { key: "devices", icon: MonitorSmartphone, phase: 7 },
    { key: "apps", icon: LayoutGrid, phase: 7 },
  ] as const;

  return (
    <div className="min-h-dvh">
      <header className="sticky top-0 z-30 border-b bg-background/75 backdrop-blur-xl">
        <div className="mx-auto flex h-16 max-w-5xl items-center justify-between gap-3 px-4 sm:px-6">
          <span className="inline-flex items-center gap-2.5">
            <LogoMark />
            <span className="font-semibold tracking-tight">{product}</span>
          </span>
          <div className="flex items-center gap-1">
            <TopControls />
            <Button variant="ghost" size="sm" onClick={onSignOut} disabled={!info}>
              <LogOut />
              <span className="hidden sm:inline">{t("portal.account.signOut")}</span>
            </Button>
          </div>
        </div>
      </header>

      <main className="mx-auto grid max-w-5xl gap-6 px-4 py-10 sm:px-6">
        {!info ? (
          <div className="grid gap-4">
            <Skeleton className="h-28 w-full" />
            <Skeleton className="h-40 w-full" />
          </div>
        ) : (
          <>
            <section className="relative overflow-hidden rounded-2xl border p-6 shadow-soft sm:p-8 animate-fade-up">
              <div className="pointer-events-none absolute -right-20 -top-24 size-72 rounded-full bg-[radial-gradient(circle,var(--aurora-1),transparent_65%)] opacity-40 blur-2xl" />
              <div className="pointer-events-none absolute -bottom-28 left-10 size-72 rounded-full bg-[radial-gradient(circle,var(--aurora-2),transparent_65%)] opacity-30 blur-2xl" />
              <div className="relative flex flex-wrap items-center gap-5">
                <span className="grid size-16 place-items-center rounded-2xl bg-[linear-gradient(135deg,var(--aurora-2),var(--color-primary),var(--aurora-3))] text-xl font-semibold text-white shadow-soft">
                  {initials(info.user.name, info.user.email)}
                </span>
                <div className="min-w-0 flex-1">
                  <h1 className="truncate text-2xl font-semibold tracking-tight">{t("portal.account.greeting", { name: info.user.name || info.user.email || "" })}</h1>
                  <p className="mt-1 flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
                    {info.user.email ? (
                      <>
                        <span className="truncate">{info.user.email}</span>
                        {info.user.email_verified ? (
                          <Badge tone="success">
                            <ShieldCheck className="size-3" />
                            {t("portal.account.verified")}
                          </Badge>
                        ) : (
                          <Badge tone="warning">{t("portal.account.unverified")}</Badge>
                        )}
                      </>
                    ) : (
                      <span className="italic">{t("portal.account.noEmail")}</span>
                    )}
                  </p>
                </div>
                <p className="text-xs text-muted-foreground">
                  {t("portal.account.memberSince")} · {fmtDate(info.user.created_at)}
                </p>
              </div>
            </section>

            {mfaRequired ? <MfaRequiredBanner id={mfaRequired} /> : null}

            <section className="grid gap-3">
              <h2 className="px-1 text-lg font-semibold tracking-tight">{t("portal.security.title")}</h2>
              <SecuritySection product={product} />
            </section>

            <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.3fr)]">
              <Card className="animate-fade-up">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Clock className="size-4 text-primary" />
                    {t("portal.account.session")}
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <dl className="grid gap-3 text-sm">
                    <Row label={t("portal.account.signedInAt")}>{fmt(info.session.auth_time)}</Row>
                    <Row label={t("portal.account.method")}>
                      {info.session.amr
                        .map((m) => ((AMR_LABELS as readonly string[]).includes(m) ? t(`portal.account.methods.${m as (typeof AMR_LABELS)[number]}`) : m))
                        .join(" · ")}
                    </Row>
                    <Row label={t("portal.account.expiresAt")}>{fmt(info.session.idle_expires_at)}</Row>
                  </dl>
                </CardContent>
              </Card>

              <Card className="animate-fade-up">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <KeyRound className="size-4 text-primary" />
                    {t("portal.account.security")}
                  </CardTitle>
                  <p className="text-sm text-muted-foreground">{t("portal.account.securityBody")}</p>
                </CardHeader>
                <CardContent>
                  <ul className="grid gap-2">
                    {upcoming.map(({ key, icon: Icon, phase }) => (
                      <li key={key} className="flex items-center gap-3 rounded-xl border border-dashed p-3 text-sm text-muted-foreground">
                        <span className="grid size-9 place-items-center rounded-lg bg-muted">
                          <Icon className="size-4" />
                        </span>
                        <span className="flex-1">{t(`portal.account.items.${key}`)}</span>
                        <Badge>{t("common.phase", { n: phase })}</Badge>
                      </li>
                    ))}
                  </ul>
                </CardContent>
              </Card>
            </div>
          </>
        )}
      </main>
    </div>
  );
}

function MfaRequiredBanner({ id }: { id: string }) {
  const { t } = useTranslation();
  const request = useAuthorizeRequest(id);
  const security = useSecurity();
  const app = request.data?.client.name ?? t("portal.account.mfaRequired.appFallback");
  const ready = !!security.data?.mfa_enabled;
  return (
    <Alert tone={ready ? "success" : "info"} className="items-center p-4 animate-fade-up">
      {ready ? <ShieldCheck /> : <ShieldAlert />}
      <div className="grid flex-1 gap-0.5">
        <span className="font-medium">{t("portal.account.mfaRequired.title", { app })}</span>
        <span className="text-muted-foreground">{t("portal.account.mfaRequired.body")}</span>
      </div>
      <Button size="sm" disabled={!ready} onClick={() => hardNavigate(continueURL(id))}>
        {t("portal.account.mfaRequired.continue", { app })}
        <ArrowRight />
      </Button>
    </Alert>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-4 border-b border-dashed pb-3 last:border-0 last:pb-0">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="text-right font-medium">{children}</dd>
    </div>
  );
}
