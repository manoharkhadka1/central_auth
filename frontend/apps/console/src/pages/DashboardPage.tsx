import { Activity, CheckCircle2, Circle, CircleDot, MonitorSmartphone, ShieldCheck, Users, XCircle } from "lucide-react";
import { useTranslation } from "@ca/i18n";
import { Badge, Card, CardContent, CardDescription, CardHeader, CardTitle, cn, Skeleton } from "@ca/ui";
import { useAdminMeta } from "../lib/meta";

// Phases before this index are complete; this one is up next.
const CURRENT_PHASE = 5;

export function DashboardPage() {
  const { t } = useTranslation();
  const meta = useAdminMeta();

  const kpis = [
    { key: "users", icon: Users },
    { key: "signins", icon: Activity },
    { key: "mfa", icon: ShieldCheck },
    { key: "sessions", icon: MonitorSmartphone },
  ] as const;

  const phases = ["p0", "p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8", "p9"] as const;

  return (
    <div className="grid gap-8 animate-fade-up">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">{t("console.dashboard.title")}</h1>
        <p className="mt-1 text-sm text-muted-foreground">{t("console.dashboard.welcome")}</p>
      </div>

      <section className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {kpis.map(({ key, icon: Icon }) => (
          <Card key={key} className="relative overflow-hidden">
            <div className="pointer-events-none absolute -right-8 -top-8 size-28 rounded-full bg-primary/10 blur-2xl" />
            <CardHeader className="flex-row items-center justify-between pb-2">
              <CardDescription>{t(`console.dashboard.kpi.${key}`)}</CardDescription>
              <span className="grid size-9 place-items-center rounded-lg bg-primary/10 text-primary">
                <Icon className="size-4" />
              </span>
            </CardHeader>
            <CardContent>
              <p className="text-3xl font-semibold tracking-tight text-muted-foreground/50">—</p>
              <p className="mt-1 text-xs text-muted-foreground">{t("console.dashboard.kpi.pending")}</p>
            </CardContent>
          </Card>
        ))}
      </section>

      <section className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)]">
        <Card>
          <CardHeader>
            <CardTitle>{t("console.dashboard.system.title")}</CardTitle>
          </CardHeader>
          <CardContent>
            <dl className="grid gap-3 text-sm">
              <Row label={t("console.dashboard.system.api")}>
                {meta.isPending ? (
                  <Skeleton className="h-5 w-24" />
                ) : meta.isError ? (
                  <Badge tone="danger">
                    <XCircle className="size-3" />
                    {t("console.dashboard.system.unreachable")}
                  </Badge>
                ) : (
                  <Badge tone="success">
                    <CheckCircle2 className="size-3" />
                    {t("console.dashboard.system.healthy")}
                  </Badge>
                )}
              </Row>
              <Row label={t("console.dashboard.system.version")}>
                <code className="font-mono text-xs">{meta.data?.version ?? "—"}</code>
              </Row>
              <Row label={t("console.dashboard.system.environment")}>
                {meta.data ? t(`console.header.environment.${meta.data.environment}`) : "—"}
              </Row>
              <Row label={t("console.dashboard.system.issuer")}>
                <code className="truncate font-mono text-xs">{meta.data?.public_url ?? "—"}</code>
              </Row>
            </dl>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>{t("console.dashboard.roadmap.title")}</CardTitle>
          </CardHeader>
          <CardContent>
            <ol className="grid gap-x-6 gap-y-2.5 sm:grid-cols-2">
              {phases.map((p, i) => {
                const state = i < CURRENT_PHASE ? "done" : i === CURRENT_PHASE ? "current" : "next";
                const Icon = state === "done" ? CheckCircle2 : state === "current" ? CircleDot : Circle;
                return (
                  <li key={p} className="flex items-center gap-3 text-sm">
                    <Icon
                      className={cn(
                        "size-4 shrink-0",
                        state === "done" && "text-success",
                        state === "current" && "text-primary",
                        state === "next" && "text-muted-foreground/50",
                      )}
                    />
                    <span className="w-6 font-mono text-xs text-muted-foreground">{i}</span>
                    <span className={cn("flex-1", state === "next" && "text-muted-foreground")}>
                      {t(`console.dashboard.roadmap.phases.${p}`)}
                    </span>
                    {state === "current" ? <Badge tone="primary">{t("console.dashboard.roadmap.current")}</Badge> : null}
                  </li>
                );
              })}
            </ol>
          </CardContent>
        </Card>
      </section>
    </div>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-4 border-b border-dashed pb-3 last:border-0 last:pb-0">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0 text-right">{children}</dd>
    </div>
  );
}
