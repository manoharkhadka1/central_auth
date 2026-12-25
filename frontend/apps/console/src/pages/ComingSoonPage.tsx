import { useTranslation } from "@ca/i18n";
import { Badge, Card } from "@ca/ui";
import type { NavItem } from "../nav";

export function ComingSoonPage({ item }: { item: NavItem }) {
  const { t } = useTranslation();
  const page = t(`console.nav.${item.key}`);
  return (
    <div className="grid gap-6 animate-fade-up">
      <h1 className="text-2xl font-semibold tracking-tight">{page}</h1>
      <Card className="relative grid place-items-center overflow-hidden px-6 py-20 text-center">
        <div className="pointer-events-none absolute left-1/2 top-0 size-72 -translate-x-1/2 -translate-y-1/2 rounded-full bg-primary/15 blur-3xl" />
        <span className="relative grid size-14 place-items-center rounded-2xl bg-primary/10 text-primary ring-1 ring-primary/20">
          <item.icon className="size-6" />
        </span>
        <Badge tone="primary" className="relative mt-5">
          {t("common.phase", { n: item.phase })}
        </Badge>
        <h2 className="relative mt-3 text-lg font-semibold">{t("console.empty.title", { page })}</h2>
        <p className="relative mt-2 max-w-md text-sm text-muted-foreground">{t("console.empty.body", { n: item.phase })}</p>
      </Card>
    </div>
  );
}
