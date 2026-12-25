import { Link } from "@tanstack/react-router";
import { useTranslation } from "@ca/i18n";
import { Button } from "@ca/ui";

export function NotFoundPage() {
  const { t } = useTranslation();
  return (
    <div className="grid place-items-center py-24 text-center animate-fade-up">
      <p className="text-gradient text-7xl font-semibold tracking-tight">404</p>
      <h1 className="mt-4 text-xl font-semibold">{t("common.notFound.title")}</h1>
      <p className="mt-2 text-sm text-muted-foreground">{t("common.notFound.body")}</p>
      <Button asChild className="mt-6">
        <Link to="/">{t("common.notFound.back")}</Link>
      </Button>
    </div>
  );
}
