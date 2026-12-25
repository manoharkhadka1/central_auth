import { Link } from "@tanstack/react-router";
import { useTranslation } from "@ca/i18n";
import { Button } from "@ca/ui";
import { AuthLayout } from "../components/AuthLayout";

export function NotFoundPage() {
  const { t } = useTranslation();
  return (
    <AuthLayout>
      <div className="glass rounded-2xl p-8 text-center shadow-soft">
        <p className="text-gradient text-6xl font-semibold tracking-tight">404</p>
        <h1 className="mt-4 text-xl font-semibold">{t("common.notFound.title")}</h1>
        <p className="mt-2 text-sm text-muted-foreground">{t("common.notFound.body")}</p>
        <Button asChild className="mt-6">
          <Link to="/login">{t("common.notFound.back")}</Link>
        </Button>
      </div>
    </AuthLayout>
  );
}
