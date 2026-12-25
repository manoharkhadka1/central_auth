import { Link, useSearch } from "@tanstack/react-router";
import { CircleCheck, TriangleAlert } from "lucide-react";
import { useTranslation } from "@ca/i18n";
import { Button } from "@ca/ui";
import { AuthLayout } from "../components/AuthLayout";
import { StatusPanel } from "../components/form";
import { FALLBACK_PRODUCT, useMeta } from "../lib/meta";

const CODES = ["authorize_expired", "authorize_session_mismatch"] as const;
type Code = (typeof CODES)[number];

export function ErrorPanel({ code }: { code: string | undefined }) {
  const { t } = useTranslation();
  const known = (CODES as readonly string[]).includes(code ?? "") ? (code as Code) : null;
  return (
    <AuthLayout>
      <StatusPanel icon={<TriangleAlert />} tone="danger" title={t("portal.error.title")}>
        <p>{known ? t(`portal.error.${known}`) : t("portal.error.generic")}</p>
        <Button asChild variant="outline" className="mt-6 w-full">
          <Link to="/account">{t("portal.error.home")}</Link>
        </Button>
      </StatusPanel>
    </AuthLayout>
  );
}

/** /error?code=… — where the OIDC flow sends unrecoverable problems. */
export function ErrorPage() {
  const { code } = useSearch({ strict: false }) as { code?: string };
  return <ErrorPanel code={code} />;
}

/** The provider's default post-logout landing page. */
export function LoggedOutPage() {
  const { t } = useTranslation();
  const meta = useMeta();
  const product = meta.data?.product_name ?? FALLBACK_PRODUCT;
  return (
    <AuthLayout>
      <StatusPanel icon={<CircleCheck />} tone="success" title={t("portal.loggedOut.title")}>
        <p>{t("portal.loggedOut.body", { product })}</p>
        <Button asChild size="lg" className="mt-6 w-full">
          <Link to="/login">{t("portal.loggedOut.signIn")}</Link>
        </Button>
      </StatusPanel>
    </AuthLayout>
  );
}
