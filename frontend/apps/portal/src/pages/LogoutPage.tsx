import { useNavigate, useSearch } from "@tanstack/react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { LogOut } from "lucide-react";
import { data, publicApi } from "@ca/api";
import { useTranslation } from "@ca/i18n";
import { hardNavigate } from "../lib/nav";
import { Button, Spinner } from "@ca/ui";
import { AuthLayout } from "../components/AuthLayout";
import { StatusPanel } from "../components/form";
import { FALLBACK_PRODUCT, useMeta } from "../lib/meta";
import { safeRequestId } from "../lib/oidc";
import { SESSION_KEY } from "../lib/session";
import { ErrorPanel } from "./ErrorPage";

/**
 * Confirmation for application-initiated logout without a valid
 * id_token_hint. The POST is same-origin only, so a link on another site can
 * bring the user here but cannot sign them out.
 */
export function LogoutPage() {
  const { t } = useTranslation();
  const meta = useMeta();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { request } = useSearch({ strict: false }) as { request?: string };
  const id = safeRequestId(request);
  const product = meta.data?.product_name ?? FALLBACK_PRODUCT;

  const info = useQuery({
    queryKey: ["logout-request", id],
    queryFn: async () => data(await publicApi.GET("/auth/logout-requests/{id}", { params: { path: { id: id ?? "" } } })),
    enabled: !!id,
    retry: false,
  });

  const confirm = useMutation({
    mutationFn: async () => (await publicApi.POST("/auth/logout-requests/{id}", { params: { path: { id: id ?? "" } } })).data,
    onSuccess: (res) => {
      qc.setQueryData(SESSION_KEY, null);
      if (res) hardNavigate(res.redirect_to);
    },
  });

  if (!id || info.isError) return <ErrorPanel code="authorize_expired" />;
  if (info.isPending) {
    return (
      <AuthLayout>
        <StatusPanel icon={<Spinner />} title={t("common.loading")}>
          <span />
        </StatusPanel>
      </AuthLayout>
    );
  }

  const app = info.data?.client?.name;
  return (
    <AuthLayout>
      <StatusPanel icon={<LogOut />} title={t("portal.logout.title")}>
        <p>{app ? t("portal.logout.bodyApp", { app, product }) : t("portal.logout.body", { product })}</p>
        <div className="mt-6 grid gap-2">
          <Button size="lg" onClick={() => confirm.mutate()} loading={confirm.isPending}>
            {t("portal.logout.confirm")}
          </Button>
          <Button variant="ghost" onClick={() => void navigate({ to: "/account" })}>
            {t("portal.logout.cancel")}
          </Button>
        </div>
      </StatusPanel>
    </AuthLayout>
  );
}
