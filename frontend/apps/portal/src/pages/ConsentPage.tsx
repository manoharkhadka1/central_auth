import { useEffect } from "react";
import { useNavigate, useSearch } from "@tanstack/react-router";
import { useMutation } from "@tanstack/react-query";
import { AlertCircle, ArrowLeftRight, Mail, RefreshCw, ShieldCheck, UserRound } from "lucide-react";
import { publicApi } from "@ca/api";
import { useTranslation } from "@ca/i18n";
import { hardNavigate } from "../lib/nav";
import { Alert, Button, LogoMark, Skeleton } from "@ca/ui";
import { AppBadge } from "../components/AppBadge";
import { AuthLayout } from "../components/AuthLayout";
import { errorMessage } from "../lib/errors";
import { useAuthorizeRequest } from "../lib/oidc";
import { useSession, useSignOut } from "../lib/session";
import { ErrorPanel } from "./ErrorPage";

const SCOPE_ICONS: Record<string, typeof ShieldCheck> = {
  openid: ShieldCheck,
  profile: UserRound,
  email: Mail,
  offline_access: RefreshCw,
};
const KNOWN_SCOPES = ["openid", "profile", "email", "offline_access"] as const;
type KnownScope = (typeof KNOWN_SCOPES)[number];
const isKnownScope = (s: string): s is KnownScope => (KNOWN_SCOPES as readonly string[]).includes(s);

export function ConsentPage() {
  const { t } = useTranslation();
  const { auth_request: id } = useSearch({ strict: false }) as { auth_request?: string };
  const info = useAuthorizeRequest(id);
  const session = useSession();
  const signOut = useSignOut();
  const navigate = useNavigate();

  // Consent belongs to a signed-in user; without a session, sign in first.
  useEffect(() => {
    if (id && session.data === null) void navigate({ to: "/login", search: { auth_request: id } });
  }, [id, session.data, navigate]);

  const decide = useMutation({
    mutationFn: async (approve: boolean) =>
      (await publicApi.POST("/auth/authorize/{id}/consent", { params: { path: { id: id ?? "" } }, body: { approve } })).data,
    onSuccess: (res) => {
      if (res) hardNavigate(res.redirect_to);
    },
  });

  async function switchAccount() {
    await signOut();
    void navigate({ to: "/login", search: { auth_request: id } });
  }

  if (!id || info.isError) {
    return <ErrorPanel code="authorize_expired" />;
  }

  const app = info.data?.client.name ?? "";
  return (
    <AuthLayout>
      <div className="glass rounded-2xl p-7 shadow-soft sm:p-8">
        {!info.data || !session.data ? (
          <div className="grid gap-4">
            <Skeleton className="h-12 w-32" />
            <Skeleton className="h-6 w-full" />
            <Skeleton className="h-32 w-full" />
          </div>
        ) : (
          <div className="animate-fade-in">
            <div className="mb-6 flex items-center gap-3">
              <AppBadge client={info.data.client} />
              <ArrowLeftRight className="size-4 text-muted-foreground" />
              <LogoMark className="size-12" />
            </div>
            <h1 className="text-xl font-semibold leading-snug tracking-tight [word-break:auto-phrase]">{t("portal.consent.title", { app })}</h1>

            <div className="mt-4 flex items-center justify-between gap-3 rounded-lg border bg-muted/40 px-3 py-2.5 text-sm">
              <span className="min-w-0">
                <span className="block text-xs text-muted-foreground">{t("portal.consent.signedInAs")}</span>
                <span className="block truncate font-medium">{session.data.user.email}</span>
              </span>
              <button type="button" onClick={switchAccount} className="shrink-0 text-xs font-medium text-primary hover:underline">
                {t("portal.consent.switch")}
              </button>
            </div>

            <p className="mt-6 text-sm font-medium [word-break:auto-phrase]">{t("portal.consent.intro", { app })}</p>
            <ul className="mt-3 grid gap-2">
              {info.data.scopes.filter(isKnownScope).map((s) => {
                const Icon = SCOPE_ICONS[s] ?? ShieldCheck;
                return (
                  <li key={s} className="flex items-center gap-3 rounded-lg border px-3 py-2.5 text-sm">
                    <span className="grid size-8 place-items-center rounded-md bg-primary/10 text-primary">
                      <Icon className="size-4" />
                    </span>
                    {t(`portal.consent.scopes.${s}`)}
                  </li>
                );
              })}
            </ul>

            <p className="mt-5 text-xs leading-relaxed text-muted-foreground">{t("portal.consent.trust", { app })}</p>

            {decide.error ? (
              <Alert tone="danger" className="mt-4">
                <AlertCircle />
                <span>{errorMessage(t, decide.error)}</span>
              </Alert>
            ) : null}

            <div className="mt-6 grid grid-cols-2 gap-3">
              <Button variant="outline" size="lg" onClick={() => decide.mutate(false)} disabled={decide.isPending}>
                {t("portal.consent.deny")}
              </Button>
              <Button size="lg" onClick={() => decide.mutate(true)} loading={decide.isPending && decide.variables === true}>
                {t("portal.consent.allow")}
              </Button>
            </div>
          </div>
        )}
      </div>
    </AuthLayout>
  );
}
