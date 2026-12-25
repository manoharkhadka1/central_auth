import { useState, type ReactNode } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useSearch } from "@tanstack/react-router";
import { AlertCircle, CheckCircle2, Fingerprint, LifeBuoy, Link2, Mail, MonitorSmartphone, Pencil, Plus, ShieldAlert, ShieldCheck, Smartphone, Trash2, type LucideIcon } from "lucide-react";
import { data, publicApi, type Passkey, type SecurityOverview, type SocialProvider } from "@ca/api";
import { useLocale, useTranslation } from "@ca/i18n";
import { Alert, Badge, Button, Card, CardContent, Dialog, DialogContent, DialogTitle, Input, Skeleton, cn } from "@ca/ui";
import { codeMessage, errorMessage } from "../../lib/errors";
import { hardNavigate } from "../../lib/nav";
import { PROVIDER_NAMES } from "../../lib/social";
import { ProviderIcon } from "../social";
import { createPasskey, isCancelled, webAuthnSupported } from "../../lib/webauthn";
import { ConfirmDialog, RecoveryCodesDialog, ReauthProvider, TotpSetupDialog } from "./dialogs";
import { SECURITY_KEY, useSecurity, useSensitive } from "../../lib/security";

/** Passkeys, second factors, recovery codes and remembered browsers. */
export function SecuritySection({ product }: { product: string }) {
  const security = useSecurity();
  return (
    <ReauthProvider overview={security.data}>
      <SecurityBody product={product} overview={security.data} />
    </ReauthProvider>
  );
}

type Modal =
  | { kind: "codes"; codes: string[] }
  | { kind: "totp"; secret: string; uri: string }
  | { kind: "confirm"; title: string; body: ReactNode; action: string; run: () => Promise<unknown> }
  | { kind: "rename"; passkey: Passkey }
  | null;

function SecurityBody({ product, overview: o }: { product: string; overview: SecurityOverview | undefined }) {
  const { t } = useTranslation();
  const locale = useLocale();
  const qc = useQueryClient();
  const sensitive = useSensitive();
  const [modal, setModal] = useState<Modal>(null);
  // The result of connecting a provider arrives in the URL.
  const search = useSearch({ strict: false }) as { connected?: SocialProvider; social_error?: string };
  const [error, setError] = useState<string | undefined>(() => (search.social_error ? codeMessage(t, search.social_error) : undefined));
  const notice = search.connected && !error ? t("portal.security.identities.added", { provider: PROVIDER_NAMES[search.connected] }) : undefined;
  const fmt = (iso: string) => new Intl.DateTimeFormat(locale === "ja" ? "ja-JP" : "en-GB", { dateStyle: "medium" }).format(new Date(iso));

  const refresh = () => qc.invalidateQueries({ queryKey: SECURITY_KEY });
  const showCodes = (codes: string[] | undefined) => setModal(codes?.length ? { kind: "codes", codes } : null);
  const onError = (e: unknown) => setError(isCancelled(e) ? undefined : errorMessage(t, e));

  const addPasskey = useMutation({
    mutationFn: async () => {
      const opts = await sensitive(async () => data(await publicApi.POST("/account/passkeys/options")));
      const credential = await createPasskey(opts);
      return data(await publicApi.POST("/account/passkeys", { body: { credential } }));
    },
    onSuccess: (r) => {
      setError(undefined);
      showCodes(r.recovery_codes);
      void refresh();
    },
    onError,
  });

  const beginTotp = useMutation({
    mutationFn: () => sensitive(async () => data(await publicApi.POST("/account/totp"))),
    onSuccess: (r) => {
      setError(undefined);
      setModal({ kind: "totp", secret: r.secret, uri: r.uri });
    },
    onError,
  });

  const emailMfa = useMutation({
    mutationFn: (enabled: boolean) => sensitive(async () => data(await publicApi.PUT("/account/email-mfa", { body: { enabled } }))),
    onSuccess: (r) => {
      setError(undefined);
      showCodes(r.recovery_codes);
      void refresh();
    },
    onError,
  });

  const connect = useMutation({
    mutationFn: (provider: SocialProvider) => sensitive(async () => data(await publicApi.POST("/account/identities/{provider}", { params: { path: { provider } } }))),
    onSuccess: (r) => hardNavigate(r.redirect_to),
    onError,
  });

  const forget = useMutation({
    mutationFn: async () => publicApi.DELETE("/account/trusted-devices"),
    onSuccess: () => void refresh(),
    onError,
  });

  function confirm(title: string, body: ReactNode, action: string, run: () => Promise<unknown>) {
    setError(undefined);
    setModal({
      kind: "confirm",
      title,
      body,
      action,
      run: async () => {
        await sensitive(run);
        await refresh();
      },
    });
  }

  if (!o) {
    return (
      <Card className="animate-fade-up">
        <CardContent className="grid gap-3 p-6">
          <Skeleton className="h-16 w-full" />
          <Skeleton className="h-40 w-full" />
        </CardContent>
      </Card>
    );
  }

  const canPasskey = webAuthnSupported();

  return (
    <Card className="overflow-hidden animate-fade-up" aria-labelledby="security-title">
      <div
        className={cn(
          "flex items-start gap-4 border-b p-6",
          o.mfa_enabled ? "bg-success/8" : "bg-warning/8",
        )}
      >
        <span className={cn("grid size-11 shrink-0 place-items-center rounded-xl", o.mfa_enabled ? "bg-success/15 text-success" : "bg-warning/15 text-warning")}>
          {o.mfa_enabled ? <ShieldCheck className="size-5" /> : <ShieldAlert className="size-5" />}
        </span>
        <div className="min-w-0">
          <h2 id="security-title" className="font-semibold tracking-tight">
            {o.mfa_enabled ? t("portal.security.on") : t("portal.security.off")}
          </h2>
          <p className="mt-1 text-sm text-muted-foreground">{o.mfa_enabled ? t("portal.security.onBody") : t("portal.security.offBody")}</p>
        </div>
      </div>

      <CardContent className="grid gap-0 p-0">
        {error ? (
          <Alert tone="danger" className="m-6 mb-0">
            <AlertCircle />
            <span>{error}</span>
          </Alert>
        ) : notice ? (
          <Alert tone="success" className="m-6 mb-0">
            <CheckCircle2 />
            <span>{notice}</span>
          </Alert>
        ) : null}

        {/* Passkeys */}
        <Row
          icon={Fingerprint}
          title={t("portal.security.passkeys.title")}
          body={canPasskey ? t("portal.security.passkeys.body") : t("portal.security.passkeys.unsupported")}
          action={
            <Button size="sm" variant="outline" disabled={!canPasskey} loading={addPasskey.isPending} onClick={() => addPasskey.mutate()}>
              <Plus />
              {t("portal.security.passkeys.add")}
            </Button>
          }
        >
          {o.passkeys.length ? (
            <ul className="mt-3 grid gap-2" aria-label={t("portal.security.passkeys.title")}>
              {o.passkeys.map((k) => (
                <li key={k.id} className="flex flex-wrap items-center gap-3 rounded-xl border bg-card/60 p-3 text-sm">
                  <div className="min-w-0 flex-1">
                    <p className="flex flex-wrap items-center gap-2 font-medium">
                      <span className="truncate">{k.name}</span>
                      <Badge tone={k.synced ? "success" : "neutral"}>{k.synced ? t("portal.security.passkeys.synced") : t("portal.security.passkeys.deviceBound")}</Badge>
                    </p>
                    <p className="text-xs text-muted-foreground">
                      {t("portal.security.passkeys.added", { date: fmt(k.created_at) })} ·{" "}
                      {k.last_used_at ? t("portal.security.passkeys.lastUsed", { date: fmt(k.last_used_at) }) : t("portal.security.passkeys.neverUsed")}
                    </p>
                  </div>
                  <div className="flex gap-1">
                    <Button size="sm" variant="ghost" aria-label={`${t("portal.security.passkeys.rename")}: ${k.name}`} onClick={() => setModal({ kind: "rename", passkey: k })}>
                      <Pencil />
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      aria-label={`${t("portal.security.remove")}: ${k.name}`}
                      onClick={() =>
                        confirm(t("portal.security.passkeys.removeTitle"), t("portal.security.passkeys.removeBody", { name: k.name }), t("portal.security.remove"), () =>
                          publicApi.DELETE("/account/passkeys/{passkeyId}", { params: { path: { passkeyId: k.id } } }),
                        )
                      }
                    >
                      <Trash2 />
                    </Button>
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-2 text-xs text-muted-foreground">{t("portal.security.passkeys.empty")}</p>
          )}
        </Row>

        {/* Connected accounts */}
        {o.providers.length || o.identities.length ? (
          <Row icon={Link2} title={t("portal.security.identities.title")} body={t("portal.security.identities.body")}>
            <ul className="mt-3 grid gap-2" aria-label={t("portal.security.identities.title")}>
              {(["google", "microsoft", "line"] as const)
                .filter((p) => o.providers.includes(p) || o.identities.some((i) => i.provider === p))
                .map((p) => {
                  const ident = o.identities.find((i) => i.provider === p);
                  return (
                    <li key={p} className="flex flex-wrap items-center gap-3 rounded-xl border bg-card/60 p-3 text-sm">
                      <ProviderIcon provider={p} />
                      <div className="min-w-0 flex-1">
                        <p className="font-medium">{PROVIDER_NAMES[p]}</p>
                        {ident ? (
                          <p className="truncate text-xs text-muted-foreground">
                            {[ident.name, ident.email].filter(Boolean).join(" · ")}
                            {ident.name || ident.email ? " · " : ""}
                            {t("portal.security.identities.connected", { date: fmt(ident.created_at) })}
                          </p>
                        ) : null}
                      </div>
                      {ident ? (
                        <Button
                          size="sm"
                          variant="ghost"
                          aria-label={`${t("portal.security.identities.disconnect")}: ${PROVIDER_NAMES[p]}`}
                          onClick={() =>
                            confirm(
                              t("portal.security.identities.disconnectTitle", { provider: PROVIDER_NAMES[p] }),
                              t("portal.security.identities.disconnectBody", { provider: PROVIDER_NAMES[p] }),
                              t("portal.security.identities.disconnect"),
                              () => publicApi.DELETE("/account/identities/id/{identityId}", { params: { path: { identityId: ident.id } } }),
                            )
                          }
                        >
                          {t("portal.security.identities.disconnect")}
                        </Button>
                      ) : (
                        <Button
                          size="sm"
                          variant="outline"
                          aria-label={`${t("portal.security.identities.connect")}: ${PROVIDER_NAMES[p]}`}
                          loading={connect.isPending && connect.variables === p}
                          onClick={() => connect.mutate(p)}
                        >
                          {t("portal.security.identities.connect")}
                        </Button>
                      )}
                    </li>
                  );
                })}
            </ul>
          </Row>
        ) : null}

        {/* Authenticator app */}
        <Row
          icon={Smartphone}
          title={t("portal.security.totp.title")}
          body={t("portal.security.totp.body")}
          status={o.totp.enabled ? t("portal.security.totp.since", { date: fmt(o.totp.since!) }) : undefined}
          action={
            o.totp.enabled ? (
              <Button
                size="sm"
                variant="ghost"
                onClick={() =>
                  confirm(t("portal.security.totp.removeTitle"), t("portal.security.totp.removeBody"), t("portal.security.remove"), () => publicApi.DELETE("/account/totp"))
                }
              >
                {t("portal.security.remove")}
              </Button>
            ) : (
              <Button size="sm" variant="outline" loading={beginTotp.isPending} onClick={() => beginTotp.mutate()}>
                {t("portal.security.totp.setup")}
              </Button>
            )
          }
        />

        {/* Email codes */}
        <Row
          icon={Mail}
          title={t("portal.security.email.title")}
          body={t("portal.security.email.body")}
          status={o.email_mfa ? t("portal.security.status.on") : undefined}
          action={
            <Button size="sm" variant={o.email_mfa ? "ghost" : "outline"} loading={emailMfa.isPending} onClick={() => emailMfa.mutate(!o.email_mfa)}>
              {o.email_mfa ? t("portal.security.email.disable") : t("portal.security.email.enable")}
            </Button>
          }
        />

        {/* Recovery codes */}
        <Row
          icon={LifeBuoy}
          title={t("portal.security.recovery.title")}
          body={o.mfa_enabled ? t("portal.security.recovery.body") : t("portal.security.recovery.unavailable")}
          status={o.mfa_enabled ? t("portal.security.recovery.remaining", { count: o.recovery_codes_remaining }) : undefined}
          statusTone={o.recovery_codes_remaining <= 3 ? "warning" : "success"}
          warn={o.mfa_enabled && o.recovery_codes_remaining <= 3 ? t("portal.security.recovery.low") : undefined}
          action={
            o.mfa_enabled ? (
              <Button
                size="sm"
                variant="outline"
                onClick={() =>
                  confirm(t("portal.security.recovery.regenerateTitle"), t("portal.security.recovery.regenerateBody"), t("portal.security.recovery.regenerate"), async () => {
                    const r = data(await publicApi.POST("/account/recovery-codes"));
                    // Shown after the confirmation dialog closes.
                    window.setTimeout(() => showCodes(r.recovery_codes), 0);
                  })
                }
              >
                {t("portal.security.recovery.regenerate")}
              </Button>
            ) : null
          }
        />

        {/* Remembered browsers */}
        <Row
          icon={MonitorSmartphone}
          title={t("portal.security.devices.title")}
          body={t("portal.security.devices.body")}
          status={o.trusted_devices ? t("portal.security.devices.count", { count: o.trusted_devices }) : t("portal.security.devices.none")}
          statusTone="neutral"
          action={
            o.trusted_devices ? (
              <Button size="sm" variant="ghost" loading={forget.isPending} onClick={() => forget.mutate()}>
                {t("portal.security.devices.forget")}
              </Button>
            ) : null
          }
        />
      </CardContent>

      {modal?.kind === "codes" ? <RecoveryCodesDialog codes={modal.codes} product={product} onClose={() => setModal(null)} /> : null}
      {modal?.kind === "totp" ? (
        <TotpSetupDialog
          secret={modal.secret}
          uri={modal.uri}
          onClose={() => setModal(null)}
          onEnabled={(codes) => {
            void refresh();
            showCodes(codes);
          }}
        />
      ) : null}
      {modal?.kind === "confirm" ? (
        <ConfirmDialog
          title={modal.title}
          body={modal.body}
          action={modal.action}
          danger={modal.action === t("portal.security.remove") || modal.action === t("portal.security.identities.disconnect")}
          onConfirm={modal.run}
          onClose={() => setModal(null)}
        />
      ) : null}
      {modal?.kind === "rename" ? <RenameDialog passkey={modal.passkey} onClose={() => setModal(null)} onSaved={() => void refresh()} /> : null}
    </Card>
  );
}

function Row({
  icon: Icon,
  title,
  body,
  status,
  statusTone = "success",
  warn,
  action,
  children,
}: {
  icon: LucideIcon;
  title: string;
  body: string;
  status?: string | undefined;
  statusTone?: "success" | "neutral" | "warning";
  warn?: string | undefined;
  action?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <section className="border-b px-6 py-5 last:border-0" aria-label={title}>
      <div className="flex flex-wrap items-start gap-4">
        <span className="grid size-9 shrink-0 place-items-center rounded-lg bg-primary/10 text-primary">
          <Icon className="size-4" />
        </span>
        <div className="min-w-0 flex-1">
          <h3 className="flex flex-wrap items-center gap-2 text-sm font-semibold">
            {title}
            {status ? <Badge tone={statusTone}>{status}</Badge> : null}
          </h3>
          <p className="mt-0.5 text-sm text-muted-foreground">{body}</p>
          {warn ? <p className="mt-1 text-xs font-medium text-warning">{warn}</p> : null}
        </div>
        {action ? <div className="shrink-0">{action}</div> : null}
      </div>
      {children ? <div className="pl-13">{children}</div> : null}
    </section>
  );
}

function RenameDialog({ passkey, onClose, onSaved }: { passkey: Passkey; onClose: () => void; onSaved: () => void }) {
  const { t } = useTranslation();
  const [name, setName] = useState(passkey.name);
  const [error, setError] = useState<string>();
  const save = useMutation({
    mutationFn: async () => publicApi.PATCH("/account/passkeys/{passkeyId}", { params: { path: { passkeyId: passkey.id } }, body: { name: name.trim() } }),
    onSuccess: () => {
      onSaved();
      onClose();
    },
    onError: (e) => setError(errorMessage(t, e)),
  });
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent>
        <form
          className="grid gap-5 p-6"
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate();
          }}
        >
          <DialogTitle>{t("portal.security.passkeys.renameTitle")}</DialogTitle>
          {error ? (
            <Alert tone="danger">
              <AlertCircle />
              <span>{error}</span>
            </Alert>
          ) : null}
          <label className="grid gap-2 text-sm font-medium">
            {t("portal.security.passkeys.name")}
            <Input autoFocus maxLength={64} value={name} onChange={(e) => setName(e.target.value)} />
          </label>
          <div className="flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={onClose}>
              {t("portal.security.cancel")}
            </Button>
            <Button type="submit" loading={save.isPending} disabled={!name.trim()}>
              {t("portal.security.save")}
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}
