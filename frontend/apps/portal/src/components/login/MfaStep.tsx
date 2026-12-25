import { useState, type FormEvent } from "react";
import { useMutation } from "@tanstack/react-query";
import { ArrowRight, Fingerprint, KeyRound, LifeBuoy, Lock, Mail, ShieldCheck, Smartphone, type LucideIcon } from "lucide-react";
import { data, publicApi, type LoginFlow, type LoginResult, type MFAMethod } from "@ca/api";
import { useTranslation } from "@ca/i18n";
import { Button, Input } from "@ca/ui";
import { Field, PasswordInput } from "../form";
import { errorMessage, isCode } from "../../lib/errors";
import { getPasskey, isCancelled } from "../../lib/webauthn";
import { CodeInput } from "./shared";
import { useCooldown } from "../../lib/cooldown";

const ICONS: Record<MFAMethod, LucideIcon> = {
  passkey: Fingerprint,
  totp: Smartphone,
  email: Mail,
  recovery: LifeBuoy,
  password: Lock,
};

/**
 * The second step. The server lists the methods this account can use (in
 * order of preference); the first is shown, the others are one click away.
 */
export function MfaStep({
  flow,
  appName,
  onResult,
  onRestart,
  onError,
}: {
  flow: LoginFlow;
  appName: string | undefined;
  onResult: (r: LoginResult) => void;
  onRestart: () => void;
  onError: (message: string | undefined) => void;
}) {
  const { t } = useTranslation();
  const methods = flow.methods ?? [];
  const [method, setMethod] = useState<MFAMethod | undefined>(methods[0]);
  const [choosing, setChoosing] = useState(false);
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const [remember, setRemember] = useState(false);
  const [sentAt, setSentAt] = useState(flow.code_sent_at);
  const cooldown = useCooldown(sentAt);

  function fail(e: unknown) {
    setCode("");
    setPassword("");
    if (isCode(e, "flow_expired") || isCode(e, "flow_step_mismatch")) {
      onRestart();
    }
    onError(isCancelled(e) ? undefined : errorMessage(t, e));
  }

  const submit = useMutation({
    mutationFn: async () => {
      const body =
        method === "password"
          ? { method, password, remember_device: remember }
          : { method: method as "totp" | "email" | "recovery", code, remember_device: remember };
      return data(await publicApi.POST("/auth/login/mfa", { body }));
    },
    onSuccess: onResult,
    onError: fail,
  });

  const passkey = useMutation({
    mutationFn: async () => {
      const opts = data(await publicApi.POST("/auth/login/mfa/passkey/options"));
      const credential = await getPasskey(opts);
      return data(await publicApi.POST("/auth/login/mfa/passkey", { body: { credential, remember_device: remember } }));
    },
    onSuccess: onResult,
    onError: fail,
  });

  const send = useMutation({
    mutationFn: async () => data(await publicApi.POST("/auth/login/code/send")),
    onSuccess: (f) => {
      setSentAt(f.code_sent_at);
      onError(undefined);
    },
    onError: fail,
  });

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    onError(undefined);
    submit.mutate();
  }

  function choose(m: MFAMethod) {
    setMethod(m);
    setChoosing(false);
    setCode("");
    onError(undefined);
  }

  const stepUp = flow.step_up ? (appName ? t("portal.login.mfa.stepUpApp", { app: appName }) : t("portal.login.mfa.stepUp")) : null;
  const others = methods.filter((m) => m !== method);

  const rememberBox = (
    <label className="flex items-center gap-2.5 text-sm text-muted-foreground">
      <input type="checkbox" className="size-4 accent-[var(--color-primary)]" checked={remember} onChange={(e) => setRemember(e.target.checked)} />
      {t("portal.login.mfa.remember")}
    </label>
  );

  return (
    <div className="grid gap-5 animate-fade-in">
      <div className="flex items-start gap-3 rounded-xl border bg-muted/40 p-3.5">
        <span className="grid size-9 shrink-0 place-items-center rounded-lg bg-primary/12 text-primary">
          <ShieldCheck className="size-4.5" />
        </span>
        <div className="min-w-0 text-sm">
          <p className="font-medium">{stepUp ?? t("portal.login.mfa.subtitle")}</p>
          {flow.email ? <p className="truncate text-muted-foreground">{flow.email}</p> : null}
        </div>
      </div>

      {choosing || !method ? (
        <ul className="grid gap-2" aria-label={t("portal.login.mfa.other")}>
          {methods.map((m) => {
            const Icon = ICONS[m];
            return (
              <li key={m}>
                <button
                  type="button"
                  onClick={() => choose(m)}
                  className="flex w-full items-center gap-3 rounded-xl border p-3 text-left text-sm font-medium transition-colors hover:bg-muted"
                >
                  <Icon className="size-4 text-primary" />
                  {t(`portal.login.mfa.names.${m}`)}
                </button>
              </li>
            );
          })}
        </ul>
      ) : method === "passkey" ? (
        <div className="grid gap-4">
          <p className="text-sm text-muted-foreground">{t("portal.login.mfa.passkey.body")}</p>
          {rememberBox}
          <Button size="lg" className="w-full" loading={passkey.isPending} onClick={() => passkey.mutate()}>
            <Fingerprint />
            {t("portal.login.mfa.passkey.action")}
          </Button>
        </div>
      ) : method === "email" && !sentAt ? (
        <div className="grid gap-4">
          <p className="text-sm text-muted-foreground">{t("portal.login.mfa.email.body", { email: flow.email ?? "" })}</p>
          <Button size="lg" className="w-full" loading={send.isPending} onClick={() => send.mutate()}>
            <Mail />
            {t("portal.login.mfa.email.send")}
          </Button>
        </div>
      ) : (
        <form onSubmit={onSubmit} className="grid gap-4" noValidate>
          <p className="text-sm text-muted-foreground">
            {method === "email"
              ? t("portal.login.mfa.email.sent", { email: flow.email ?? "" })
              : t(`portal.login.mfa.${method}.body`)}
          </p>
          {method === "password" ? (
            <Field label={t("portal.login.password")}>
              {({ id }) => (
                <PasswordInput id={id} name="password" autoComplete="current-password" autoFocus value={password} onChange={(e) => setPassword(e.target.value)} maxLength={512} />
              )}
            </Field>
          ) : method === "recovery" ? (
            <Field label={t("portal.login.mfa.names.recovery")}>
              {({ id }) => (
                <Input
                  id={id}
                  autoFocus
                  autoComplete="off"
                  autoCapitalize="characters"
                  spellCheck={false}
                  maxLength={32}
                  leading={<KeyRound />}
                  className="font-mono uppercase tracking-wider"
                  value={code}
                  onChange={(e) => setCode(e.target.value)}
                />
              )}
            </Field>
          ) : (
            <Field label={t("portal.login.code")}>
              {({ id }) => <CodeInput id={id} autoFocus value={code} onChange={(e) => setCode(e.target.value)} />}
            </Field>
          )}
          {rememberBox}
          <Button type="submit" size="lg" className="w-full" loading={submit.isPending} disabled={method === "password" ? !password : !code.trim()}>
            {t("portal.login.verify")}
            <ArrowRight />
          </Button>
          {method === "email" ? (
            <button
              type="button"
              className="justify-self-center text-sm font-medium text-primary hover:underline disabled:text-muted-foreground disabled:no-underline"
              disabled={cooldown > 0 || send.isPending}
              onClick={() => send.mutate()}
            >
              {cooldown > 0 ? t("portal.login.resendIn", { s: cooldown }) : t("portal.login.resend")}
            </button>
          ) : null}
        </form>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2 border-t pt-4 text-sm">
        {others.length > 0 && !choosing && method ? (
          <button type="button" className="font-medium text-primary hover:underline" onClick={() => setChoosing(true)}>
            {t("portal.login.mfa.other")}
          </button>
        ) : (
          <span />
        )}
        <button type="button" className="text-muted-foreground hover:text-foreground hover:underline" onClick={onRestart}>
          {t("portal.login.mfa.cancel")}
        </button>
      </div>
    </div>
  );
}
