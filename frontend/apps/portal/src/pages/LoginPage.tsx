import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { AlertCircle, ArrowLeft, ArrowRight, Fingerprint, Link2, Mail, MailCheck, UserPlus } from "lucide-react";
import { z } from "zod";
import { data, publicApi, type LoginFlow, type LoginResult } from "@ca/api";
import { useTranslation } from "@ca/i18n";
import { hardNavigate } from "../lib/nav";
import { Alert, Button, Divider, Input } from "@ca/ui";
import { AppBadge } from "../components/AppBadge";
import { AuthLayout } from "../components/AuthLayout";
import { AuthCard, Field, PasswordInput } from "../components/form";
import { MfaStep } from "../components/login/MfaStep";
import { ProviderIcon, SocialButtons } from "../components/social";
import { PROVIDER_NAMES } from "../lib/social";
import { CodeInput, IdentityRow } from "../components/login/shared";
import { useCooldown } from "../lib/cooldown";
import { codeMessage, errorMessage, isCode } from "../lib/errors";
import { useMeta } from "../lib/meta";
import { continueURL, safeRequestId, useAuthorizeRequest } from "../lib/oidc";
import { autofillSupported, cancelPasskey, getPasskey, isCancelled, webAuthnSupported } from "../lib/webauthn";
import { ErrorPanel } from "./ErrorPage";
import { SESSION_KEY, useSession } from "../lib/session";

const emailSchema = z.email().max(254);

/**
 * Identifier-first sign-in, driven by the server-side flow:
 *   identify (email) → password | emailed code → [second step] → session
 * or a passkey from the first screen (username-less, also via autofill).
 * The server binds the flow to this browser with a cookie and decides every
 * transition; the page renders the step the server is at, so it resumes
 * after a reload.
 */
export function LoginPage() {
  const { t } = useTranslation();
  const meta = useMeta();
  const session = useSession();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const search = useSearch({ strict: false }) as { return_to?: string; auth_request?: string; social_error?: string };
  const features = meta.data?.features;
  // Signing in for an application (OIDC): continue at the provider's decision
  // point afterwards, which issues the code or asks for consent.
  const authRequest = safeRequestId(search.auth_request);
  const authInfo = useAuthorizeRequest(authRequest);
  const returnTo = authRequest ? continueURL(authRequest) : search.return_to;
  const appName = authInfo.data?.client.name;

  const [flow, setFlow] = useState<LoginFlow | null>(null);
  const step = flow?.step ?? "identify";
  const [resumed, setResumed] = useState(false);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [emailError, setEmailError] = useState<string>();
  // An error from a provider round trip arrives in the URL.
  const [formError, setFormError] = useState<string | undefined>(() => (search.social_error ? codeMessage(t, search.social_error) : undefined));
  const [notice, setNotice] = useState<string>();
  const [unverified, setUnverified] = useState(false);
  const passwordRef = useRef<HTMLInputElement>(null);
  const passkeys = !!features?.passkeys && webAuthnSupported();
  const cooldown = useCooldown(flow?.code_sent_at);

  function go(path: string) {
    if (path === "/account") void navigate({ to: "/account" });
    else hardNavigate(path); // same-origin path, validated server-side
  }

  // Already signed in: continue straight away. Not for an application's
  // request: the provider only sends users here when it needs a (fresh) login.
  useEffect(() => {
    if (session.data && !authRequest) go(search.return_to ?? "/account");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session.data]);

  // The application's login_hint prefills the field until the user edits it.
  const [edited, setEdited] = useState(false);
  const shownEmail = edited || step !== "identify" ? email : email || (authInfo.data?.login_hint ?? "");

  // Resume a flow after a reload (or a step-up started by an application).
  useEffect(() => {
    publicApi
      .GET("/auth/flow")
      .then((r) => {
        if (r.data && r.data.step !== "done" && (r.data.step !== "identify" || r.data.link)) {
          setEmail(r.data.email ?? "");
          setFlow(r.data);
        }
      })
      .catch(() => {})
      .finally(() => setResumed(true));
  }, []);

  useEffect(() => {
    if (step === "password") passwordRef.current?.focus();
    if (step !== "identify") cancelPasskey();
  }, [step]);

  function restart(message?: string) {
    setFlow(null);
    setPassword("");
    setCode("");
    setUnverified(false);
    setFormError(message);
  }

  async function onResult(res: LoginResult) {
    if (res.done) {
      await qc.invalidateQueries({ queryKey: SESSION_KEY });
      go(res.redirect_to ?? "/account");
      return;
    }
    setFormError(undefined);
    setFlow(res.flow ?? null);
  }

  function failed(e: unknown) {
    setPassword("");
    setCode("");
    if (isCode(e, "flow_expired") || isCode(e, "flow_step_mismatch")) setFlow(null);
    setUnverified(isCode(e, "email_not_verified"));
    setFormError(isCancelled(e) ? undefined : errorMessage(t, e));
  }

  // A provider identity waiting to be connected to the account signed in to.
  const link = flow?.link;
  const linkProvider = link ? PROVIDER_NAMES[link.provider] : "";

  const identify = useMutation({
    mutationFn: async (addr: string) => {
      const body = { email: addr, ...(returnTo ? { return_to: returnTo } : {}), ...(link ? { continue_link: true } : {}) };
      return data(await publicApi.POST("/auth/login/identify", { body }));
    },
    onSuccess: (f) => {
      setEmail(f.email ?? email);
      setFlow(f);
      setFormError(undefined);
      setNotice(undefined);
    },
    onError: failed,
  });

  const submitPassword = useMutation({
    mutationFn: async (pw: string) => data(await publicApi.POST("/auth/login/password", { body: { password: pw } })),
    onSuccess: onResult,
    onError: failed,
  });

  const sendCode = useMutation({
    mutationFn: async () => data(await publicApi.POST("/auth/login/code/send")),
    onSuccess: (f) => {
      const resent = flow?.step === "email_code";
      setFlow(f);
      setFormError(undefined);
      setNotice(resent ? t("portal.login.codeSent") : undefined);
    },
    onError: failed,
  });

  const submitCode = useMutation({
    mutationFn: async (c: string) => data(await publicApi.POST("/auth/login/code", { body: { code: c } })),
    onSuccess: onResult,
    onError: failed,
  });

  // Passkey sign-in: the authenticator says who the user is.
  const passkey = useMutation({
    mutationFn: async (autofill: boolean) => {
      const opts = data(
        await publicApi.POST("/auth/login/passkey/options", { body: { ...(returnTo ? { return_to: returnTo } : {}), ...(link ? { continue_link: true } : {}) } }),
      );
      const credential = await getPasskey(opts, autofill);
      return data(await publicApi.POST("/auth/login/passkey", { body: { credential } }));
    },
    onSuccess: onResult,
    onError: failed,
  });

  // Offer saved passkeys in the email field's autofill (conditional UI), once
  // we know there is no flow to resume and no session to continue.
  useEffect(() => {
    if (!passkeys || !resumed || step !== "identify" || session.isLoading || (session.data && !authRequest)) return;
    let active = true;
    void autofillSupported().then((ok) => {
      if (ok && active) passkey.mutate(true);
    });
    return () => {
      active = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [passkeys, resumed, session.isLoading]);

  const resend = useMutation({
    mutationFn: async () => publicApi.POST("/auth/email-verification/resend", { body: { email } }),
  });

  const socialCreate = useMutation({
    mutationFn: async () => data(await publicApi.POST("/auth/login/social/create")),
    onSuccess: onResult,
    onError: failed,
  });
  const socialExisting = useMutation({
    mutationFn: async () => data(await publicApi.POST("/auth/login/social/existing")),
    onSuccess: (f) => {
      setFlow(f);
      setFormError(undefined);
    },
    onError: failed,
  });

  function onIdentify(e: FormEvent) {
    e.preventDefault();
    const parsed = emailSchema.safeParse(shownEmail.trim());
    if (!parsed.success) {
      setEmailError(t("errors.invalid_email"));
      return;
    }
    setEmailError(undefined);
    identify.mutate(parsed.data);
  }

  function onPassword(e: FormEvent) {
    e.preventDefault();
    if (!password) return;
    setFormError(undefined);
    setUnverified(false);
    submitPassword.mutate(password);
  }

  function onCode(e: FormEvent) {
    e.preventDefault();
    if (!code.trim()) return;
    setFormError(undefined);
    setNotice(undefined);
    submitCode.mutate(code);
  }

  if (authRequest && authInfo.isError) return <ErrorPanel code="authorize_expired" />;

  const title =
    step === "mfa"
      ? t("portal.login.mfa.title")
      : step === "email_code"
        ? t("portal.login.codeTitle")
        : step === "social"
          ? t("portal.login.socialChoice.title", { provider: linkProvider })
          : t("portal.login.title");
  const socialProviders = features?.social_providers ?? [];

  return (
    <AuthLayout>
      <AuthCard
        title={title}
        subtitle={
          step === "mfa" || step === "social" ? undefined : appName ? (
            <span className="flex items-center gap-2.5">
              <AppBadge client={authInfo.data!.client} className="size-7 rounded-lg text-[0.65rem]" />
              <span>{t("portal.login.subtitleApp", { app: appName })}</span>
            </span>
          ) : (
            t("portal.login.subtitle")
          )
        }
      >
        {formError ? (
          <Alert tone="danger" className="mb-5 animate-fade-in">
            <AlertCircle />
            <div className="grid gap-2">
              <span>{formError}</span>
              {unverified ? (
                resend.isSuccess ? (
                  <span className="inline-flex items-center gap-1.5 text-success">
                    <MailCheck className="size-4" />
                    {t("portal.login.unverifiedSent")}
                  </span>
                ) : (
                  <button
                    type="button"
                    className="justify-self-start font-medium text-primary hover:underline"
                    onClick={() => resend.mutate()}
                    disabled={resend.isPending}
                  >
                    {t("portal.login.unverifiedAction")}
                  </button>
                )
              ) : null}
            </div>
          </Alert>
        ) : notice ? (
          <Alert tone="success" className="mb-5 animate-fade-in">
            <MailCheck />
            <span>{notice}</span>
          </Alert>
        ) : null}

        {link && (step === "identify" || step === "password") ? (
          <Alert tone="info" className="mb-5 animate-fade-in">
            <Link2 />
            <div className="grid gap-1.5">
              <span>
                {link.verified_email
                  ? t("portal.login.link.verified", { provider: linkProvider })
                  : t("portal.login.link.connect", { provider: linkProvider, who: link.name ? ` (${link.name})` : "" })}
              </span>
              <button type="button" className="justify-self-start text-sm font-medium text-primary hover:underline" onClick={() => restart()}>
                {t("portal.login.link.cancel")}
              </button>
            </div>
          </Alert>
        ) : null}

        {step === "identify" ? (
          <div key="identify" className="animate-fade-in">
            {passkeys ? (
              <>
                <Button
                  variant="outline"
                  size="lg"
                  className="w-full"
                  type="button"
                  loading={passkey.isPending && passkey.variables === false}
                  onClick={() => passkey.mutate(false)}
                >
                  <Fingerprint />
                  {t("portal.login.passkey")}
                </Button>
                <Divider className="my-6">{t("portal.login.or")}</Divider>
              </>
            ) : null}

            <form onSubmit={onIdentify} noValidate className="grid gap-4">
              <Field label={t("portal.login.email")} error={emailError}>
                {({ id, describedBy, invalid }) => (
                  <Input
                    id={id}
                    name="username"
                    type="email"
                    inputMode="email"
                    autoComplete="username webauthn"
                    autoCapitalize="none"
                    spellCheck={false}
                    autoFocus
                    placeholder={t("portal.login.emailPlaceholder")}
                    leading={<Mail />}
                    value={shownEmail}
                    onChange={(e) => {
                      setEdited(true);
                      setEmail(e.target.value);
                    }}
                    invalid={invalid}
                    aria-describedby={describedBy}
                  />
                )}
              </Field>
              <Button type="submit" size="lg" className="w-full" loading={identify.isPending}>
                {t("portal.login.continue")}
                <ArrowRight />
              </Button>
            </form>
            {socialProviders.length && !link ? (
              <>
                <Divider className="my-6">{t("portal.login.orSocial")}</Divider>
                <SocialButtons providers={socialProviders} returnTo={returnTo} />
              </>
            ) : null}
          </div>
        ) : step === "password" ? (
          <form key="password" onSubmit={onPassword} className="grid gap-4 animate-fade-in">
            <IdentityRow
              email={email}
              action={t("portal.login.change")}
              onAction={() => {
                restart();
                setNotice(undefined);
              }}
            />
            {/* Lets password managers associate the saved password with the account. */}
            <input type="email" name="username" autoComplete="username" value={email} readOnly hidden />
            <Field
              label={t("portal.login.password")}
              action={
                <Link to="/forgot-password" className="text-xs font-medium text-primary hover:underline">
                  {t("portal.login.forgot")}
                </Link>
              }
            >
              {({ id, describedBy }) => (
                <PasswordInput
                  id={id}
                  ref={passwordRef}
                  name="password"
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  aria-describedby={describedBy}
                  maxLength={512}
                />
              )}
            </Field>
            <Button type="submit" size="lg" className="w-full" loading={submitPassword.isPending} disabled={!password}>
              {t("portal.login.signIn")}
              <ArrowRight />
            </Button>
            <button
              type="button"
              className="inline-flex items-center justify-center gap-1.5 text-sm font-medium text-primary hover:underline"
              disabled={sendCode.isPending}
              onClick={() => sendCode.mutate()}
            >
              <Mail className="size-4" />
              {t("portal.login.emailCode")}
            </button>
          </form>
        ) : step === "email_code" ? (
          <form key="code" onSubmit={onCode} className="grid gap-4 animate-fade-in" noValidate>
            <p className="text-sm text-muted-foreground">{t("portal.login.codeBody", { email })}</p>
            <Field label={t("portal.login.code")}>
              {({ id }) => <CodeInput id={id} autoFocus value={code} onChange={(e) => setCode(e.target.value)} />}
            </Field>
            <Button type="submit" size="lg" className="w-full" loading={submitCode.isPending} disabled={!code.trim()}>
              {t("portal.login.verify")}
              <ArrowRight />
            </Button>
            <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
              <button
                type="button"
                className="font-medium text-primary hover:underline disabled:text-muted-foreground disabled:no-underline"
                disabled={cooldown > 0 || sendCode.isPending}
                onClick={() => sendCode.mutate()}
              >
                {cooldown > 0 ? t("portal.login.resendIn", { s: cooldown }) : t("portal.login.resend")}
              </button>
              <button type="button" className="inline-flex items-center gap-1 text-muted-foreground hover:text-foreground hover:underline" onClick={() => identify.mutate(email)}>
                <ArrowLeft className="size-3.5" />
                {t("portal.login.usePassword")}
              </button>
            </div>
          </form>
        ) : step === "social" && link ? (
          <div key="social" className="grid gap-4 animate-fade-in">
            <div className="flex items-center gap-3 rounded-xl border bg-muted/40 p-3.5 text-sm">
              <ProviderIcon provider={link.provider} className="size-7" />
              <span className="min-w-0">
                {link.name ? t("portal.login.socialChoice.signedInAs", { provider: linkProvider, name: link.name }) : linkProvider}
              </span>
            </div>
            <div className="grid gap-2 rounded-xl border p-4">
              <p className="font-medium">{t("portal.login.socialChoice.newTitle")}</p>
              <p className="text-sm text-muted-foreground">{t("portal.login.socialChoice.newBody", { provider: linkProvider })}</p>
              <Button className="mt-1 w-full" loading={socialCreate.isPending} onClick={() => socialCreate.mutate()}>
                <UserPlus />
                {t("portal.login.socialChoice.create")}
              </Button>
            </div>
            <div className="grid gap-2 rounded-xl border p-4">
              <p className="font-medium">{t("portal.login.socialChoice.existingTitle")}</p>
              <p className="text-sm text-muted-foreground">{t("portal.login.socialChoice.existingBody", { provider: linkProvider })}</p>
              <Button variant="outline" className="mt-1 w-full" loading={socialExisting.isPending} onClick={() => socialExisting.mutate()}>
                <Link2 />
                {t("portal.login.socialChoice.existing")}
              </Button>
            </div>
          </div>
        ) : step === "mfa" && flow ? (
          <MfaStep
            key="mfa"
            flow={flow}
            appName={appName}
            onResult={(r) => void onResult(r)}
            onRestart={() => restart()}
            onError={setFormError}
          />
        ) : null}

        {features?.registration && step === "identify" ? (
          <p className="mt-7 text-center text-sm text-muted-foreground">
            {t("portal.login.noAccount")}{" "}
            <Link to="/register" className="font-medium text-primary hover:underline">
              {t("portal.login.createAccount")}
            </Link>
          </p>
        ) : null}
      </AuthCard>
    </AuthLayout>
  );
}
