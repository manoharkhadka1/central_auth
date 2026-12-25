import { useState } from "react";
import { Link } from "@tanstack/react-router";
import { useMutation } from "@tanstack/react-query";
import { useForm, useWatch } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { AlertCircle, ArrowRight, Mail, MailCheck, UserRound } from "lucide-react";
import { z } from "zod";
import { ApiError, publicApi } from "@ca/api";
import { useLocale, useTranslation } from "@ca/i18n";
import { Alert, Button, Input } from "@ca/ui";
import { AuthLayout } from "../components/AuthLayout";
import { AuthCard, Field, PasswordInput, StatusPanel } from "../components/form";
import { PasswordStrength } from "../components/PasswordStrength";
import { codeMessage, errorMessage } from "../lib/errors";
import { useMeta } from "../lib/meta";

type Values = { name: string; email: string; password: string };

export function RegisterPage() {
  const { t } = useTranslation();
  const locale = useLocale();
  const meta = useMeta();
  const policy = meta.data?.password_policy ?? { min_length: 12, max_length: 128, breach_check: false };
  const hint = { min: policy.min_length, max: policy.max_length };
  const [sentTo, setSentTo] = useState<string | null>(null);

  const schema = z.object({
    name: z.string().trim().min(1, t("errors.invalid_name")).max(100, t("errors.invalid_name")),
    email: z.email(t("errors.invalid_email")).max(254),
    password: z
      .string()
      .refine((v) => Array.from(v.normalize("NFKC")).length >= policy.min_length, t("errors.password_too_short", { min: policy.min_length }))
      .refine((v) => Array.from(v.normalize("NFKC")).length <= policy.max_length, t("errors.password_too_long", { max: policy.max_length })),
  });

  const form = useForm<Values>({ resolver: zodResolver(schema), defaultValues: { name: "", email: "", password: "" } });
  const { register, handleSubmit, setError, formState, control } = form;
  const [name, email, password] = useWatch({ control, name: ["name", "email", "password"] });

  const submit = useMutation({
    mutationFn: async (v: Values) =>
      publicApi.POST("/auth/registration", { body: { name: v.name.trim(), email: v.email.trim(), password: v.password, locale } }),
    onSuccess: (_, v) => setSentTo(v.email.trim()),
    onError: (e) => {
      if (e instanceof ApiError) {
        for (const f of e.fields) {
          if (f.field === "name" || f.field === "email" || f.field === "password") {
            setError(f.field, { message: codeMessage(t, f.code, hint) });
          }
        }
      }
    },
  });

  const resend = useMutation({
    mutationFn: async () => publicApi.POST("/auth/email-verification/resend", { body: { email: sentTo ?? "" } }),
  });

  if (sentTo) {
    return (
      <AuthLayout>
        <StatusPanel icon={<MailCheck />} title={t("portal.register.sentTitle")}>
          <p>{t("portal.register.sentBody", { email: sentTo })}</p>
          <div className="mt-6 grid gap-2">
            <Button variant="outline" onClick={() => resend.mutate()} loading={resend.isPending} disabled={resend.isSuccess}>
              {resend.isSuccess ? t("portal.register.resent") : t("portal.register.resend")}
            </Button>
            <Button asChild variant="ghost">
              <Link to="/login">{t("portal.common.backToSignIn")}</Link>
            </Button>
          </div>
        </StatusPanel>
      </AuthLayout>
    );
  }

  const fieldErrorsShown = submit.error instanceof ApiError && submit.error.fields.length > 0;

  return (
    <AuthLayout>
      <AuthCard title={t("portal.register.title")} subtitle={t("portal.register.subtitle")}>
        {meta.data && !meta.data.features.registration ? (
          <Alert tone="info">
            <AlertCircle />
            <span>{t("errors.registration_disabled")}</span>
          </Alert>
        ) : (
          <form onSubmit={handleSubmit((v) => submit.mutate(v))} noValidate className="grid gap-4">
            {submit.error && !fieldErrorsShown ? (
              <Alert tone="danger" className="animate-fade-in">
                <AlertCircle />
                <span>{errorMessage(t, submit.error, hint)}</span>
              </Alert>
            ) : null}
            <Field label={t("portal.register.name")} error={formState.errors.name?.message}>
              {({ id, describedBy, invalid }) => (
                <Input
                  id={id}
                  autoComplete="name"
                  placeholder={t("portal.register.namePlaceholder")}
                  leading={<UserRound />}
                  invalid={invalid}
                  aria-describedby={describedBy}
                  maxLength={100}
                  {...register("name")}
                />
              )}
            </Field>
            <Field label={t("portal.register.email")} error={formState.errors.email?.message}>
              {({ id, describedBy, invalid }) => (
                <Input
                  id={id}
                  type="email"
                  inputMode="email"
                  autoComplete="email"
                  autoCapitalize="none"
                  spellCheck={false}
                  placeholder={t("portal.login.emailPlaceholder")}
                  leading={<Mail />}
                  invalid={invalid}
                  aria-describedby={describedBy}
                  {...register("email")}
                />
              )}
            </Field>
            <Field
              label={t("portal.register.password")}
              error={formState.errors.password?.message}
              hint={
                <PasswordStrength
                  password={password}
                  userInputs={[name, email]}
                  minLength={policy.min_length}
                  breachCheck={policy.breach_check}
                />
              }
            >
              {({ id, describedBy, invalid }) => (
                <PasswordInput id={id} autoComplete="new-password" invalid={invalid} aria-describedby={describedBy} maxLength={512} {...register("password")} />
              )}
            </Field>
            <Button type="submit" size="lg" className="mt-1 w-full" loading={submit.isPending}>
              {t("portal.register.submit")}
              <ArrowRight />
            </Button>
            <p className="text-center text-xs leading-relaxed text-muted-foreground">{t("portal.register.terms")}</p>
          </form>
        )}
        <p className="mt-6 text-center text-sm text-muted-foreground">
          {t("portal.register.haveAccount")}{" "}
          <Link to="/login" className="font-medium text-primary hover:underline">
            {t("portal.register.signIn")}
          </Link>
        </p>
      </AuthCard>
    </AuthLayout>
  );
}
