import { useState } from "react";
import { Link } from "@tanstack/react-router";
import { useMutation } from "@tanstack/react-query";
import { useForm, useWatch } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { AlertCircle, ArrowRight, CircleCheck, LinkIcon } from "lucide-react";
import { z } from "zod";
import { ApiError, publicApi } from "@ca/api";
import { useTranslation } from "@ca/i18n";
import { Alert, Button } from "@ca/ui";
import { AuthLayout } from "../components/AuthLayout";
import { AuthCard, Field, PasswordInput, StatusPanel } from "../components/form";
import { PasswordStrength } from "../components/PasswordStrength";
import { codeMessage, errorMessage, isCode } from "../lib/errors";
import { useMeta } from "../lib/meta";
import { takeHashToken } from "../lib/session";

type Values = { password: string; confirm: string };

export function ResetPasswordPage() {
  const { t } = useTranslation();
  const meta = useMeta();
  const policy = meta.data?.password_policy ?? { min_length: 12, max_length: 128, breach_check: false };
  const hint = { min: policy.min_length, max: policy.max_length };
  const [token] = useState(takeHashToken);

  const schema = z
    .object({
      password: z
        .string()
        .refine((v) => Array.from(v.normalize("NFKC")).length >= policy.min_length, t("errors.password_too_short", { min: policy.min_length }))
        .refine((v) => Array.from(v.normalize("NFKC")).length <= policy.max_length, t("errors.password_too_long", { max: policy.max_length })),
      confirm: z.string(),
    })
    .refine((v) => v.password === v.confirm, { path: ["confirm"], message: t("errors.passwords_mismatch") });

  const { register, handleSubmit, setError, formState, control } = useForm<Values>({
    resolver: zodResolver(schema),
    defaultValues: { password: "", confirm: "" },
  });
  const password = useWatch({ control, name: "password" });

  const reset = useMutation({
    mutationFn: async (v: Values) => publicApi.POST("/auth/password-reset", { body: { token: token ?? "", password: v.password } }),
    onError: (e) => {
      if (e instanceof ApiError) {
        for (const f of e.fields) if (f.field === "password") setError("password", { message: codeMessage(t, f.code, hint) });
      }
    },
  });

  if (!token || isCode(reset.error, "invalid_token")) {
    return (
      <AuthLayout>
        <StatusPanel icon={<LinkIcon />} tone="danger" title={t("portal.verify.failTitle")}>
          <p>{t("errors.invalid_token")}</p>
          <Button asChild className="mt-6 w-full">
            <Link to="/forgot-password">{t("portal.forgot.submit")}</Link>
          </Button>
        </StatusPanel>
      </AuthLayout>
    );
  }

  if (reset.isSuccess) {
    return (
      <AuthLayout>
        <StatusPanel icon={<CircleCheck />} tone="success" title={t("portal.reset.successTitle")}>
          <p>{t("portal.reset.successBody")}</p>
          <Button asChild size="lg" className="mt-6 w-full">
            <Link to="/login">{t("portal.common.continueToSignIn")}</Link>
          </Button>
        </StatusPanel>
      </AuthLayout>
    );
  }

  const showBanner = reset.error && !(reset.error instanceof ApiError && reset.error.fields.length > 0);

  return (
    <AuthLayout>
      <AuthCard title={t("portal.reset.title")} subtitle={t("portal.reset.subtitle")}>
        <form onSubmit={handleSubmit((v) => reset.mutate(v))} noValidate className="grid gap-4">
          {showBanner ? (
            <Alert tone="danger">
              <AlertCircle />
              <span>{errorMessage(t, reset.error, hint)}</span>
            </Alert>
          ) : null}
          <Field
            label={t("portal.reset.password")}
            error={formState.errors.password?.message}
            hint={<PasswordStrength password={password} userInputs={[]} minLength={policy.min_length} breachCheck={policy.breach_check} />}
          >
            {({ id, describedBy, invalid }) => (
              <PasswordInput id={id} autoComplete="new-password" autoFocus invalid={invalid} aria-describedby={describedBy} maxLength={512} {...register("password")} />
            )}
          </Field>
          <Field label={t("portal.reset.confirm")} error={formState.errors.confirm?.message}>
            {({ id, describedBy, invalid }) => (
              <PasswordInput id={id} autoComplete="new-password" invalid={invalid} aria-describedby={describedBy} maxLength={512} {...register("confirm")} />
            )}
          </Field>
          <Button type="submit" size="lg" className="mt-1 w-full" loading={reset.isPending}>
            {t("portal.reset.submit")}
            <ArrowRight />
          </Button>
        </form>
      </AuthCard>
    </AuthLayout>
  );
}
