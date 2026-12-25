import { useState, type FormEvent } from "react";
import { Link } from "@tanstack/react-router";
import { useMutation } from "@tanstack/react-query";
import { AlertCircle, ArrowRight, Mail, MailCheck } from "lucide-react";
import { z } from "zod";
import { publicApi } from "@ca/api";
import { useTranslation } from "@ca/i18n";
import { Alert, Button, Input } from "@ca/ui";
import { AuthLayout } from "../components/AuthLayout";
import { AuthCard, Field, StatusPanel } from "../components/form";
import { errorMessage } from "../lib/errors";

export function ForgotPasswordPage() {
  const { t } = useTranslation();
  const [email, setEmail] = useState("");
  const [fieldError, setFieldError] = useState<string>();

  const request = useMutation({
    mutationFn: async (addr: string) => publicApi.POST("/auth/password-reset/request", { body: { email: addr } }),
  });

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    const parsed = z.email().safeParse(email.trim());
    if (!parsed.success) return setFieldError(t("errors.invalid_email"));
    setFieldError(undefined);
    request.mutate(parsed.data);
  }

  if (request.isSuccess) {
    return (
      <AuthLayout>
        <StatusPanel icon={<MailCheck />} title={t("portal.forgot.sentTitle")}>
          <p>{t("portal.forgot.sentBody", { email: email.trim() })}</p>
          <Button asChild variant="outline" className="mt-6 w-full">
            <Link to="/login">{t("portal.common.backToSignIn")}</Link>
          </Button>
        </StatusPanel>
      </AuthLayout>
    );
  }

  return (
    <AuthLayout>
      <AuthCard title={t("portal.forgot.title")} subtitle={t("portal.forgot.subtitle")}>
        <form onSubmit={onSubmit} noValidate className="grid gap-4">
          {request.error ? (
            <Alert tone="danger">
              <AlertCircle />
              <span>{errorMessage(t, request.error)}</span>
            </Alert>
          ) : null}
          <Field label={t("portal.login.email")} error={fieldError}>
            {({ id, describedBy, invalid }) => (
              <Input
                id={id}
                type="email"
                inputMode="email"
                autoComplete="username"
                autoCapitalize="none"
                autoFocus
                leading={<Mail />}
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                invalid={invalid}
                aria-describedby={describedBy}
              />
            )}
          </Field>
          <Button type="submit" size="lg" className="w-full" loading={request.isPending}>
            {t("portal.forgot.submit")}
            <ArrowRight />
          </Button>
        </form>
        <p className="mt-6 text-center text-sm">
          <Link to="/login" className="font-medium text-primary hover:underline">
            {t("portal.common.backToSignIn")}
          </Link>
        </p>
      </AuthCard>
    </AuthLayout>
  );
}
