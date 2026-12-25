import { useState, type FormEvent } from "react";
import { Link } from "@tanstack/react-router";
import { useMutation, useQuery } from "@tanstack/react-query";
import { CircleCheck, LinkIcon, Mail, MailCheck } from "lucide-react";
import { z } from "zod";
import { data, publicApi } from "@ca/api";
import { useTranslation } from "@ca/i18n";
import { Button, Input, Spinner } from "@ca/ui";
import { AuthLayout } from "../components/AuthLayout";
import { Field, StatusPanel } from "../components/form";
import { errorMessage } from "../lib/errors";
import { takeHashToken } from "../lib/session";

/**
 * Landing page for the emailed link (…/verify-email#token=…). The token is
 * read from the fragment and removed from the URL at once. Verification runs
 * as a query keyed by the token, so React StrictMode's double effects (and
 * re-renders) cannot submit it twice.
 */
export function VerifyEmailPage() {
  const { t } = useTranslation();
  const [token] = useState(takeHashToken);

  const verify = useQuery({
    queryKey: ["verify-email", token],
    queryFn: async () => data(await publicApi.POST("/auth/email-verification", { body: { token: token ?? "" } })),
    enabled: !!token,
    retry: false,
    staleTime: Infinity,
    gcTime: Infinity,
    refetchOnWindowFocus: false,
  });

  if (token && verify.isPending) {
    return (
      <AuthLayout>
        <StatusPanel icon={<Spinner />} title={t("portal.verify.verifying")}>
          <span />
        </StatusPanel>
      </AuthLayout>
    );
  }

  if (verify.data) {
    return (
      <AuthLayout>
        <StatusPanel icon={<CircleCheck />} tone="success" title={t("portal.verify.successTitle")}>
          <p>{t("portal.verify.successBody", { email: verify.data.email })}</p>
          <Button asChild size="lg" className="mt-6 w-full">
            <Link to="/login">{t("portal.common.continueToSignIn")}</Link>
          </Button>
        </StatusPanel>
      </AuthLayout>
    );
  }

  return (
    <AuthLayout>
      <StatusPanel icon={<LinkIcon />} tone="danger" title={t("portal.verify.failTitle")}>
        <p>{token ? (verify.error ? errorMessage(t, verify.error) : t("portal.verify.failBody")) : t("portal.verify.missing")}</p>
        <ResendForm />
      </StatusPanel>
    </AuthLayout>
  );
}

function ResendForm() {
  const { t } = useTranslation();
  const [email, setEmail] = useState("");
  const [error, setError] = useState<string>();
  const resend = useMutation({
    mutationFn: async (addr: string) => publicApi.POST("/auth/email-verification/resend", { body: { email: addr } }),
    onError: (e) => setError(errorMessage(t, e)),
  });

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    const parsed = z.email().safeParse(email.trim());
    if (!parsed.success) return setError(t("errors.invalid_email"));
    setError(undefined);
    resend.mutate(parsed.data);
  }

  if (resend.isSuccess) {
    return (
      <p className="mt-6 inline-flex items-center gap-2 text-success">
        <MailCheck className="size-4" />
        {t("portal.verify.sent")}
      </p>
    );
  }
  return (
    <form onSubmit={onSubmit} noValidate className="mt-6 grid gap-3 text-left">
      <Field label={t("portal.login.email")} error={error}>
        {({ id, describedBy, invalid }) => (
          <Input
            id={id}
            type="email"
            autoComplete="email"
            leading={<Mail />}
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            invalid={invalid}
            aria-describedby={describedBy}
          />
        )}
      </Field>
      <Button type="submit" loading={resend.isPending}>
        {t("portal.verify.resend")}
      </Button>
      <Button asChild variant="ghost">
        <Link to="/login">{t("portal.common.backToSignIn")}</Link>
      </Button>
    </form>
  );
}
