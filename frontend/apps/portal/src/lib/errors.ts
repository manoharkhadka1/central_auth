import type { TFunction } from "i18next";
import { ApiError } from "@ca/api";

const KNOWN = [
  "invalid_request",
  "validation_failed",
  "invalid_credentials",
  "email_not_verified",
  "account_disabled",
  "registration_disabled",
  "invalid_token",
  "flow_expired",
  "flow_step_mismatch",
  "unauthenticated",
  "password_too_short",
  "password_too_long",
  "password_breached",
  "password_contains_identifier",
  "invalid_email",
  "invalid_name",
  "authorize_request_not_found",
  "invalid_code",
  "code_expired",
  "code_resend_too_soon",
  "passkey_failed",
  "passkey_cancelled",
  "passkey_unsupported",
  "passkey_exists",
  "passkeys_unavailable",
  "reauthentication_required",
  "mfa_not_enrolled",
  "totp_already_enabled",
  "no_pending_totp",
  "not_found",
  "social_cancelled",
  "social_failed",
  "social_expired",
  "provider_unavailable",
  "identity_in_use",
  "provider_already_connected",
  "last_sign_in_method",
] as const;
type Known = (typeof KNOWN)[number];

function isKnown(code: string): code is Known {
  return (KNOWN as readonly string[]).includes(code);
}

export type PolicyHint = { min: number; max: number };

/** Translate an error code (from a problem or a field error) into a message. */
export function codeMessage(t: TFunction, code: string, policy: PolicyHint = { min: 12, max: 128 }, retryAfter?: number): string {
  if (code === "rate_limited") {
    return t("errors.rate_limited", { minutes: Math.max(1, Math.ceil((retryAfter ?? 60) / 60)) });
  }
  if (code === "password_too_short") return t("errors.password_too_short", { min: policy.min });
  if (code === "password_too_long") return t("errors.password_too_long", { max: policy.max });
  if (isKnown(code)) return t(`errors.${code}`);
  return t("errors.generic");
}

/** A user-facing message for any thrown error. */
export function errorMessage(t: TFunction, err: unknown, policy?: PolicyHint): string {
  if (err instanceof ApiError) return codeMessage(t, err.code, policy, err.retryAfter);
  if (err instanceof TypeError) return t("errors.network");
  return t("errors.generic");
}

export function isCode(err: unknown, code: string): boolean {
  return err instanceof ApiError && err.code === code;
}
