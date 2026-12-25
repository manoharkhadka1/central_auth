import { beforeAll, describe, expect, it } from "vitest";
import i18next from "i18next";
import { initI18n, setLanguage } from "@ca/i18n";
import { ApiError } from "@ca/api";
import { codeMessage, errorMessage } from "./errors";

beforeAll(() => {
  initI18n();
  setLanguage("en");
});

describe("error messages", () => {
  const t = i18next.t.bind(i18next);

  it("maps every server code to a specific message", () => {
    for (const code of ["invalid_credentials", "email_not_verified", "invalid_token", "password_breached", "flow_expired", "account_disabled"]) {
      expect(codeMessage(t, code)).not.toBe(t("errors.generic"));
    }
  });

  it("interpolates policy limits and retry time", () => {
    expect(codeMessage(t, "password_too_short", { min: 14, max: 128 })).toBe("Use at least 14 characters.");
    expect(errorMessage(t, new ApiError(429, { code: "rate_limited", retry_after: 61 }))).toMatch(/2 min/);
  });

  it("falls back safely", () => {
    expect(codeMessage(t, "something_new")).toBe(t("errors.generic"));
    expect(errorMessage(t, new TypeError("Failed to fetch"))).toBe(t("errors.network"));
  });
});
