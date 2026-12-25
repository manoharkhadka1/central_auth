import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { initI18n, setLanguage } from "@ca/i18n";
import { mockApi, problem, renderAt } from "../test/harness";

beforeAll(() => {
  initI18n();
});
beforeEach(() => setLanguage("en"));

const flow = (step: string, email?: string) => ({ status: 200, body: { step, email, return_to: "/account", expires_at: new Date().toISOString() } });

describe("LoginPage", () => {
  it("walks identify → password and signs in", async () => {
    let signedIn = false;
    const calls = mockApi({
      "POST /api/auth/login/identify": (b) => flow("password", (b as { email: string }).email),
      "POST /api/auth/login/password": () => {
        signedIn = true;
        return { status: 200, body: { done: true, redirect_to: "/account" } };
      },
      "GET /api/auth/session": () =>
        signedIn
          ? {
              status: 200,
              body: {
                user: { id: "u1", email: "taro@example.jp", email_verified: true, name: "Taro", locale: "en", created_at: new Date().toISOString() },
                session: {
                  id: "s1",
                  created_at: new Date().toISOString(),
                  auth_time: new Date().toISOString(),
                  idle_expires_at: new Date().toISOString(),
                  expires_at: new Date().toISOString(),
                  amr: ["pwd"],
                },
              },
            }
          : problem(401, "unauthenticated"),
    });
    const user = userEvent.setup();
    const { router } = renderAt("/login");

    await user.type(await screen.findByLabelText("Email address"), "taro@example.jp");
    await user.click(screen.getByRole("button", { name: /Continue/ }));

    const pw = await screen.findByLabelText("Password");
    expect(screen.getByText("taro@example.jp")).toBeInTheDocument();
    expect(pw).toHaveAttribute("autocomplete", "current-password");
    await user.type(pw, "a long and unique passphrase");
    await user.click(screen.getByRole("button", { name: /Sign in/ }));

    await waitFor(() => expect(router.state.location.pathname).toBe("/account"));
    expect(await screen.findByText(/Hello, Taro/)).toBeInTheDocument();
    expect(calls.find((c) => c.key === "POST /api/auth/login/password")?.body).toEqual({ password: "a long and unique passphrase" });
  });

  it("shows a generic error for bad credentials and clears the password", async () => {
    mockApi({
      "POST /api/auth/login/identify": () => flow("password", "taro@example.jp"),
      "POST /api/auth/login/password": () => problem(401, "invalid_credentials"),
    });
    const user = userEvent.setup();
    renderAt("/login");
    await user.type(await screen.findByLabelText("Email address"), "taro@example.jp");
    await user.click(screen.getByRole("button", { name: /Continue/ }));
    const pw = await screen.findByLabelText("Password");
    await user.type(pw, "wrong password here");
    await user.click(screen.getByRole("button", { name: /Sign in/ }));
    expect(await screen.findByText("That email and password combination is incorrect.")).toBeInTheDocument();
    expect(pw).toHaveValue("");
  });

  it("offers to resend verification for an unverified account", async () => {
    const calls = mockApi({
      "POST /api/auth/login/identify": () => flow("password", "new@example.jp"),
      "POST /api/auth/login/password": () => problem(403, "email_not_verified"),
      "POST /api/auth/email-verification/resend": () => ({ status: 202, body: { status: "accepted" } }),
    });
    const user = userEvent.setup();
    renderAt("/login");
    await user.type(await screen.findByLabelText("Email address"), "new@example.jp");
    await user.click(screen.getByRole("button", { name: /Continue/ }));
    await user.type(await screen.findByLabelText("Password"), "correct but unverified");
    await user.click(screen.getByRole("button", { name: /Sign in/ }));
    await user.click(await screen.findByRole("button", { name: "Resend verification email" }));
    expect(await screen.findByText(/Verification email sent/)).toBeInTheDocument();
    expect(calls.find((c) => c.key === "POST /api/auth/email-verification/resend")?.body).toEqual({ email: "new@example.jp" });
  });

  it("returns to the identify step when the flow expired", async () => {
    mockApi({
      "POST /api/auth/login/identify": () => flow("password", "taro@example.jp"),
      "POST /api/auth/login/password": () => problem(410, "flow_expired"),
    });
    const user = userEvent.setup();
    renderAt("/login");
    await user.type(await screen.findByLabelText("Email address"), "taro@example.jp");
    await user.click(screen.getByRole("button", { name: /Continue/ }));
    await user.type(await screen.findByLabelText("Password"), "whatever password");
    await user.click(screen.getByRole("button", { name: /Sign in/ }));
    expect(await screen.findByText(/timed out/)).toBeInTheDocument();
    expect(screen.getByLabelText("Email address")).toBeInTheDocument();
  });

  it("explains rate limiting with the wait time", async () => {
    mockApi({ "POST /api/auth/login/identify": () => problem(429, "rate_limited", { retry_after: 600 }) });
    const user = userEvent.setup();
    renderAt("/login");
    await user.type(await screen.findByLabelText("Email address"), "taro@example.jp");
    await user.click(screen.getByRole("button", { name: /Continue/ }));
    expect(await screen.findByText(/wait 10 min/)).toBeInTheDocument();
  });

  it("resumes the password step after a reload", async () => {
    mockApi({ "GET /api/auth/flow": () => flow("password", "resume@example.jp") });
    renderAt("/login");
    expect(await screen.findByText("resume@example.jp")).toBeInTheDocument();
    expect(screen.getByLabelText("Password")).toBeInTheDocument();
  });

  it("validates the email client-side before calling the API", async () => {
    const calls = mockApi({});
    const user = userEvent.setup();
    renderAt("/login");
    await user.type(await screen.findByLabelText("Email address"), "not-an-email");
    await user.click(screen.getByRole("button", { name: /Continue/ }));
    expect(await screen.findByText("Enter a valid email address.")).toBeInTheDocument();
    expect(calls.some((c) => c.key === "POST /api/auth/login/identify")).toBe(false);
  });

  it("is translated into Japanese", async () => {
    setLanguage("ja");
    mockApi({});
    renderAt("/login");
    expect(await screen.findByRole("heading", { name: "おかえりなさい" })).toBeInTheDocument();
  });
});
