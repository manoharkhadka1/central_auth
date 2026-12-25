import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { initI18n, setLanguage } from "@ca/i18n";
import { mockApi, problem, renderAt } from "../test/harness";

beforeAll(() => {
  initI18n();
});
beforeEach(() => {
  setLanguage("en");
  window.history.replaceState(null, "", "/");
});

describe("Register", () => {
  it("submits, then shows the enumeration-safe 'check your inbox' state", async () => {
    const calls = mockApi({ "POST /api/auth/registration": () => ({ status: 202, body: { status: "accepted" } }) });
    const user = userEvent.setup();
    renderAt("/register");
    await user.type(await screen.findByLabelText("Full name"), "Taro Yamada");
    await user.type(screen.getByLabelText("Email address"), "taro@example.jp");
    const pw = screen.getByLabelText("Password");
    expect(pw).toHaveAttribute("autocomplete", "new-password");
    await user.type(pw, "a long and unique passphrase");
    await user.click(screen.getByRole("button", { name: /Create account/ }));
    expect(await screen.findByText("Check your inbox")).toBeInTheDocument();
    expect(calls.find((c) => c.key === "POST /api/auth/registration")?.body).toMatchObject({
      name: "Taro Yamada",
      email: "taro@example.jp",
      locale: "en",
    });
  });

  it("enforces the minimum length client-side", async () => {
    const calls = mockApi({});
    const user = userEvent.setup();
    renderAt("/register");
    await user.type(await screen.findByLabelText("Full name"), "Taro");
    await user.type(screen.getByLabelText("Email address"), "taro@example.jp");
    await user.type(screen.getByLabelText("Password"), "short");
    await user.click(screen.getByRole("button", { name: /Create account/ }));
    expect(await screen.findByText("Use at least 12 characters.")).toBeInTheDocument();
    expect(calls.some((c) => c.key === "POST /api/auth/registration")).toBe(false);
  });

  it("maps server field errors (breached password) onto the field", async () => {
    mockApi({
      "POST /api/auth/registration": () =>
        problem(400, "password_breached", { errors: [{ field: "password", code: "password_breached" }] }),
    });
    const user = userEvent.setup();
    renderAt("/register");
    await user.type(await screen.findByLabelText("Full name"), "Taro");
    await user.type(screen.getByLabelText("Email address"), "taro@example.jp");
    await user.type(screen.getByLabelText("Password"), "password1234567");
    await user.click(screen.getByRole("button", { name: /Create account/ }));
    expect(await screen.findByText(/appeared in a data breach/)).toBeInTheDocument();
  });
});

describe("Verify email", () => {
  it("reads the token from the fragment, strips it from the URL, and verifies once", async () => {
    window.history.replaceState(null, "", "/verify-email#token=cev_abc");
    const calls = mockApi({ "POST /api/auth/email-verification": () => ({ status: 200, body: { email: "taro@example.jp" } }) });
    renderAt("/verify-email");
    expect(await screen.findByText("Email confirmed")).toBeInTheDocument();
    expect(window.location.hash).toBe("");
    const verifies = calls.filter((c) => c.key === "POST /api/auth/email-verification");
    expect(verifies).toHaveLength(1);
    expect(verifies[0]!.body).toEqual({ token: "cev_abc" });
  });

  it("offers a new link when the token is invalid", async () => {
    window.history.replaceState(null, "", "/verify-email#token=cev_old");
    mockApi({ "POST /api/auth/email-verification": () => problem(400, "invalid_token") });
    renderAt("/verify-email");
    expect(await screen.findByText("This link didn't work")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Send a new link" })).toBeInTheDocument();
  });
});

describe("Password reset", () => {
  it("requests a link with an enumeration-safe confirmation", async () => {
    mockApi({ "POST /api/auth/password-reset/request": () => ({ status: 202, body: { status: "accepted" } }) });
    const user = userEvent.setup();
    renderAt("/forgot-password");
    await user.type(await screen.findByLabelText("Email address"), "who@example.jp");
    await user.click(screen.getByRole("button", { name: /Send reset link/ }));
    expect(await screen.findByText(/If an account exists for who@example.jp/)).toBeInTheDocument();
  });

  it("sets a new password from the fragment token", async () => {
    window.history.replaceState(null, "", "/reset-password#token=cpr_xyz");
    const calls = mockApi({ "POST /api/auth/password-reset": () => ({ status: 204 }) });
    const user = userEvent.setup();
    renderAt("/reset-password");
    await user.type(await screen.findByLabelText("New password"), "brand new long passphrase");
    await user.type(screen.getByLabelText("Confirm new password"), "brand new long passphras");
    await user.click(screen.getByRole("button", { name: /Update password/ }));
    expect(await screen.findByText("Passwords don't match.")).toBeInTheDocument();

    await user.type(screen.getByLabelText("Confirm new password"), "e");
    await user.click(screen.getByRole("button", { name: /Update password/ }));
    expect(await screen.findByText("Password updated")).toBeInTheDocument();
    expect(calls.find((c) => c.key === "POST /api/auth/password-reset")?.body).toEqual({
      token: "cpr_xyz",
      password: "brand new long passphrase",
    });
  });
});

describe("Account", () => {
  it("sends signed-out visitors to the login page", async () => {
    mockApi({});
    const { router } = renderAt("/account");
    await waitFor(() => expect(router.state.location.pathname).toBe("/login"));
    expect(router.state.location.search).toEqual({ return_to: "/account" });
  });
});
