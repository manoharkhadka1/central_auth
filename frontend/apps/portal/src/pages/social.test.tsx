import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { initI18n, setLanguage } from "@ca/i18n";
import * as nav from "../lib/nav";
import { meta, mockApi, renderAt } from "../test/harness";

beforeAll(() => {
  initI18n();
});
beforeEach(() => setLanguage("en"));

const now = () => new Date().toISOString();
const withProviders = { ...meta, features: { ...meta.features, social_providers: ["google", "microsoft", "line"] } };
const flow = (step: string, extra: Record<string, unknown> = {}) => ({ step, return_to: "/account", expires_at: now(), ...extra });
const lineLink = { provider: "line", name: "ライン 太郎", verified_email: false };

describe("social sign-in", () => {
  it("offers the configured providers and starts at the provider, keeping the app's request", async () => {
    mockApi({
      "GET /api/meta": () => ({ status: 200, body: withProviders }),
      "GET /api/auth/authorize/req_abcdefghijkl": () => ({
        status: 200,
        body: { client: { id: "clinic", name: "Clinic", logo_url: "", homepage_url: "" }, scopes: ["openid"], login_hint: "", prompt: [] },
      }),
    });
    const go = vi.spyOn(nav, "hardNavigate").mockImplementation(() => {});
    const user = userEvent.setup();
    renderAt("/login?auth_request=req_abcdefghijkl");
    await user.click(await screen.findByRole("button", { name: "Continue with LINE" }));
    expect(go).toHaveBeenCalledWith(`/auth/social/line/start?return_to=${encodeURIComponent("/oauth2/login?id=req_abcdefghijkl")}`);
    expect(screen.getByRole("button", { name: "Continue with Google" })).toBeInTheDocument();
    go.mockRestore();
  });

  it("shows why a provider round trip failed", async () => {
    mockApi({ "GET /api/meta": () => ({ status: 200, body: withProviders }) });
    renderAt("/login?social_error=identity_in_use");
    expect(await screen.findByText("That account is already connected to a different user.")).toBeInTheDocument();
  });

  it("asks a new LINE user whether to create an account", async () => {
    let done = false;
    mockApi({
      "GET /api/meta": () => ({ status: 200, body: withProviders }),
      "GET /api/auth/flow": () => ({ status: 200, body: flow("social", { link: lineLink }) }),
      "POST /api/auth/login/social/create": () => {
        done = true;
        return { status: 200, body: { done: true, redirect_to: "/account" } };
      },
      "GET /api/auth/session": () =>
        done
          ? {
              status: 200,
              body: {
                user: { id: "u1", email_verified: false, name: "ライン 太郎", locale: "en", created_at: now() },
                session: { id: "s1", created_at: now(), auth_time: now(), idle_expires_at: now(), expires_at: now(), amr: ["fed"] },
              },
            }
          : { status: 401, body: { code: "unauthenticated", status: 401 } },
      "GET /api/account/security": () => ({
        status: 200,
        body: { mfa_enabled: false, has_password: false, totp: { enabled: false }, passkeys: [], email_mfa: false, recovery_codes_remaining: 0, trusted_devices: 0, identities: [], providers: [] },
      }),
    });
    const user = userEvent.setup();
    const { router } = renderAt("/login");
    expect(await screen.findByRole("heading", { name: "Continue with LINE" })).toBeInTheDocument();
    expect(screen.getByText("Signed in to LINE as ライン 太郎")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Create account/ }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/account"));
    // An account without an email address.
    expect(await screen.findByText("No email address")).toBeInTheDocument();
  });

  it("signing in to an existing account carries the link, and it can be dropped", async () => {
    const calls = mockApi({
      "GET /api/meta": () => ({ status: 200, body: withProviders }),
      "GET /api/auth/flow": () => ({ status: 200, body: flow("social", { link: lineLink }) }),
      "POST /api/auth/login/social/existing": () => ({ status: 200, body: flow("identify", { link: lineLink }) }),
      "POST /api/auth/login/identify": (b) => ({ status: 200, body: flow("password", { email: (b as { email: string }).email }) }),
    });
    const user = userEvent.setup();
    renderAt("/login");
    await user.click(await screen.findByRole("button", { name: /Sign in to connect/ }));
    const banner = await screen.findByText(/Sign in to connect your LINE account \(ライン 太郎\)/);
    expect(banner).toBeInTheDocument();
    // Providers are not offered while connecting one.
    expect(screen.queryByRole("button", { name: "Continue with Google" })).not.toBeInTheDocument();
    await user.type(screen.getByLabelText("Email address"), "taro@example.jp");
    await user.click(screen.getByRole("button", { name: /^Continue$/ }));
    await waitFor(() => expect(calls.find((c) => c.key === "POST /api/auth/login/identify")?.body).toEqual({ email: "taro@example.jp", continue_link: true }));
  });

  it("\"Don't connect\" drops a pending link (e.g. someone else on a shared computer)", async () => {
    const calls = mockApi({
      "GET /api/meta": () => ({ status: 200, body: withProviders }),
      // Resumed after a reload: identify, with a link pending.
      "GET /api/auth/flow": () => ({ status: 200, body: flow("identify", { link: lineLink }) }),
      "POST /api/auth/login/identify": (b) => ({ status: 200, body: flow("password", { email: (b as { email: string }).email }) }),
    });
    const user = userEvent.setup();
    renderAt("/login");
    await user.click(await screen.findByRole("button", { name: "Don't connect" }));
    expect(screen.queryByText(/Sign in to connect your LINE account/)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Continue with Google" })).toBeInTheDocument();
    await user.type(screen.getByLabelText("Email address"), "someone@example.jp");
    await user.click(screen.getByRole("button", { name: /^Continue$/ }));
    await waitFor(() => expect(calls.find((c) => c.key === "POST /api/auth/login/identify")?.body).toEqual({ email: "someone@example.jp" }));
  });

  it("connects a provider from the account page", async () => {
    mockApi({
      "GET /api/meta": () => ({ status: 200, body: withProviders }),
      "GET /api/auth/session": () => ({
        status: 200,
        body: {
          user: { id: "u1", email: "taro@example.jp", email_verified: true, name: "Taro", locale: "en", created_at: now() },
          session: { id: "s1", created_at: now(), auth_time: now(), idle_expires_at: now(), expires_at: now(), amr: ["pwd"] },
        },
      }),
      "GET /api/account/security": () => ({
        status: 200,
        body: {
          mfa_enabled: false, has_password: true, totp: { enabled: false }, passkeys: [], email_mfa: false, recovery_codes_remaining: 0, trusted_devices: 0,
          identities: [{ id: "i1", provider: "google", name: "Taro G", email: "taro@gmail.example", created_at: now() }],
          providers: ["google", "line"],
        },
      }),
      "POST /api/account/identities/line": () => ({ status: 200, body: { redirect_to: "https://access.line.me/oauth2/v2.1/authorize?x=1" } }),
    });
    const go = vi.spyOn(nav, "hardNavigate").mockImplementation(() => {});
    const user = userEvent.setup();
    renderAt("/account?connected=google");
    expect(await screen.findByText("Google is now connected.")).toBeInTheDocument();
    const list = screen.getByRole("list", { name: "Connected accounts" });
    expect(within(list).getByText(/Taro G · taro@gmail.example/)).toBeInTheDocument();
    expect(within(list).getByRole("button", { name: "Disconnect: Google" })).toBeInTheDocument();
    await user.click(within(list).getByRole("button", { name: "Connect: LINE" }));
    await waitFor(() => expect(go).toHaveBeenCalledWith("https://access.line.me/oauth2/v2.1/authorize?x=1"));
    go.mockRestore();
  });
});
