import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { initI18n, setLanguage } from "@ca/i18n";
import * as nav from "../lib/nav";
import { mockApi, problem, renderAt } from "../test/harness";

beforeAll(() => {
  initI18n();
});
beforeEach(() => setLanguage("en"));

const now = () => new Date().toISOString();
const flow = (step: string, extra: Record<string, unknown> = {}) => ({
  step,
  email: "taro@example.jp",
  return_to: "/account",
  expires_at: now(),
  ...extra,
});
const signedIn = (amr: string[]) => ({
  status: 200,
  body: {
    user: { id: "u1", email: "taro@example.jp", email_verified: true, name: "Taro", locale: "en", created_at: now() },
    session: { id: "s1", created_at: now(), auth_time: now(), idle_expires_at: now(), expires_at: now(), amr },
  },
});
const overview = (extra: Record<string, unknown> = {}) => ({
  mfa_enabled: false,
  has_password: true,
  totp: { enabled: false },
  passkeys: [],
  email_mfa: false,
  recovery_codes_remaining: 0,
  trusted_devices: 0,
  identities: [],
  providers: [],
  ...extra,
});

describe("second sign-in step", () => {
  it("asks for the authenticator code after the password, and can switch method", async () => {
    let done = false;
    const calls = mockApi({
      "POST /api/auth/login/identify": () => ({ status: 200, body: flow("password") }),
      "POST /api/auth/login/password": () => ({ status: 200, body: { done: false, flow: flow("mfa", { methods: ["totp", "recovery"] }) } }),
      "POST /api/auth/login/mfa": (b) => {
        if ((b as { code: string }).code !== "123456") return problem(401, "invalid_code");
        done = true;
        return { status: 200, body: { done: true, redirect_to: "/account" } };
      },
      "GET /api/auth/session": () => (done ? signedIn(["pwd", "otp", "mfa"]) : problem(401, "unauthenticated")),
      "GET /api/account/security": () => ({ status: 200, body: overview({ mfa_enabled: true, totp: { enabled: true, since: now() } }) }),
    });
    const user = userEvent.setup();
    const { router } = renderAt("/login");
    await user.type(await screen.findByLabelText("Email address"), "taro@example.jp");
    await user.click(screen.getByRole("button", { name: /Continue/ }));
    await user.type(await screen.findByLabelText("Password"), "a long and unique passphrase");
    await user.click(screen.getByRole("button", { name: /Sign in/ }));

    expect(await screen.findByRole("heading", { name: "Two-step verification" })).toBeInTheDocument();
    const code = screen.getByLabelText("Verification code");
    expect(code).toHaveAttribute("autocomplete", "one-time-code");
    expect(code).toHaveAttribute("inputmode", "numeric");

    // Other methods are one click away.
    await user.click(screen.getByRole("button", { name: "Try another way" }));
    await user.click(within(screen.getByRole("list", { name: "Try another way" })).getByRole("button", { name: /Recovery code/ }));
    expect(screen.getByLabelText("Recovery code")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Try another way" }));
    await user.click(within(screen.getByRole("list", { name: "Try another way" })).getByRole("button", { name: /Authenticator app/ }));

    await user.type(screen.getByLabelText("Verification code"), "000000");
    await user.click(screen.getByRole("button", { name: /Verify/ }));
    expect(await screen.findByText("That code isn't right. Check it and try again.")).toBeInTheDocument();

    await user.type(screen.getByLabelText("Verification code"), "123456");
    await user.click(screen.getByLabelText(/Don't ask again on this browser/));
    await user.click(screen.getByRole("button", { name: /Verify/ }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/account"));
    expect(calls.filter((c) => c.key === "POST /api/auth/login/mfa").at(-1)?.body).toEqual({ method: "totp", code: "123456", remember_device: true });
    expect(await screen.findByText(/Password · Authenticator app · Two-step/)).toBeInTheDocument();
  });

  it("signs in with an emailed code instead of the password", async () => {
    const calls = mockApi({
      "POST /api/auth/login/identify": () => ({ status: 200, body: flow("password") }),
      "POST /api/auth/login/code/send": () => ({ status: 200, body: flow("email_code", { code_sent_at: now() }) }),
      "POST /api/auth/login/code": () => ({ status: 200, body: { done: true, redirect_to: "/somewhere" } }),
    });
    const go = vi.spyOn(nav, "hardNavigate").mockImplementation(() => {});
    const user = userEvent.setup();
    renderAt("/login");
    await user.type(await screen.findByLabelText("Email address"), "taro@example.jp");
    await user.click(screen.getByRole("button", { name: /Continue/ }));
    await user.click(await screen.findByRole("button", { name: /Email me a sign-in code instead/ }));
    expect(await screen.findByRole("heading", { name: "Check your email" })).toBeInTheDocument();
    // Resend is throttled for 30 s after sending.
    expect(screen.getByRole("button", { name: /Send a new code in \d+ s/ })).toBeDisabled();
    await user.type(screen.getByLabelText("Verification code"), "654321");
    await user.click(screen.getByRole("button", { name: /Verify/ }));
    await waitFor(() => expect(go).toHaveBeenCalledWith("/somewhere"));
    expect(calls.find((c) => c.key === "POST /api/auth/login/code")?.body).toEqual({ code: "654321" });
    go.mockRestore();
  });

  it("resumes an application's step-up and names the app", async () => {
    mockApi({
      "GET /api/auth/flow": () => ({ status: 200, body: flow("mfa", { methods: ["email", "recovery"], step_up: true }) }),
      "GET /api/auth/authorize/req_abcdefghijkl": () => ({
        status: 200,
        body: { client: { id: "clinic", name: "Clinic", logo_url: "", homepage_url: "" }, scopes: ["openid"], login_hint: "", prompt: [] },
      }),
      "POST /api/auth/login/code/send": () => ({ status: 200, body: flow("mfa", { methods: ["email", "recovery"], step_up: true, code_sent_at: now() }) }),
    });
    const user = userEvent.setup();
    renderAt("/login?auth_request=req_abcdefghijkl");
    expect(await screen.findByText("Clinic requires two-step verification.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Send code/ }));
    expect(await screen.findByLabelText("Verification code")).toBeInTheDocument();
  });
});

describe("security center", () => {
  it("confirms identity when asked, then sets up the authenticator app and shows recovery codes once", async () => {
    let confirmed = false;
    let enabled = false;
    const calls = mockApi({
      "GET /api/auth/session": () => signedIn(["pwd"]),
      "GET /api/account/security": () => ({ status: 200, body: overview(enabled ? { mfa_enabled: true, totp: { enabled: true, since: now() }, recovery_codes_remaining: 10 } : {}) }),
      "POST /api/account/totp": () =>
        confirmed ? { status: 200, body: { secret: "JBSWY3DPEHPK3PXP", uri: "otpauth://totp/Acme:taro?secret=JBSWY3DPEHPK3PXP&issuer=Acme" } } : problem(403, "reauthentication_required"),
      "POST /api/account/reauth": () => {
        confirmed = true;
        return { status: 200, body: { expires_at: now() } };
      },
      "POST /api/account/totp/confirm": () => {
        enabled = true;
        return { status: 200, body: { recovery_codes: Array.from({ length: 10 }, (_, i) => `AAAAA-BBBB${i}`) } };
      },
    });
    const user = userEvent.setup();
    renderAt("/account");
    expect(await screen.findByText("Two-step verification is off")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Set up" }));
    // The server wants a fresh confirmation first.
    const reauth = await screen.findByRole("dialog", { name: "Confirm it's you" });
    await user.type(within(reauth).getByLabelText("Password"), "a long and unique passphrase");
    await user.click(within(reauth).getByRole("button", { name: "Confirm" }));

    // …then the setup continues by itself.
    const setup = await screen.findByRole("dialog", { name: /Set up an authenticator app/ });
    expect(within(setup).getByRole("img", { name: /Scan this QR code/ })).toBeInTheDocument();
    expect(within(setup).getByTestId("totp-secret")).toHaveTextContent("JBSW Y3DP EHPK 3PXP");
    await user.type(within(setup).getByLabelText("6-digit code from the app"), "123456");
    await user.click(within(setup).getByRole("button", { name: "Turn on" }));

    const codes = await screen.findByRole("dialog", { name: "Save your recovery codes" });
    expect(within(codes).getAllByRole("listitem")).toHaveLength(10);
    const close = within(codes).getByRole("button", { name: "Close" });
    expect(close).toBeDisabled();
    await user.click(within(codes).getByLabelText("I've saved them"));
    await user.click(close);
    expect(await screen.findByText("Two-step verification is on")).toBeInTheDocument();
    expect(calls.filter((c) => c.key === "POST /api/account/totp")).toHaveLength(2); // retried after confirming
  });

  it("offers to continue to the application that required MFA", async () => {
    mockApi({
      "GET /api/auth/session": () => signedIn(["pwd"]),
      "GET /api/account/security": () => ({ status: 200, body: overview({ mfa_enabled: true, totp: { enabled: true, since: now() } }) }),
      "GET /api/auth/authorize/req_abcdefghijkl": () => ({
        status: 200,
        body: { client: { id: "clinic", name: "Clinic", logo_url: "", homepage_url: "" }, scopes: ["openid"], login_hint: "", prompt: [] },
      }),
    });
    const go = vi.spyOn(nav, "hardNavigate").mockImplementation(() => {});
    const user = userEvent.setup();
    renderAt("/account?mfa_required=req_abcdefghijkl");
    expect(await screen.findByText("Clinic requires two-step verification")).toBeInTheDocument();
    await user.click(await screen.findByRole("button", { name: /Continue to Clinic/ }));
    expect(go).toHaveBeenCalledWith("/oauth2/login?id=req_abcdefghijkl");
    go.mockRestore();
  });
});
