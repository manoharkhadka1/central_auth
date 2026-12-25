import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { initI18n, setLanguage } from "@ca/i18n";
import { mockApi, renderAt } from "../test/harness";

vi.mock("../lib/nav", () => ({ hardNavigate: vi.fn() }));
import { hardNavigate } from "../lib/nav";

const REQ = "req_abcdefghijkl";
const info = {
  client: { id: "partner", name: "Partner App", logo_url: "", homepage_url: "" },
  scopes: ["openid", "profile", "email"],
  login_hint: "hint@example.jp",
  prompt: [],
};
const sessionBody = {
  user: { id: "u1", email: "taro@example.jp", email_verified: true, name: "Taro", locale: "en", created_at: new Date().toISOString() },
  session: {
    id: "s1",
    created_at: new Date().toISOString(),
    auth_time: new Date().toISOString(),
    idle_expires_at: new Date().toISOString(),
    expires_at: new Date().toISOString(),
    amr: ["pwd"],
  },
};
const flow = (email: string) => ({
  status: 200,
  body: { step: "password", email, return_to: `/oauth2/login?id=${REQ}`, expires_at: new Date().toISOString() },
});

beforeAll(() => {
  initI18n();
});
beforeEach(() => {
  setLanguage("en");
  vi.mocked(hardNavigate).mockClear();
});

describe("signing in for an application", () => {
  it("names the app, prefills login_hint, and continues at the provider", async () => {
    const calls = mockApi({
      [`GET /api/auth/authorize/${REQ}`]: () => ({ status: 200, body: info }),
      "POST /api/auth/login/identify": (b) => flow((b as { email: string }).email),
      "POST /api/auth/login/password": () => ({ status: 200, body: { done: true, redirect_to: `/oauth2/login?id=${REQ}` } }),
    });
    const user = userEvent.setup();
    renderAt(`/login?auth_request=${REQ}`);

    expect(await screen.findByText("Sign in to continue to Partner App")).toBeInTheDocument();
    expect(screen.getByLabelText("Email address")).toHaveValue("hint@example.jp");
    await user.click(screen.getByRole("button", { name: /Continue/ }));
    await user.type(await screen.findByLabelText("Password", { selector: "input" }), "a long passphrase here");
    await user.click(screen.getByRole("button", { name: /Sign in/ }));

    await waitFor(() => expect(hardNavigate).toHaveBeenCalledWith(`/oauth2/login?id=${REQ}`));
    expect(calls.find((c) => c.key === "POST /api/auth/login/identify")?.body).toEqual({
      email: "hint@example.jp",
      return_to: `/oauth2/login?id=${REQ}`,
    });
  });

  it("does not skip the form when already signed in (the provider asked for a login)", async () => {
    mockApi({
      [`GET /api/auth/authorize/${REQ}`]: () => ({ status: 200, body: info }),
      "GET /api/auth/session": () => ({ status: 200, body: sessionBody }),
    });
    renderAt(`/login?auth_request=${REQ}`);
    expect(await screen.findByText("Sign in to continue to Partner App")).toBeInTheDocument();
    expect(screen.getByLabelText("Email address")).toBeInTheDocument();
    expect(hardNavigate).not.toHaveBeenCalled();
  });

  it("explains an expired request", async () => {
    mockApi({ [`GET /api/auth/authorize/${REQ}`]: () => ({ status: 404, body: { code: "authorize_request_not_found", status: 404 } }) });
    renderAt(`/login?auth_request=${REQ}`);
    expect(await screen.findByText(/This sign-in request has expired/)).toBeInTheDocument();
  });
});

describe("consent", () => {
  it("lists the scopes for the signed-in user and records the decision", async () => {
    const calls = mockApi({
      [`GET /api/auth/authorize/${REQ}`]: () => ({ status: 200, body: { ...info, scopes: ["openid", "email", "offline_access"] } }),
      "GET /api/auth/session": () => ({ status: 200, body: sessionBody }),
      [`POST /api/auth/authorize/${REQ}/consent`]: () => ({ status: 200, body: { redirect_to: `/oauth2/login?id=${REQ}` } }),
    });
    const user = userEvent.setup();
    renderAt(`/consent?auth_request=${REQ}`);

    expect(await screen.findByRole("heading", { name: "Partner App wants to access your account" })).toBeInTheDocument();
    expect(screen.getByText("taro@example.jp")).toBeInTheDocument();
    expect(screen.getByText("See your email address")).toBeInTheDocument();
    expect(screen.getByText("Stay signed in while you're away")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Allow" }));
    await waitFor(() => expect(hardNavigate).toHaveBeenCalledWith(`/oauth2/login?id=${REQ}`));
    expect(calls.find((c) => c.key === `POST /api/auth/authorize/${REQ}/consent`)?.body).toEqual({ approve: true });
  });

  it("sends signed-out visitors to sign in first", async () => {
    mockApi({ [`GET /api/auth/authorize/${REQ}`]: () => ({ status: 200, body: info }) });
    const { router } = renderAt(`/consent?auth_request=${REQ}`);
    await waitFor(() => expect(router.state.location.pathname).toBe("/login"));
    expect(router.state.location.search).toEqual({ auth_request: REQ });
  });
});

describe("application-initiated logout", () => {
  it("asks for confirmation, then signs out and returns to the app", async () => {
    const calls = mockApi({
      "GET /api/auth/logout-requests/lr_abcdefghij": () => ({ status: 200, body: { client: info.client } }),
      "POST /api/auth/logout-requests/lr_abcdefghij": () => ({ status: 200, body: { redirect_to: "https://partner.example/bye?state=x" } }),
    });
    const user = userEvent.setup();
    renderAt("/logout?request=lr_abcdefghij");
    expect(await screen.findByText(/Partner App asked to sign you out/)).toBeInTheDocument();
    expect(calls.some((c) => c.key.startsWith("POST"))).toBe(false);
    await user.click(screen.getByRole("button", { name: "Sign out" }));
    await waitFor(() => expect(hardNavigate).toHaveBeenCalledWith("https://partner.example/bye?state=x"));
  });

  it("shows the signed-out page", async () => {
    mockApi({});
    renderAt("/logged-out");
    expect(await screen.findByRole("heading", { name: "You're signed out" })).toBeInTheDocument();
  });
});
