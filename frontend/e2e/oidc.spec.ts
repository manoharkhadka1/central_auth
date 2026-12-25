import { createHash, randomBytes } from "node:crypto";
import { execSync } from "node:child_process";
import { createServer, type Server } from "node:http";
import type { APIRequestContext, Page } from "@playwright/test";
import { createLocalJWKSet, decodeProtectedHeader, jwtVerify } from "jose";
import { expect, test } from "./fixtures";
import { linkIn, waitForMail } from "./mailpit";
import { totp } from "./totp";

/**
 * OpenID Connect in a real browser. A tiny local HTTP server is the relying
 * party's redirect target (registered loopback URIs are allowed outside
 * production, as RFC 8252 allows for native apps); the test then exchanges
 * the code and verifies the ID token with an independent JOSE library
 * against the published JWKS.
 *
 * Test apps are registered with authctl inside the running stack; override
 * E2E_AUTHCTL for the production image (see `make e2e-up`).
 */
const ISSUER = process.env.E2E_PORTAL_URL ?? "https://id.localhost";
const AUTHCTL =
  process.env.E2E_AUTHCTL ?? "docker compose -f ../deploy/compose.yml -f ../deploy/compose.dev.yml exec -T authd go run ./cmd/authctl";
const RP_PORT = Number(process.env.E2E_RP_PORT ?? 47123);
const RP = `http://127.0.0.1:${RP_PORT}`;
const REDIRECT = `${RP}/callback`;
const POST_LOGOUT = `${RP}/bye`;

const runId = `${Date.now()}${Math.floor(Math.random() * 1e4)}`;
const email = `oidc.${runId}@example.jp`;
const password = `indigo harbour ${runId} lights`;

test.describe.configure({ mode: "serial" });

function authctl(args: string[]) {
  execSync(`${AUTHCTL} ${args.join(" ")}`, { stdio: "pipe", timeout: 180_000 });
}

function ensureApp(id: string, name: string, extra: string[] = []) {
  const uris = ["--redirect-uri", REDIRECT, "--post-logout-uri", POST_LOGOUT];
  try {
    authctl(["apps", "create", "--id", id, "--name", `'${name}'`, "--type", "spa", ...uris, ...extra]);
  } catch (e) {
    const out = String((e as { stderr?: Buffer }).stderr ?? e);
    if (!out.includes("already exists")) throw new Error(`authctl failed: ${out}`, { cause: e });
    authctl(["apps", "set-uris", id, ...uris]); // keep URIs in step with this file
  }
}

function pkce() {
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  return { verifier, challenge, state: randomBytes(12).toString("base64url"), nonce: randomBytes(12).toString("base64url") };
}

function authorizeURL(clientId: string, p: ReturnType<typeof pkce>, extra: Record<string, string> = {}) {
  const q = new URLSearchParams({
    client_id: clientId,
    response_type: "code",
    redirect_uri: REDIRECT,
    scope: "openid profile email",
    state: p.state,
    nonce: p.nonce,
    code_challenge: p.challenge,
    code_challenge_method: "S256",
    ...extra,
  });
  return `${ISSUER}/oauth2/authorize?${q}`;
}

/** Runs `action` and waits for the browser to land on the RP (code/state/iss). */
async function reachRP(page: Page, prefix: string, action: () => Promise<unknown>): Promise<URL> {
  await action();
  await page.waitForURL((u) => u.href.startsWith(prefix));
  return new URL(page.url());
}

async function arriveAtRP(page: Page, p: ReturnType<typeof pkce>, action: () => Promise<unknown>) {
  const u = await reachRP(page, REDIRECT, action);
  expect(u.searchParams.get("state")).toBe(p.state);
  expect(u.searchParams.get("iss")).toBe(ISSUER); // RFC 9207
  return u.searchParams;
}

async function exchange(request: APIRequestContext, clientId: string, code: string, p: ReturnType<typeof pkce>) {
  const res = await request.post(`${ISSUER}/oauth2/token`, {
    form: { grant_type: "authorization_code", code, redirect_uri: REDIRECT, client_id: clientId, code_verifier: p.verifier },
  });
  expect(res.status(), await res.text()).toBe(200);
  const body = (await res.json()) as { id_token: string; access_token: string; token_type: string };
  const jwks = createLocalJWKSet(await (await request.get(`${ISSUER}/oauth2/jwks`)).json());
  const { payload } = await jwtVerify(body.id_token, jwks, { issuer: ISSUER, audience: clientId });
  expect(payload.nonce).toBe(p.nonce);
  return { ...body, claims: payload };
}

let rpServer: Server;

test.beforeAll(async ({ request }) => {
  // The relying party: any page it serves is a stub.
  rpServer = createServer((_, res) => {
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end("<!doctype html><title>RP</title>relying party");
  });
  await new Promise<void>((resolve) => rpServer.listen(RP_PORT, "127.0.0.1", resolve));

  ensureApp("e2e-rp", "E2E RP");
  ensureApp("e2e-partner", "E2E Partner", ["--consent"]);
  ensureApp("e2e-mfa", "E2E Clinic", ["--require-mfa"]);

  // A verified account, created through the public API (and real email).
  const reg = await request.post(`${ISSUER}/api/auth/registration`, { data: { email, password, name: "OIDC Tester", locale: "en" } });
  expect(reg.status()).toBe(202);
  const token = new URL(linkIn((await waitForMail(request, email, /Confirm your email/)).text)).hash.replace("#token=", "");
  expect((await request.post(`${ISSUER}/api/auth/email-verification`, { data: { token } })).status()).toBe(200);
});

test.afterAll(async () => {
  await new Promise((resolve) => rpServer.close(resolve));
});

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => window.localStorage.setItem("ca.lang", "en"));
});

test("authorization code + PKCE: sign in for an app, verified ID token", async ({ page, request }) => {
  const p = pkce();
  await page.goto(authorizeURL("e2e-rp", p, { login_hint: email }));
  await expect(page.getByText("Sign in to continue to E2E RP")).toBeVisible();
  await expect(page.getByLabel("Email address")).toHaveValue(email); // login_hint
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.getByLabel("Password", { exact: true }).fill(password);
  const params = await arriveAtRP(page, p, () => page.getByRole("button", { name: "Sign in" }).click());
  const tokens = await exchange(request, "e2e-rp", params.get("code")!, p);
  expect(tokens.token_type).toBe("Bearer");
  expect(tokens.claims.email).toBe(email);
  expect(tokens.claims.sid).toBeTruthy();
  expect(decodeProtectedHeader(tokens.id_token).alg).toBe("RS256");

  const info = await request.get(`${ISSUER}/oauth2/userinfo`, { headers: { Authorization: `Bearer ${tokens.access_token}` } });
  expect(info.status()).toBe(200);
  expect((await info.json()).email).toBe(email);
});

test("single sign-on: the next app request needs no login (prompt=none)", async ({ page }) => {
  await page.goto(`${ISSUER}/login`);
  await page.getByLabel("Email address").fill(email);
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).toHaveURL(/\/account$/);

  const p = pkce();
  const params = await arriveAtRP(page, p, () => page.goto(authorizeURL("e2e-rp", p, { prompt: "none" })));
  expect(params.get("code")).toBeTruthy();
});

test("third-party app: consent screen, remembered approval, and denial", async ({ page, request }) => {
  const p = pkce();
  await page.goto(authorizeURL("e2e-partner", p));
  // Not signed in in this context: sign in first, then consent.
  await page.getByLabel("Email address").fill(email);
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();

  await expect(page.getByRole("heading", { name: "E2E Partner wants to access your account" })).toBeVisible();
  await expect(page.getByText("See your email address")).toBeVisible();
  const params = await arriveAtRP(page, p, () => page.getByRole("button", { name: "Allow" }).click());
  await exchange(request, "e2e-partner", params.get("code")!, p);

  // Approved before: straight through.
  const p2 = pkce();
  expect((await arriveAtRP(page, p2, () => page.goto(authorizeURL("e2e-partner", p2)))).get("code")).toBeTruthy();

  // prompt=consent asks again; denying reaches the app as access_denied.
  const p3 = pkce();
  await page.goto(authorizeURL("e2e-partner", p3, { prompt: "consent" }));
  const denied = await arriveAtRP(page, p3, () => page.getByRole("button", { name: "Deny" }).click());
  expect(denied.get("error")).toBe("access_denied");
});

test("app-initiated logout: confirmation without id_token_hint, immediate with it", async ({ page, request }) => {
  // Sign in via the app to obtain an ID token.
  const p = pkce();
  await page.goto(authorizeURL("e2e-rp", p));
  await page.getByLabel("Email address").fill(email);
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.getByLabel("Password", { exact: true }).fill(password);
  const signedIn = await arriveAtRP(page, p, () => page.getByRole("button", { name: "Sign in" }).click());
  const tokens = await exchange(request, "e2e-rp", signedIn.get("code")!, p);

  // Without a hint: the user must confirm (a link alone cannot sign them out).
  const q = new URLSearchParams({ client_id: "e2e-rp", post_logout_redirect_uri: POST_LOGOUT, state: "s1" });
  await page.goto(`${ISSUER}/oauth2/end_session?${q}`);
  await expect(page.getByRole("heading", { name: "Sign out?" })).toBeVisible();
  await expect(page.getByText(/E2E RP asked to sign you out/)).toBeVisible();
  await page.getByRole("button", { name: "Stay signed in" }).click();
  await expect(page).toHaveURL(/\/account$/);

  // With a valid hint: immediate, back to the app with its state.
  const q2 = new URLSearchParams({ id_token_hint: tokens.id_token, post_logout_redirect_uri: POST_LOGOUT, state: "s2" });
  const bye = await reachRP(page, POST_LOGOUT, () => page.goto(`${ISSUER}/oauth2/end_session?${q2}`));
  expect(bye.searchParams.get("state")).toBe("s2");

  // Signed out: an app asking silently now gets login_required.
  const p2 = pkce();
  const silent = await arriveAtRP(page, p2, () => page.goto(authorizeURL("e2e-rp", p2, { prompt: "none" })));
  expect(silent.get("error")).toBe("login_required");
});

test("an app that requires MFA: set up a second factor, then the session is stepped up", async ({ page, request }) => {
  // A separate account: the others here must stay password-only.
  const mfaEmail = `oidc.mfa.${runId}@example.jp`;
  expect((await request.post(`${ISSUER}/api/auth/registration`, { data: { email: mfaEmail, password, name: "Step Up", locale: "en" } })).status()).toBe(202);
  const token = new URL(linkIn((await waitForMail(request, mfaEmail, /Confirm your email/)).text)).hash.replace("#token=", "");
  expect((await request.post(`${ISSUER}/api/auth/email-verification`, { data: { token } })).status()).toBe(200);

  const p = pkce();
  await page.goto(authorizeURL("e2e-mfa", p, { login_hint: mfaEmail }));
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();

  // No second factor yet: the account page explains and offers setup.
  await expect(page).toHaveURL(/\/account\?mfa_required=/);
  await expect(page.getByText("E2E Clinic requires two-step verification")).toBeVisible();
  const proceed = page.getByRole("button", { name: "Continue to E2E Clinic" });
  await expect(proceed).toBeDisabled();
  await page.getByRole("button", { name: "Set up" }).click();
  const setup = page.getByRole("dialog", { name: /Set up an authenticator app/ });
  const secret = (await setup.getByTestId("totp-secret").textContent())!.replace(/\s/g, "");
  await setup.getByLabel("6-digit code from the app").fill(totp(secret));
  await setup.getByRole("button", { name: "Turn on" }).click();
  const codes = page.getByRole("dialog", { name: "Save your recovery codes" });
  await codes.getByLabel("I've saved them").check();
  await codes.getByRole("button", { name: "Close" }).click();

  // Continue: the provider asks this session for the second step.
  await proceed.click();
  await expect(page.getByText("E2E Clinic requires two-step verification.")).toBeVisible();
  await page.getByLabel("Verification code").fill(totp(secret, 1));
  const params = await arriveAtRP(page, p, () => page.getByRole("button", { name: "Verify" }).click());
  const tokens = await exchange(request, "e2e-mfa", params.get("code")!, p);
  expect(tokens.claims.amr).toEqual(expect.arrayContaining(["pwd", "otp", "mfa"]));
});

test("sign in to an app with LINE: back at the app with a code, amr fed, line_user_id", async ({ page, request }) => {
  const p = pkce();
  const lineSub = `U${runId}app`;
  await page.goto(authorizeURL("e2e-rp", p));
  await expect(page.getByText("Sign in to continue to E2E RP")).toBeVisible();
  await page.getByRole("button", { name: "Continue with LINE" }).click();
  await expect(page).toHaveURL(/^https:\/\/idp\./);
  await page.getByLabel("Subject").fill(lineSub);
  await page.getByLabel("Name").fill("App LINE User");
  await page.getByRole("button", { name: "Sign in" }).click();
  // New to us: create the account, then straight on to the app.
  await expect(page.getByRole("heading", { name: "Continue with LINE" })).toBeVisible();
  const params = await arriveAtRP(page, p, () => page.getByRole("button", { name: /Create account/ }).click());
  const tokens = await exchange(request, "e2e-rp", params.get("code")!, p);
  expect(tokens.claims.amr).toEqual(["fed"]);
  expect(tokens.claims.line_user_id).toBe(lineSub);
  expect(tokens.claims.email).toBeUndefined();
});
