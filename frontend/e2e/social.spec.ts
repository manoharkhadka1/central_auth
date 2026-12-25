import type { APIRequestContext, Page } from "@playwright/test";
import { execSync } from "node:child_process";
import { expect, test } from "./fixtures";
import { linkIn, waitForMail } from "./mailpit";

/**
 * Sign-in with Google, Microsoft and LINE, against the mock providers
 * (cmd/mockidp at https://idp.id.localhost). The browser really leaves for
 * the provider's origin and comes back through the callback; Central Auth
 * really redeems the code (with PKCE) and verifies the provider's ID token
 * (LINE: HS256 with the channel secret; Microsoft: per-tenant issuer).
 */

const ISSUER = process.env.E2E_PORTAL_URL ?? "https://id.localhost";
const IDP = process.env.E2E_IDP_URL ?? "https://idp.id.localhost";
const AUTHCTL =
  process.env.E2E_AUTHCTL ?? "docker compose -f ../deploy/compose.yml -f ../deploy/compose.dev.yml exec -T authd go run ./cmd/authctl";
let seq = 0;
const uid = () => `${Date.now()}${Math.floor(Math.random() * 1e4)}${seq++}`;

test.describe.configure({ mode: "serial" });

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => window.localStorage.setItem("ca.lang", "en"));
});

/** Fill in the mock provider's sign-in page. */
async function atProvider(page: Page, who: { sub: string; name?: string; email?: string; verified?: boolean }) {
  await expect(page).toHaveURL(new RegExp(`^${IDP}/`));
  await page.getByLabel("Subject").fill(who.sub);
  await page.getByLabel("Name").fill(who.name ?? "");
  await page.getByLabel("Email", { exact: true }).fill(who.email ?? "");
  if (who.verified) await page.getByLabel("Email verified").check();
  await page.getByRole("button", { name: "Sign in" }).click();
}

async function newUser(request: APIRequestContext) {
  const id = uid();
  const email = `social.${id}@example.jp`;
  const password = `amber canal ${id} evening`;
  expect((await request.post(`${ISSUER}/api/auth/registration`, { data: { email, password, name: "Social Tester", locale: "en" } })).status()).toBe(202);
  const token = new URL(linkIn((await waitForMail(request, email, /Confirm your email/)).text)).hash.replace("#token=", "");
  expect((await request.post(`${ISSUER}/api/auth/email-verification`, { data: { token } })).status()).toBe(200);
  return { email, password };
}

test("Google: a new account owning the verified address", async ({ page }) => {
  const email = `google.${uid()}@example.jp`;
  await page.goto("/login");
  await page.getByRole("button", { name: "Continue with Google" }).click();
  await atProvider(page, { sub: `g-${uid()}`, name: "Hana Google", email, verified: true });
  await expect(page).toHaveURL(/\/account$/);
  await expect(page.getByText(email).first()).toBeVisible();
  await expect(page.getByText("Google / Microsoft / LINE", { exact: true })).toBeVisible(); // how this session signed in
  await expect(page.getByRole("list", { name: "Connected accounts" }).getByRole("button", { name: "Disconnect: Google" })).toBeVisible();
});

test("LINE: sign in to an existing account to connect it, then LINE opens it", async ({ page, request }) => {
  const { email, password } = await newUser(request);
  const lineSub = `U${uid()}`;
  await page.goto("/login");
  await page.getByRole("button", { name: "Continue with LINE" }).click();
  await atProvider(page, { sub: lineSub, name: "ライン 太郎" }); // LINE usually shares no email
  await expect(page.getByRole("heading", { name: "Continue with LINE" })).toBeVisible();
  await expect(page.getByText("Signed in to LINE as ライン 太郎")).toBeVisible();

  await page.getByRole("button", { name: "Sign in to connect" }).click();
  await expect(page.getByText(/Sign in to connect your LINE account/)).toBeVisible();
  await page.getByLabel("Email address").fill(email);
  await page.getByRole("button", { name: /^Continue$/ }).click();
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).toHaveURL(/\/account$/);
  await expect(page.getByRole("list", { name: "Connected accounts" }).getByText(/ライン 太郎/)).toBeVisible();
  await waitForMail(request, email, /Security settings changed/); // the owner is told

  // Next time, LINE signs straight in to that account.
  await page.getByRole("button", { name: "Sign out" }).click();
  await page.getByRole("button", { name: "Continue with LINE" }).click();
  await atProvider(page, { sub: lineSub });
  await expect(page).toHaveURL(/\/account$/);
  await expect(page.getByText(email)).toBeVisible();
});

test("LINE: a new account without an email address", async ({ page }) => {
  await page.goto("/login");
  await page.getByRole("button", { name: "Continue with LINE" }).click();
  await atProvider(page, { sub: `U${uid()}`, name: "予約 花子" });
  await page.getByRole("button", { name: /Create account/ }).click();
  await expect(page).toHaveURL(/\/account$/);
  await expect(page.getByText("No email address")).toBeVisible();
  await expect(page.getByRole("heading", { name: /予約 花子/ })).toBeVisible();
});

test("connect Microsoft from the account page, then disconnect it", async ({ page, request }) => {
  const { email, password } = await newUser(request);
  await page.goto("/login");
  await page.getByLabel("Email address").fill(email);
  await page.getByRole("button", { name: /^Continue$/ }).click();
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).toHaveURL(/\/account$/);

  const list = page.getByRole("list", { name: "Connected accounts" });
  await list.getByRole("button", { name: "Connect: Microsoft" }).click();
  await atProvider(page, { sub: `oid-${uid()}`, name: "Work Account", email: "someone@corp.example" });
  await expect(page).toHaveURL(/\/account\?connected=microsoft$/);
  await expect(page.getByText("Microsoft is now connected.")).toBeVisible();
  await list.getByRole("button", { name: "Disconnect: Microsoft" }).click();
  await page.getByRole("dialog", { name: "Disconnect Microsoft?" }).getByRole("button", { name: "Disconnect" }).click();
  await expect(list.getByRole("button", { name: "Connect: Microsoft" })).toBeVisible();
});

test("LINE LIFF: the app's backend exchanges a LINE ID token for tokens (RFC 8693)", async ({ request }) => {
  const appID = "e2e-liff";
  let secret = "";
  try {
    const out = execSync(`${AUTHCTL} apps create --id ${appID} --name 'E2E LIFF' --type web --redirect-uri https://liff.example/cb --line-exchange --refresh-tokens`, {
      stdio: "pipe",
      timeout: 180_000,
    }).toString();
    secret = out.match(/cs_[A-Za-z0-9_-]+/)?.[0] ?? "";
  } catch (e) {
    if (!String((e as { stderr?: Buffer }).stderr ?? e).includes("already exists")) throw e;
  }
  if (!secret) {
    const out = execSync(`${AUTHCTL} apps add-secret ${appID}`, { stdio: "pipe", timeout: 180_000 }).toString();
    secret = out.match(/cs_[A-Za-z0-9_-]+/)?.[0] ?? "";
  }
  expect(secret, "client secret").toBeTruthy();

  // What liff.getIDToken() would return (the mock signs it like LINE: ES256).
  const lineSub = `U${uid()}`;
  const minted = await request.post(`${IDP}/line/liff-token`, { form: { sub: lineSub, name: "LIFF User" } });
  const { id_token } = (await minted.json()) as { id_token: string };

  const res = await request.post(`${ISSUER}/oauth2/token`, {
    form: {
      grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
      subject_token: id_token,
      subject_token_type: "urn:ietf:params:oauth:token-type:id_token",
    },
    headers: { Authorization: `Basic ${Buffer.from(`${appID}:${secret}`).toString("base64")}` },
  });
  expect(res.status(), await res.text()).toBe(200);
  const tokens = (await res.json()) as { access_token: string; refresh_token: string };
  expect(tokens.refresh_token).toMatch(/^car_/);
  const info = await request.get(`${ISSUER}/oauth2/userinfo`, { headers: { Authorization: `Bearer ${tokens.access_token}` } });
  const claims = (await info.json()) as Record<string, unknown>;
  expect(claims.line_user_id).toBe(lineSub);
  expect(claims.name).toBe("LIFF User");
});
