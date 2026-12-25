import type { APIRequestContext, BrowserContext, Page } from "@playwright/test";
import { expect, test } from "./fixtures";
import { linkIn, waitForMail } from "./mailpit";
import { totp } from "./totp";

/**
 * Passkeys, authenticator apps, recovery codes and emailed codes in a real
 * browser. Passkeys use Chrome's virtual authenticator (CDP WebAuthn domain):
 * a resident, user-verifying platform authenticator, i.e. a real passkey
 * ceremony against the real relying party (origin and RP ID checks included).
 */

const ISSUER = process.env.E2E_PORTAL_URL ?? "https://id.localhost";
let seq = 0;

async function newUser(request: APIRequestContext, label: string) {
  const id = `${Date.now()}${Math.floor(Math.random() * 1e4)}${seq++}`;
  const email = `${label}.${id}@example.jp`;
  const password = `saffron lantern ${id} rivers`;
  const reg = await request.post(`${ISSUER}/api/auth/registration`, { data: { email, password, name: "MFA Tester", locale: "en" } });
  expect(reg.status()).toBe(202);
  const token = new URL(linkIn((await waitForMail(request, email, /Confirm your email/)).text)).hash.replace("#token=", "");
  expect((await request.post(`${ISSUER}/api/auth/email-verification`, { data: { token } })).status()).toBe(200);
  return { email, password };
}

async function passwordStep(page: Page, email: string, password: string) {
  await page.goto("/login");
  const change = page.getByRole("button", { name: "Use a different email" });
  const field = page.getByLabel("Email address");
  await expect(change.or(field)).toBeVisible();
  if (await change.isVisible()) await change.click();
  await field.fill(email);
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
}

async function signOut(page: Page) {
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/login/);
}

async function virtualAuthenticator(context: BrowserContext, page: Page) {
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return { cdp, authenticatorId };
}

/** Recovery codes dialog: read the codes, acknowledge, close. */
async function saveRecoveryCodes(page: Page): Promise<string[]> {
  const dialog = page.getByRole("dialog", { name: "Save your recovery codes" });
  await expect(dialog).toBeVisible();
  const codes = await dialog.getByRole("listitem").allTextContents();
  expect(codes).toHaveLength(10);
  await dialog.getByLabel("I've saved them").check();
  await dialog.getByRole("button", { name: "Close" }).click();
  await expect(dialog).toBeHidden();
  return codes;
}

test.describe.configure({ mode: "serial" });

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => window.localStorage.setItem("ca.lang", "en"));
});

test("passkey: add one, sign in without an email, and as the second step", async ({ page, context, request }) => {
  const { email, password } = await newUser(request, "passkey");
  const { cdp, authenticatorId } = await virtualAuthenticator(context, page);

  await passwordStep(page, email, password);
  await expect(page).toHaveURL(/\/account$/);
  await expect(page.getByText("Two-step verification is off")).toBeVisible();

  await page.getByRole("button", { name: "Add a passkey" }).click();
  await saveRecoveryCodes(page);
  await expect(page.getByText("Two-step verification is on")).toBeVisible();
  const list = page.getByRole("list", { name: "Passkeys" });
  await expect(list.getByRole("listitem")).toHaveCount(1);
  const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
  expect(credentials).toHaveLength(1);
  expect(credentials[0]!.isResidentCredential).toBe(true); // a discoverable passkey
  expect(credentials[0]!.rpId).toBe(new URL(ISSUER).hostname);

  // Username-less via autofill (conditional UI): the email field offers the
  // passkey. The virtual authenticator approves at once (a person would pick
  // it from the autofill list), so simply opening /login signs in.
  await signOut(page);
  await page.goto("/login");
  await expect(page).toHaveURL(/\/account$/);
  await expect(page.getByText("Passkey · Two-step")).toBeVisible();

  // Browsers without conditional UI use the button instead.
  await page.addInitScript(() => {
    PublicKeyCredential.isConditionalMediationAvailable = async () => false;
  });
  await page.reload(); // init scripts apply to new documents; sign-out is an in-app navigation
  await signOut(page);
  await page.goto("/login");
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(page).toHaveURL(/\/account$/);
  await expect(page.getByText("Passkey · Two-step")).toBeVisible();

  // With a passkey enrolled, a password alone is no longer enough.
  await signOut(page);
  await passwordStep(page, email, password);
  await expect(page.getByRole("heading", { name: "Two-step verification" })).toBeVisible();
  await page.getByRole("button", { name: "Use your passkey" }).click();
  await expect(page).toHaveURL(/\/account$/);
  await expect(page.getByText("Password · Passkey · Two-step")).toBeVisible();

  // Remove it (sign-in was just now, so no extra confirmation is needed).
  await list.getByRole("button", { name: /^Remove:/ }).click();
  await page.getByRole("dialog", { name: "Remove this passkey?" }).getByRole("button", { name: "Remove" }).click();
  await expect(page.getByText("Two-step verification is off")).toBeVisible();
});

test("authenticator app: set up, required at sign-in, recovery code, remembered browser", async ({ page, request }) => {
  const { email, password } = await newUser(request, "totp");
  await passwordStep(page, email, password);
  await expect(page).toHaveURL(/\/account$/);

  await page.getByRole("button", { name: "Set up" }).click();
  const setup = page.getByRole("dialog", { name: /Set up an authenticator app/ });
  await expect(setup.getByRole("img", { name: /Scan this QR code/ })).toBeVisible();
  const secret = (await setup.getByTestId("totp-secret").textContent())!.replace(/\s/g, "");
  await setup.getByLabel("6-digit code from the app").fill(totp(secret));
  await setup.getByRole("button", { name: "Turn on" }).click();
  const codes = await saveRecoveryCodes(page);
  await expect(page.getByText("Two-step verification is on")).toBeVisible();
  // The owner is told.
  await waitForMail(request, email, /Security settings changed/);

  await signOut(page);
  await passwordStep(page, email, password);
  await expect(page.getByRole("heading", { name: "Two-step verification" })).toBeVisible();
  // The enrolment code cannot be replayed; the next one works.
  await page.getByLabel("Verification code").fill(totp(secret, 1));
  await page.getByRole("button", { name: "Verify" }).click();
  await expect(page).toHaveURL(/\/account$/);
  await expect(page.getByText("Password · Authenticator app · Two-step")).toBeVisible();

  // Lost phone: a recovery code, and remember this browser.
  await signOut(page);
  await passwordStep(page, email, password);
  await page.getByRole("button", { name: "Try another way" }).click();
  await page.getByRole("button", { name: "Recovery code" }).click();
  await page.getByLabel("Recovery code").fill(codes[0]!.toLowerCase());
  await page.getByLabel("Don't ask again on this browser for 30 days").check();
  await page.getByRole("button", { name: "Verify" }).click();
  await expect(page).toHaveURL(/\/account$/);
  await expect(page.getByText("9 left")).toBeVisible();

  // This browser is remembered: the password is enough here.
  await signOut(page);
  await passwordStep(page, email, password);
  await expect(page).toHaveURL(/\/account$/);
  await expect(page.getByText("1 browser(s)")).toBeVisible();
});

test("sign in with an emailed code instead of a password", async ({ page, request }) => {
  const { email } = await newUser(request, "code");
  await page.goto("/login");
  await page.getByLabel("Email address").fill(email);
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.getByRole("button", { name: "Email me a sign-in code instead" }).click();
  await expect(page.getByRole("heading", { name: "Check your email" })).toBeVisible();
  const mail = await waitForMail(request, email, /is your .* code/);
  const code = mail.subject.match(/\d{6}/)![0];
  await page.getByLabel("Verification code").fill(code);
  await page.getByRole("button", { name: "Verify" }).click();
  await expect(page).toHaveURL(/\/account$/);
  await expect(page.getByText("Email code", { exact: true })).toBeVisible();
});
