import type { Page } from "@playwright/test";
import { expect, test } from "./fixtures";
import { linkIn, waitForMail } from "./mailpit";

// A unique account per run; the passphrase is unique enough to pass the real
// breached-password check.
const runId = `${Date.now()}${Math.floor(Math.random() * 1e4)}`;
const email = `e2e.${runId}@example.jp`;
const name = "E2E Tester";
const password = `violet aurora ${runId} over kyoto`;
const newPassword = `teal lanterns ${runId} at dawn`;

test.describe.configure({ mode: "serial" });

async function setEnglish(page: Page) {
  // Language is a UI preference in localStorage; set it before the app boots.
  await page.addInitScript(() => window.localStorage.setItem("ca.lang", "en"));
}

async function signIn(page: Page, pw: string, who = email) {
  await page.goto("/login");
  // The page resumes an unfinished flow at the password step; start over.
  const change = page.getByRole("button", { name: "Use a different email" });
  const emailField = page.getByLabel("Email address");
  await expect(change.or(emailField)).toBeVisible();
  if (await change.isVisible()) await change.click();
  await emailField.fill(who);
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.getByLabel("Password", { exact: true }).fill(pw);
  await page.getByRole("button", { name: "Sign in" }).click();
}

test("register → verify email → sign in → sign out", async ({ page, request, context }) => {
  await setEnglish(page);

  await page.goto("/register");
  await page.getByLabel("Full name").fill(name);
  await page.getByLabel("Email address").fill(email);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page.getByRole("heading", { name: "Check your inbox" })).toBeVisible();

  // Signing in before verifying is refused (after the password is proven).
  await signIn(page, password);
  await expect(page.getByText("Please confirm your email address before signing in.")).toBeVisible();

  const mail = await waitForMail(request, email, /Confirm your email/);
  const link = linkIn(mail.text);
  expect(new URL(link).pathname).toBe("/verify-email");

  await page.goto(link);
  await expect(page.getByRole("heading", { name: "Email confirmed" })).toBeVisible();
  // The token never lingers in the address bar.
  await expect.poll(() => new URL(page.url()).hash).toBe("");

  // Re-using the link fails. (Leave the page first: /verify-email → its own
  // #fragment would be a same-document navigation, not a fresh load.)
  await page.goto("about:blank");
  await page.goto(link);
  await expect(page.getByRole("heading", { name: "This link didn't work" })).toBeVisible();

  await signIn(page, password);
  await expect(page).toHaveURL(/\/account$/);
  await expect(page.getByRole("heading", { name: `Hello, ${name}` })).toBeVisible();
  await expect(page.getByText("Verified")).toBeVisible();

  // The session cookie is a hardened __Host- cookie the page cannot read.
  const cookie = (await context.cookies()).find((c) => c.name === "__Host-ca_sid");
  expect(cookie).toMatchObject({ httpOnly: true, secure: true, sameSite: "Lax", path: "/" });
  expect(await page.evaluate(() => document.cookie)).not.toContain("ca_sid");

  // Survives a reload.
  await page.reload();
  await expect(page.getByRole("heading", { name: `Hello, ${name}` })).toBeVisible();

  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/login/);
  await page.goto("/account");
  await expect(page).toHaveURL(/\/login\?return_to=%2Faccount/);
});

test("wrong password and unknown account look identical", async ({ page }) => {
  await setEnglish(page);
  await signIn(page, "definitely not the password");
  const wrong = await page.getByRole("alert").first().textContent();

  await signIn(page, password, `nobody.${runId}@example.jp`);
  const unknown = await page.getByRole("alert").first().textContent();

  expect(wrong).toBe(unknown);
  expect(wrong).toContain("incorrect");
});

test("forgot password → reset → old password rejected → new password works", async ({ page, request, browser }) => {
  await setEnglish(page);

  // A second, already signed-in browser that the reset must sign out.
  const other = await browser.newContext({ ignoreHTTPSErrors: true });
  const otherPage = await other.newPage();
  await otherPage.addInitScript(() => window.localStorage.setItem("ca.lang", "en"));
  await signIn(otherPage, password);
  await expect(otherPage).toHaveURL(/\/account$/);

  await page.goto("/login");
  const change = page.getByRole("button", { name: "Use a different email" });
  if (await change.isVisible().catch(() => false)) await change.click();
  await page.getByLabel("Email address").fill(email);
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.getByRole("link", { name: "Forgot password?" }).click();
  await page.getByLabel("Email address").fill(email);
  await page.getByRole("button", { name: "Send reset link" }).click();
  await expect(page.getByRole("heading", { name: "Check your inbox" })).toBeVisible();

  const link = linkIn((await waitForMail(request, email, /Reset your/)).text);
  await page.goto(link);
  await expect(page.getByRole("heading", { name: "Choose a new password" })).toBeVisible();
  // The token is stripped from the address bar as soon as the page renders.
  await expect.poll(() => new URL(page.url()).hash).toBe("");
  await page.getByLabel("New password", { exact: true }).fill(newPassword);
  await page.getByLabel("Confirm new password").fill(newPassword);
  await page.getByRole("button", { name: "Update password" }).click();
  await expect(page.getByRole("heading", { name: "Password updated" })).toBeVisible();
  await waitForMail(request, email, /password was changed/);

  // The other browser was signed out everywhere.
  await otherPage.reload();
  await expect(otherPage).toHaveURL(/\/login/);
  await other.close();

  await signIn(page, password);
  await expect(page.getByText("That email and password combination is incorrect.")).toBeVisible();

  await signIn(page, newPassword);
  await expect(page).toHaveURL(/\/account$/);
});

test("Japanese is the default language @mobile", async ({ page }) => {
  await page.goto("/login");
  await expect(page.getByRole("heading", { name: "おかえりなさい" })).toBeVisible();
  await expect(page.getByRole("button", { name: "続行", exact: true })).toBeVisible();
});
