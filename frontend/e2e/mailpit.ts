import type { APIRequestContext } from "@playwright/test";

const MAILPIT = process.env.E2E_MAILPIT_URL ?? "https://mail.id.localhost";

type Summary = { ID: string; Subject: string; To: { Address: string }[]; Created: string };

/** Wait for the newest email to `to` whose subject matches, and return its text body. */
export async function waitForMail(request: APIRequestContext, to: string, subject: RegExp, timeoutMs = 20_000): Promise<{ subject: string; text: string }> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const res = await request.get(`${MAILPIT}/api/v1/search`, { params: { query: `to:"${to}"` } });
    if (res.ok()) {
      const body = (await res.json()) as { messages: Summary[] };
      const hit = body.messages.find((m) => subject.test(m.Subject));
      if (hit) {
        const msg = (await (await request.get(`${MAILPIT}/api/v1/message/${hit.ID}`)).json()) as { Text: string; Subject: string };
        return { subject: msg.Subject, text: msg.Text };
      }
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(`no mail to ${to} matching ${subject} within ${timeoutMs}ms`);
}

/** Extract the first portal link (with its #token fragment) from an email body. */
export function linkIn(text: string): string {
  const m = text.match(/https:\/\/\S+#token=[A-Za-z0-9_-]+/);
  if (!m) throw new Error("no token link in email");
  return m[0];
}
