/**
 * Typed API clients generated from backend/api/*.yaml.
 *
 * Regenerate after editing a spec:  npm run gen:api   (or `make gen` at the root)
 *
 * Browser security model: every call is same-origin with `credentials:
 * "same-origin"`, so the HttpOnly session cookie rides along and JavaScript
 * never sees or stores a token.
 */
import createClient, { type Middleware } from "openapi-fetch";
import type { components as AdminComponents, paths as AdminPaths } from "./gen/admin";
import type { components as PublicComponents, paths as PublicPaths } from "./gen/public";

export type Problem = PublicComponents["schemas"]["Problem"];
export type FieldError = PublicComponents["schemas"]["FieldError"];
export type Meta = PublicComponents["schemas"]["Meta"];
export type SessionInfo = PublicComponents["schemas"]["SessionInfo"];
export type User = PublicComponents["schemas"]["User"];
export type LoginFlow = PublicComponents["schemas"]["LoginFlow"];
export type LoginResult = PublicComponents["schemas"]["LoginResult"];
export type MFAMethod = PublicComponents["schemas"]["MFAMethod"];
export type SecurityOverview = PublicComponents["schemas"]["SecurityOverview"];
export type Passkey = PublicComponents["schemas"]["Passkey"];
export type SocialProvider = PublicComponents["schemas"]["SocialProvider"];
export type Identity = PublicComponents["schemas"]["Identity"];
export type AuthorizeInfo = PublicComponents["schemas"]["AuthorizeInfo"];
export type ClientSummary = PublicComponents["schemas"]["ClientSummary"];
export type LogoutRequestInfo = PublicComponents["schemas"]["LogoutRequestInfo"];
export type AdminMeta = AdminComponents["schemas"]["AdminMeta"];

/** Thrown for any non-2xx response; carries the RFC 9457 problem body. */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string | undefined;
  /** Seconds until a rate-limited request may be retried. */
  readonly retryAfter: number | undefined;
  readonly fields: FieldError[];

  constructor(status: number, problem: Partial<Problem> | undefined) {
    super(problem?.detail || problem?.title || `HTTP ${status}`);
    this.name = "ApiError";
    this.status = status;
    this.code = problem?.code ?? "unknown_error";
    this.requestId = problem?.request_id;
    this.retryAfter = problem?.retry_after;
    this.fields = problem?.errors ?? [];
  }
}

const throwOnError: Middleware = {
  async onResponse({ response }) {
    if (response.ok) return undefined;
    let body: Partial<Problem> | undefined;
    try {
      body = (await response.clone().json()) as Partial<Problem>;
    } catch {
      body = undefined;
    }
    throw new ApiError(response.status, body);
  },
};

function base<P extends object>(baseUrl: string) {
  const client = createClient<P>({
    baseUrl,
    credentials: "same-origin",
    headers: { Accept: "application/json" },
    // Resolve fetch per call rather than capturing it at import time, so test
    // stubs and instrumentation installed later are honoured.
    fetch: (req: Request) => globalThis.fetch(req),
  });
  client.use(throwOnError);
  return client;
}

// Absolute, same-origin base URLs (fetch implementations outside the browser
// reject relative URLs).
const origin = typeof window !== "undefined" ? window.location.origin : "";

export const publicApi = base<PublicPaths>(`${origin}/api`);
export const adminApi = base<AdminPaths>(`${origin}/api/admin/v1`);

/** Unwrap an openapi-fetch result whose errors were already thrown. */
export function data<T>(res: { data?: T }): T {
  if (res.data === undefined) throw new ApiError(0, { title: "Empty response" });
  return res.data;
}
