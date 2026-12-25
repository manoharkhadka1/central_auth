import type { SocialProvider } from "@ca/api";

export const PROVIDER_NAMES: Record<SocialProvider, string> = { google: "Google", microsoft: "Microsoft", line: "LINE" };

/** Error codes the server puts in ?social_error= after a provider round trip. */
export function safeErrorCode(v: unknown): string | undefined {
  return typeof v === "string" && /^[a-z_]{1,40}$/.test(v) ? v : undefined;
}
