/**
 * Passkey ceremonies. The server produces the options (JSON form) and
 * verifies the result; this module only talks to the browser's WebAuthn API.
 */
import {
  browserSupportsWebAuthn,
  browserSupportsWebAuthnAutofill,
  startAuthentication,
  startRegistration,
  WebAuthnAbortService,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
} from "@simplewebauthn/browser";
import { ApiError } from "@ca/api";

export { browserSupportsWebAuthn as webAuthnSupported, browserSupportsWebAuthnAutofill as autofillSupported };

type Options = { public_key: Record<string, unknown> };

/** Turn browser-side failures into API-style errors the UI already renders. */
function asApiError(e: unknown): unknown {
  if (e instanceof Error) {
    // The user dismissed the prompt or it timed out: not an error to shout about.
    if (e.name === "NotAllowedError" || e.name === "AbortError") return new ApiError(0, { code: "passkey_cancelled" });
    if (e.name === "InvalidStateError") return new ApiError(0, { code: "passkey_exists" });
    if (e.name === "NotSupportedError" || e.name === "SecurityError") return new ApiError(0, { code: "passkey_unsupported" });
  }
  return e;
}

export async function getPasskey(options: Options, autofill = false): Promise<Record<string, unknown>> {
  try {
    const res = await startAuthentication({
      optionsJSON: options.public_key as unknown as PublicKeyCredentialRequestOptionsJSON,
      useBrowserAutofill: autofill,
    });
    return res as unknown as Record<string, unknown>;
  } catch (e) {
    throw asApiError(e);
  }
}

export async function createPasskey(options: Options): Promise<Record<string, unknown>> {
  try {
    const res = await startRegistration({ optionsJSON: options.public_key as unknown as PublicKeyCredentialCreationOptionsJSON });
    return res as unknown as Record<string, unknown>;
  } catch (e) {
    throw asApiError(e);
  }
}

/** Cancel a pending (e.g. autofill) ceremony. */
export function cancelPasskey(): void {
  WebAuthnAbortService.cancelCeremony();
}

export function isCancelled(e: unknown): boolean {
  return e instanceof ApiError && e.code === "passkey_cancelled";
}
