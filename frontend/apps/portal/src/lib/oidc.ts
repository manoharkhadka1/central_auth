import { useQuery } from "@tanstack/react-query";
import { data, publicApi, type AuthorizeInfo } from "@ca/api";

/** The pending OIDC authorization request named by ?auth_request=… */
export function useAuthorizeRequest(id: string | undefined) {
  return useQuery<AuthorizeInfo>({
    queryKey: ["authorize-request", id],
    queryFn: async () => data(await publicApi.GET("/auth/authorize/{id}", { params: { path: { id: id ?? "" } } })),
    enabled: !!id,
    retry: false,
    staleTime: 60_000,
  });
}

/** Where the portal sends the browser after a login/consent step. */
export function continueURL(authRequest: string): string {
  return `/oauth2/login?id=${encodeURIComponent(authRequest)}`;
}

/** Validates an id from the URL before it is used in API paths. */
export function safeRequestId(v: unknown): string | undefined {
  return typeof v === "string" && /^[A-Za-z0-9_-]{8,128}$/.test(v) ? v : undefined;
}
