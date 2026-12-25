import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, data, publicApi, type SessionInfo } from "@ca/api";

export const SESSION_KEY = ["session"] as const;

/** The signed-in user, or null. Never retried: a 401 is an answer, not a failure. */
export function useSession() {
  return useQuery<SessionInfo | null>({
    queryKey: SESSION_KEY,
    queryFn: async () => {
      try {
        return data(await publicApi.GET("/auth/session"));
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) return null;
        throw e;
      }
    },
    retry: false,
    staleTime: 60_000,
  });
}

export function useSignOut() {
  const qc = useQueryClient();
  return async () => {
    try {
      await publicApi.POST("/auth/logout");
    } finally {
      qc.setQueryData(SESSION_KEY, null);
    }
  };
}

/**
 * Read a token from the URL fragment (#token=…) and immediately remove it from
 * the address bar and history, so it is not left behind for anyone who later
 * sees the screen, the history or a screenshot. Fragments never reach servers.
 */
export function takeHashToken(): string | null {
  const params = new URLSearchParams(window.location.hash.slice(1));
  const tok = params.get("token");
  if (tok) {
    taken = { path: window.location.pathname, token: tok };
    window.history.replaceState(null, "", window.location.pathname + window.location.search);
    return tok;
  }
  // Idempotent per page: StrictMode may run initializers twice, and the second
  // call must see the token the first one already removed from the URL.
  return taken?.path === window.location.pathname ? taken.token : null;
}

let taken: { path: string; token: string } | null = null;
