import { createContext, useCallback, useContext } from "react";
import { useQuery } from "@tanstack/react-query";
import { data, publicApi, type SecurityOverview } from "@ca/api";
import { isCode } from "./errors";

export const SECURITY_KEY = ["security"] as const;

export function useSecurity() {
  return useQuery<SecurityOverview>({
    queryKey: SECURITY_KEY,
    queryFn: async () => data(await publicApi.GET("/account/security")),
    staleTime: 10_000,
  });
}

/** Opens the "confirm it's you" dialog; resolves once the user has. */
export const ReauthContext = createContext<(() => Promise<void>) | null>(null);

/**
 * Runs sensitive actions. If the server answers reauthentication_required,
 * the user confirms their identity and the action is retried.
 */
export function useSensitive() {
  const confirm = useContext(ReauthContext);
  return useCallback(
    async <T,>(fn: () => Promise<T>): Promise<T> => {
      try {
        return await fn();
      } catch (e) {
        if (!confirm || !isCode(e, "reauthentication_required")) throw e;
        await confirm();
        return fn();
      }
    },
    [confirm],
  );
}
