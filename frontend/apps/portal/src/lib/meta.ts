import { useQuery } from "@tanstack/react-query";
import { useEffect } from "react";
import { data, publicApi, type Meta } from "@ca/api";
import { applyServerDefault } from "@ca/i18n";

export const FALLBACK_PRODUCT = "Central Auth";

/** Public product metadata; also applies the server's default language. */
export function useMeta() {
  const q = useQuery<Meta>({
    queryKey: ["meta"],
    queryFn: async () => data(await publicApi.GET("/meta")),
    staleTime: 5 * 60_000,
  });
  useEffect(() => {
    if (q.data) {
      applyServerDefault(q.data.default_locale);
      document.title = q.data.product_name;
    }
  }, [q.data]);
  return q;
}
