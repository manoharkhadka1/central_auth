import { useQuery } from "@tanstack/react-query";
import { useEffect } from "react";
import { adminApi, data, type AdminMeta } from "@ca/api";

export function useAdminMeta() {
  const q = useQuery<AdminMeta>({
    queryKey: ["admin", "meta"],
    queryFn: async () => data(await adminApi.GET("/meta")),
    staleTime: 60_000,
  });
  useEffect(() => {
    if (q.data) document.title = `${q.data.product_name} · Admin`;
  }, [q.data]);
  return q;
}
