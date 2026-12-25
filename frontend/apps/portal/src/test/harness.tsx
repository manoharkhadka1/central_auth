import { render } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, createRouter, RouterProvider } from "@tanstack/react-router";
import { vi } from "vitest";
import { ThemeProvider } from "@ca/ui";
import { routeTree } from "../router";

export const meta = {
  product_name: "Acme ID",
  version: "v0.2.0",
  default_locale: "ja",
  locales: ["ja", "en"],
  features: { registration: true, passkeys: false, social_providers: [] },
  password_policy: { min_length: 12, max_length: 128, breach_check: true },
};

type Handler = (body: unknown) => { status: number; body?: unknown };
export type Routes = Record<string, Handler>;

export function problem(status: number, code: string, extra: Record<string, unknown> = {}) {
  return { status, body: { type: "about:blank", title: "x", status, code, ...extra } };
}

/** Route fetch calls ("POST /api/auth/login/identify") to handlers; records calls. */
export function mockApi(routes: Routes) {
  const calls: { key: string; body: unknown }[] = [];
  const all: Routes = {
    "GET /api/meta": () => ({ status: 200, body: meta }),
    "GET /api/auth/session": () => problem(401, "unauthenticated"),
    "GET /api/auth/flow": () => problem(410, "flow_expired"),
    ...routes,
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (req: Request) => {
      const url = new URL(req.url);
      const key = `${req.method} ${url.pathname}`;
      const text = req.method === "GET" ? "" : await req.text();
      const body = text ? JSON.parse(text) : undefined;
      calls.push({ key, body });
      const h = all[key];
      if (!h) return new Response(JSON.stringify({ code: "not_found", status: 404 }), { status: 404 });
      const res = h(body);
      if (res.status === 204) return new Response(null, { status: 204 });
      const ct = res.status >= 400 ? "application/problem+json" : "application/json";
      return new Response(JSON.stringify(res.body ?? {}), { status: res.status, headers: { "Content-Type": ct } });
    }),
  );
  return calls;
}

export function renderAt(path: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const router = createRouter({ routeTree, history: createMemoryHistory({ initialEntries: [path] }) });
  const utils = render(
    <ThemeProvider>
      <QueryClientProvider client={qc}>
        <RouterProvider router={router} />
      </QueryClientProvider>
    </ThemeProvider>,
  );
  return { ...utils, router };
}
