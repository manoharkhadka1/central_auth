import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// In `make dev` the browser reaches this server through Caddy at https://id.localhost,
// and API calls are proxied to authd's public listener. The Host header is
// pinned to the public hostname because authd answers 421 for any other host.
const apiTarget = process.env.VITE_API_TARGET ?? "http://localhost:8080";
const publicHost = process.env.VITE_PUBLIC_HOST ?? "id.localhost";
const hmrClientPort = process.env.VITE_HMR_CLIENT_PORT;

const proxy = { target: apiTarget, changeOrigin: false, headers: { host: publicHost } };

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    host: true,
    port: 5173,
    strictPort: true,
    allowedHosts: [publicHost, "localhost"],
    hmr: hmrClientPort ? { clientPort: Number(hmrClientPort), protocol: "wss" } : undefined,
    // Everything the Go server answers itself (the SPA owns the rest).
    proxy: { "/api": proxy, "/oauth2": proxy, "/.well-known": proxy, "/auth/social": proxy },
  },
  build: {
    target: "es2023",
    sourcemap: false,
    // Never inline assets as data: URIs — the CSP's font-src is 'self' only.
    assetsInlineLimit: 0,
    // Vendor code changes far less often than app code: separate chunks keep
    // returning users' caches warm across deploys.
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            { name: "react", test: /node_modules[\\/](react|react-dom|scheduler)[\\/]/ },
            { name: "tanstack", test: /node_modules[\\/]@tanstack[\\/]/ },
            { name: "ui-vendor", test: /node_modules[\\/](@radix-ui|radix-ui|@floating-ui|lucide-react)[\\/]/ },
            { name: "i18n", test: /node_modules[\\/](i18next|react-i18next)[\\/]/ },
          ],
        },
      },
    },
  },
});
