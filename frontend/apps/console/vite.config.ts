import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// Reached through Caddy at https://idadmin.localhost in `make dev`; API calls go to
// authd's ADMIN listener, with Host pinned to the admin hostname.
const apiTarget = process.env.VITE_API_TARGET ?? "http://localhost:8081";
const adminHost = process.env.VITE_ADMIN_HOST ?? "idadmin.localhost";
const hmrClientPort = process.env.VITE_HMR_CLIENT_PORT;

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    host: true,
    port: 5174,
    strictPort: true,
    allowedHosts: [adminHost, "localhost"],
    hmr: hmrClientPort ? { clientPort: Number(hmrClientPort), protocol: "wss" } : undefined,
    proxy: {
      "/api": { target: apiTarget, changeOrigin: false, headers: { host: adminHost } },
    },
  },
  build: {
    target: "es2023",
    sourcemap: false,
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
