# ADR-0004: Frontend toolchain choices

**Status:** accepted (2026-12-25)

- **npm workspaces, not pnpm.** pnpm/corepack are not installed on the host, and
  npm 11 workspaces are sufficient for two apps and three packages, with no
  global installs needed. Switching later is mechanical.
- **TypeScript 6.0, not 7.x.** typescript-eslint supports `<6.1`. Revisit
  when it supports TS 7.
- **Code-based TanStack Router routes** (no file-based codegen plugin) while the
  route count is small.
- **Internal packages are consumed as TypeScript source** (`exports` point to
  `src/`). Vite compiles them, so there is no package build step.
- **Generated code is committed.** This covers `packages/api/src/gen`, plus
  `internal/store/dbgen` and `internal/api/*api` in the backend: it is
  deterministic, reviewable source, and CI fails if it drifts from the specs.
  Built SPA bundles are not committed; the Docker build produces them.
- **CSP-first frontend.** No inline scripts (the theme bootstrap is the external
  `/theme-init.js`), no inline `<style>`, no `data:` fonts
  (`assetsInlineLimit: 0`), ESLint bans `dangerouslySetInnerHTML`, eval and
  `localStorage.setItem` outside the preferences module. `make smoke` proves
  zero violations against the production bundle.
