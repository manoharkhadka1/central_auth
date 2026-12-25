import { createRootRoute, createRoute, createRouter, Outlet, redirect } from "@tanstack/react-router";
import { AccountPage } from "./pages/AccountPage";
import { ConsentPage } from "./pages/ConsentPage";
import { ErrorPage, LoggedOutPage } from "./pages/ErrorPage";
import { LogoutPage } from "./pages/LogoutPage";
import { ForgotPasswordPage } from "./pages/ForgotPasswordPage";
import { LoginPage } from "./pages/LoginPage";
import { NotFoundPage } from "./pages/NotFoundPage";
import { RegisterPage } from "./pages/RegisterPage";
import { ResetPasswordPage } from "./pages/ResetPasswordPage";
import { VerifyEmailPage } from "./pages/VerifyEmailPage";
import { safeRequestId } from "./lib/oidc";
import { safeErrorCode } from "./lib/social";

const rootRoute = createRootRoute({
  component: Outlet,
  notFoundComponent: NotFoundPage,
});

const indexRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/",
  beforeLoad: () => {
    throw redirect({ to: "/login" });
  },
});

const loginRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/login",
  // Only same-origin paths are honoured — and the server re-validates.
  validateSearch: (s: Record<string, unknown>): { return_to?: string; auth_request?: string; social_error?: string } => ({
    ...(typeof s.return_to === "string" && s.return_to.startsWith("/") && !s.return_to.startsWith("//") ? { return_to: s.return_to } : {}),
    ...(safeRequestId(s.auth_request) ? { auth_request: s.auth_request as string } : {}),
    ...(safeErrorCode(s.social_error) ? { social_error: s.social_error as string } : {}),
  }),
  component: LoginPage,
});

const consentRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/consent",
  validateSearch: (s: Record<string, unknown>): { auth_request?: string } =>
    safeRequestId(s.auth_request) ? { auth_request: s.auth_request as string } : {},
  component: ConsentPage,
});
const logoutRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/logout",
  validateSearch: (s: Record<string, unknown>): { request?: string } =>
    safeRequestId(s.request) ? { request: s.request as string } : {},
  component: LogoutPage,
});
const errorRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/error",
  validateSearch: (s: Record<string, unknown>): { code?: string } => (typeof s.code === "string" ? { code: s.code.slice(0, 64) } : {}),
  component: ErrorPage,
});
const loggedOutRoute = createRoute({ getParentRoute: () => rootRoute, path: "/logged-out", component: LoggedOutPage });

const registerRoute = createRoute({ getParentRoute: () => rootRoute, path: "/register", component: RegisterPage });
const verifyRoute = createRoute({ getParentRoute: () => rootRoute, path: "/verify-email", component: VerifyEmailPage });
const forgotRoute = createRoute({ getParentRoute: () => rootRoute, path: "/forgot-password", component: ForgotPasswordPage });
const resetRoute = createRoute({ getParentRoute: () => rootRoute, path: "/reset-password", component: ResetPasswordPage });
const accountRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/account",
  validateSearch: (s: Record<string, unknown>): { mfa_required?: string; connected?: string; social_error?: string } => ({
    ...(safeRequestId(s.mfa_required) ? { mfa_required: s.mfa_required as string } : {}),
    ...(s.connected === "google" || s.connected === "microsoft" || s.connected === "line" ? { connected: s.connected } : {}),
    ...(safeErrorCode(s.social_error) ? { social_error: s.social_error as string } : {}),
  }),
  component: AccountPage,
});

export const routeTree = rootRoute.addChildren([
  indexRoute,
  loginRoute,
  registerRoute,
  verifyRoute,
  forgotRoute,
  resetRoute,
  accountRoute,
  consentRoute,
  logoutRoute,
  errorRoute,
  loggedOutRoute,
]);

export const router = createRouter({ routeTree, defaultPreload: "intent" });

declare module "@tanstack/react-router" {
  interface Register {
    router: typeof router;
  }
}
