import type { SocialProvider } from "@ca/api";
import { useTranslation } from "@ca/i18n";
import { cn } from "@ca/ui";
import { hardNavigate } from "../lib/nav";
import { PROVIDER_NAMES } from "../lib/social";

/** Provider marks as inline SVG (no third-party requests, CSP img-src 'self'). */
export function ProviderIcon({ provider, className }: { provider: SocialProvider; className?: string }) {
  const cls = cn("size-5 shrink-0", className);
  switch (provider) {
    case "google":
      return (
        <svg viewBox="0 0 48 48" className={cls} aria-hidden="true">
          <path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z" />
          <path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z" />
          <path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z" />
          <path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z" />
        </svg>
      );
    case "microsoft":
      return (
        <svg viewBox="0 0 23 23" className={cls} aria-hidden="true">
          <path fill="#F25022" d="M1 1h10v10H1z" />
          <path fill="#7FBA00" d="M12 1h10v10H12z" />
          <path fill="#00A4EF" d="M1 12h10v10H1z" />
          <path fill="#FFB900" d="M12 12h10v10H12z" />
        </svg>
      );
    case "line":
      return (
        <svg viewBox="0 0 48 48" className={cls} aria-hidden="true">
          <rect width="48" height="48" rx="11" fill="#06C755" />
          <path
            fill="#fff"
            d="M24 10c-9.4 0-17 6.2-17 13.8 0 6.8 6 12.5 14.2 13.6.6.1 1.3.4 1.5.9.2.4.1 1.1.1 1.5l-.2 1.5c-.1.4-.4 1.7 1.5.9s10.2-6 13.9-10.3C40.6 29.1 41 26.6 41 23.8 41 16.2 33.4 10 24 10z"
          />
          <path
            fill="#06C755"
            d="M14.2 27.4h-3.3a.9.9 0 0 1-.9-.9v-6.6a.9.9 0 1 1 1.8 0v5.7h2.4a.9.9 0 1 1 0 1.8zm3.5-.9a.9.9 0 1 1-1.8 0v-6.6a.9.9 0 1 1 1.8 0zm8 0a.9.9 0 0 1-1.6.5l-3.4-4.6v4.1a.9.9 0 1 1-1.8 0v-6.6a.9.9 0 0 1 1.6-.5l3.4 4.6v-4.1a.9.9 0 1 1 1.8 0zm5.4-4.2a.9.9 0 1 1 0 1.8h-2.4v1.5h2.4a.9.9 0 1 1 0 1.8h-3.3a.9.9 0 0 1-.9-.9v-6.6a.9.9 0 0 1 .9-.9h3.3a.9.9 0 1 1 0 1.8h-2.4v1.5z"
          />
        </svg>
      );
  }
}

/** "Continue with …" buttons: full-page navigation to the provider. */
export function SocialButtons({ providers, returnTo }: { providers: SocialProvider[]; returnTo: string | undefined }) {
  const { t } = useTranslation();
  if (!providers.length) return null;
  return (
    <div className={cn("grid gap-2.5", providers.length === 3 && "sm:grid-cols-3")}>
      {providers.map((p) => (
        <button
          key={p}
          type="button"
          onClick={() => hardNavigate(`/auth/social/${p}/start${returnTo ? `?return_to=${encodeURIComponent(returnTo)}` : ""}`)}
          aria-label={t(`portal.login.social.${p}`)}
          title={t(`portal.login.social.${p}`)}
          className="inline-flex h-11 items-center justify-center gap-2.5 rounded-md border border-input bg-card/60 px-4 text-sm font-medium transition-colors hover:bg-muted"
        >
          <ProviderIcon provider={p} />
          <span className={cn(providers.length === 3 && "sm:sr-only")}>{PROVIDER_NAMES[p]}</span>
        </button>
      ))}
    </div>
  );
}
