import type { ClientSummary } from "@ca/api";
import { cn } from "@ca/ui";

/**
 * An application's mark. Logos are shown only when self-hosted (a path on
 * this origin): the CSP's img-src is 'self', and loading third-party images
 * on the login page would leak every visitor's IP to that host.
 */
export function AppBadge({ client, className }: { client: Pick<ClientSummary, "name" | "logo_url">; className?: string }) {
  const initials = Array.from(client.name.trim()).slice(0, 2).join("").toUpperCase();
  if (client.logo_url.startsWith("/") && !client.logo_url.startsWith("//")) {
    return <img src={client.logo_url} alt="" className={cn("size-12 rounded-xl object-cover shadow-soft", className)} />;
  }
  return (
    <span
      aria-hidden
      className={cn(
        "grid size-12 place-items-center rounded-xl bg-[linear-gradient(135deg,var(--aurora-4),var(--aurora-2))] text-base font-semibold text-white shadow-soft",
        className,
      )}
    >
      {initials}
    </span>
  );
}
