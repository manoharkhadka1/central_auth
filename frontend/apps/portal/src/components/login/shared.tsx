import type { ComponentProps } from "react";
import { Input, cn } from "@ca/ui";

/** One-time code field: numeric keyboard, OS code autofill, roomy digits. */
export function CodeInput({ className, ...props }: Omit<ComponentProps<typeof Input>, "type">) {
  return (
    <Input
      type="text"
      inputMode="numeric"
      autoComplete="one-time-code"
      autoCapitalize="none"
      spellCheck={false}
      maxLength={12}
      className={cn("h-12 text-center font-mono text-xl tracking-[0.4em] tabular-nums", className)}
      {...props}
    />
  );
}

/** Email + "change" row shown above credential steps. */
export function IdentityRow({ email, action, onAction }: { email: string; action: string; onAction: () => void }) {
  return (
    // min-w-0: a grid item otherwise grows to fit a long address and overflows the card.
    <div className="flex min-w-0 items-center justify-between gap-3 rounded-lg border bg-muted/40 px-3 py-2.5 text-sm">
      <span className="min-w-0 truncate font-medium" title={email}>
        {email}
      </span>
      <button type="button" onClick={onAction} className="inline-flex shrink-0 items-center gap-1 text-primary hover:underline">
        {action}
      </button>
    </div>
  );
}
