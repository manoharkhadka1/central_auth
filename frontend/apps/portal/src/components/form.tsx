import { useId, useState, type ComponentProps, type ReactNode } from "react";
import { Eye, EyeOff, Lock } from "lucide-react";
import { useTranslation } from "@ca/i18n";
import { Input, Label, cn } from "@ca/ui";

/** Label + control + inline error, with the ARIA wiring done once. */
export function Field({
  label,
  error,
  hint,
  action,
  children,
}: {
  label: string;
  error?: string | undefined;
  hint?: ReactNode;
  action?: ReactNode;
  children: (ids: { id: string; describedBy: string | undefined; invalid: boolean }) => ReactNode;
}) {
  const id = useId();
  const errId = `${id}-err`;
  const hintId = `${id}-hint`;
  const describedBy = [error ? errId : null, hint ? hintId : null].filter(Boolean).join(" ") || undefined;
  return (
    <div className="grid gap-2">
      <div className="flex items-center justify-between gap-2">
        <Label htmlFor={id}>{label}</Label>
        {action}
      </div>
      {children({ id, describedBy, invalid: !!error })}
      {error ? (
        <p id={errId} role="alert" className="text-sm text-destructive animate-fade-in">
          {error}
        </p>
      ) : hint ? (
        <div id={hintId} className="text-xs text-muted-foreground">
          {hint}
        </div>
      ) : null}
    </div>
  );
}

/** Password input with a show/hide toggle (NIST 800-63B recommends offering one). */
export function PasswordInput({ className, ...props }: Omit<ComponentProps<typeof Input>, "type" | "leading">) {
  const { t } = useTranslation();
  const [visible, setVisible] = useState(false);
  return (
    <div className="relative">
      <Input
        {...props}
        type={visible ? "text" : "password"}
        leading={<Lock />}
        spellCheck={false}
        autoCapitalize="none"
        className={cn("pr-11", className)}
      />
      <button
        type="button"
        onClick={() => setVisible((v) => !v)}
        aria-label={visible ? t("password.hide") : t("password.show")}
        aria-pressed={visible}
        className="absolute inset-y-0 right-1 my-auto grid size-9 place-items-center rounded-md text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
      >
        {visible ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
      </button>
    </div>
  );
}

/** Glass card used by every auth screen. */
export function AuthCard({ title, subtitle, children }: { title: string; subtitle?: ReactNode; children: ReactNode }) {
  return (
    <div className="glass rounded-2xl p-7 shadow-soft sm:p-8">
      <div className="mb-7">
        <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
        {subtitle ? <p className="mt-1.5 text-sm text-muted-foreground">{subtitle}</p> : null}
      </div>
      {children}
    </div>
  );
}

/** Large icon + title + body, for "check your inbox" / "done" states. */
export function StatusPanel({
  icon,
  tone = "primary",
  title,
  children,
}: {
  icon: ReactNode;
  tone?: "primary" | "success" | "danger";
  title: string;
  children: ReactNode;
}) {
  const tones = {
    primary: "bg-primary/12 text-primary ring-primary/20",
    success: "bg-success/12 text-success ring-success/25",
    danger: "bg-destructive/12 text-destructive ring-destructive/25",
  };
  return (
    <div className="glass rounded-2xl p-8 text-center shadow-soft animate-fade-up">
      <span className={cn("mx-auto grid size-14 place-items-center rounded-2xl ring-1 [&_svg]:size-6", tones[tone])}>{icon}</span>
      <h1 className="mt-5 text-xl font-semibold tracking-tight">{title}</h1>
      <div className="mt-2 text-sm leading-relaxed text-muted-foreground">{children}</div>
    </div>
  );
}
