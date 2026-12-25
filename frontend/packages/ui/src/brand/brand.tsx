import { useId } from "react";
import { cn } from "../lib/cn";

/** The Central Auth mark: a keyhole inside an orbit, on an aurora gradient tile. */
export function LogoMark({ className }: { className?: string }) {
  const id = useId();
  const grad = `${id}-g`;
  return (
    <svg viewBox="0 0 32 32" className={cn("size-8", className)} aria-hidden>
      <defs>
        <linearGradient id={grad} x1="0" y1="0" x2="32" y2="32" gradientUnits="userSpaceOnUse">
          <stop offset="0" className="[stop-color:var(--aurora-2)]" />
          <stop offset="0.55" className="[stop-color:var(--color-primary)]" />
          <stop offset="1" className="[stop-color:var(--aurora-3)]" />
        </linearGradient>
      </defs>
      <rect width="32" height="32" rx="9" fill={`url(#${grad})`} />
      <circle cx="16" cy="16" r="9.5" fill="none" stroke="white" strokeOpacity="0.35" strokeWidth="1.25" />
      <circle cx="16" cy="13.6" r="3.4" fill="white" />
      <path d="M14.3 15.6h3.4l1 6.4h-5.4z" fill="white" />
      <circle cx="24.6" cy="11" r="1.6" fill="white" />
    </svg>
  );
}

export function Logo({ name, className }: { name: string; className?: string }) {
  return (
    <span className={cn("inline-flex items-center gap-2.5", className)}>
      <LogoMark />
      <span className="text-[1.05rem] font-semibold tracking-tight">{name}</span>
    </span>
  );
}

/** Animated aurora backdrop. Purely decorative and motion-reduced aware. */
export function Aurora({ className, grid = true }: { className?: string; grid?: boolean }) {
  return (
    <div className={cn("aurora", className)} aria-hidden>
      <div className="aurora__blob aurora__blob--1" />
      <div className="aurora__blob aurora__blob--2" />
      <div className="aurora__blob aurora__blob--3" />
      <div className="aurora__blob aurora__blob--4" />
      {grid ? <div className="aurora__grid" /> : null}
      <div className="aurora__vignette" />
    </div>
  );
}
