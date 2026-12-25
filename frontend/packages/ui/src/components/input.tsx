import type { ComponentProps, ReactNode } from "react";
import { cn } from "../lib/cn";

type InputProps = ComponentProps<"input"> & {
  /** Icon rendered inside the field on the left. */
  leading?: ReactNode;
  invalid?: boolean;
};

export function Input({ className, leading, invalid, ...props }: InputProps) {
  return (
    <div className="relative">
      {leading ? (
        <span className="pointer-events-none absolute inset-y-0 left-3 flex items-center text-muted-foreground [&_svg]:size-4">
          {leading}
        </span>
      ) : null}
      <input
        aria-invalid={invalid || undefined}
        className={cn(
          "flex h-11 w-full rounded-md border border-input bg-card/70 px-3.5 text-[0.95rem] text-foreground",
          "placeholder:text-muted-foreground/70 transition-[border,box-shadow] duration-150",
          "focus-visible:outline-none focus-visible:border-ring focus-visible:ring-4 focus-visible:ring-ring/20",
          "disabled:cursor-not-allowed disabled:opacity-50",
          "aria-invalid:border-destructive aria-invalid:ring-destructive/20",
          leading ? "pl-10" : null,
          className,
        )}
        {...props}
      />
    </div>
  );
}
