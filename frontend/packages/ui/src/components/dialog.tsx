import {
  cloneElement,
  createContext,
  isValidElement,
  useCallback,
  useContext,
  useEffect,
  useId,
  useRef,
  useState,
  type ComponentProps,
  type MouseEvent,
  type ReactElement,
  type ReactNode,
} from "react";
import { cn } from "../lib/cn";

/*
 * Modal dialog on the native <dialog> element.
 *
 * Why not Radix Dialog: its scroll lock (react-remove-scroll) injects a
 * <style> element at runtime, which the production CSP (style-src 'self')
 * blocks. showModal() gives us what we need natively: the top layer, an inert
 * background, focus containment, Escape to close and focus restoration.
 */

type Ctx = { open: boolean; setOpen: (open: boolean) => void; titleId: string; descId: string };
const DialogCtx = createContext<Ctx | null>(null);

function useDialog(): Ctx {
  const c = useContext(DialogCtx);
  if (!c) throw new Error("Dialog parts must be inside <Dialog>");
  return c;
}

export function Dialog({
  open: controlled,
  defaultOpen = false,
  onOpenChange,
  children,
}: {
  open?: boolean;
  defaultOpen?: boolean;
  onOpenChange?: (open: boolean) => void;
  children: ReactNode;
}) {
  const [inner, setInner] = useState(defaultOpen);
  const open = controlled ?? inner;
  const setOpen = useCallback(
    (o: boolean) => {
      if (controlled === undefined) setInner(o);
      onOpenChange?.(o);
    },
    [controlled, onOpenChange],
  );
  const titleId = useId();
  const descId = useId();
  return <DialogCtx.Provider value={{ open, setOpen, titleId, descId }}>{children}</DialogCtx.Provider>;
}

/** Opens the dialog when its child (a button) is clicked. */
export function DialogTrigger({ children }: { children: ReactElement<{ onClick?: (e: MouseEvent) => void }>; asChild?: boolean }) {
  const { setOpen } = useDialog();
  if (!isValidElement(children)) return null;
  return cloneElement(children, {
    onClick: (e: MouseEvent) => {
      children.props.onClick?.(e);
      if (!e.defaultPrevented) setOpen(true);
    },
  });
}

export function DialogContent({ className, children, ...props }: ComponentProps<"dialog">) {
  const { open, setOpen, titleId, descId } = useDialog();
  const ref = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (open && !el.open) {
      // jsdom has no showModal(); the attribute is enough there.
      if (typeof el.showModal === "function") el.showModal();
      else el.setAttribute("open", "");
      document.documentElement.classList.add("overflow-hidden");
    } else if (!open && el.open) {
      if (typeof el.close === "function") el.close();
      else el.removeAttribute("open");
    }
    if (!open) document.documentElement.classList.remove("overflow-hidden");
  }, [open]);

  useEffect(() => () => document.documentElement.classList.remove("overflow-hidden"), []);

  if (!open) return null;
  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      aria-describedby={descId}
      {...props}
      // Escape (cancel) and form[method=dialog] (close) both end up here.
      onClose={() => setOpen(false)}
      onClick={(e) => {
        // A click on the backdrop targets the <dialog> itself.
        if (e.target === e.currentTarget) setOpen(false);
      }}
      className={cn(
        // m-auto: Tailwind's preflight zeroes margins, which would undo the
        // native centring of a modal <dialog>.
        "m-auto w-[min(32rem,calc(100vw-2rem))] max-h-[calc(100dvh-2rem)] overflow-y-auto overscroll-contain",
        "rounded-2xl border bg-popover p-0 text-popover-foreground shadow-soft animate-fade-up outline-none",
        "backdrop:bg-black/45 backdrop:backdrop-blur-sm",
        className,
      )}
    >
      {children}
    </dialog>
  );
}

export function DialogTitle({ className, ...props }: ComponentProps<"h2">) {
  const { titleId } = useDialog();
  return <h2 id={titleId} className={cn("text-lg font-semibold tracking-tight", className)} {...props} />;
}

export function DialogDescription({ className, ...props }: ComponentProps<"p">) {
  const { descId } = useDialog();
  return <p id={descId} className={cn("text-sm text-muted-foreground", className)} {...props} />;
}

/** Closes the enclosing dialog. */
export function useCloseDialog(): () => void {
  const { setOpen } = useDialog();
  return () => setOpen(false);
}
