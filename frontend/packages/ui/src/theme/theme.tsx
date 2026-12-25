import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { getThemePref, setThemePref, type ThemePref } from "../lib/prefs";

type ThemeContextValue = {
  /** What the user chose. */
  pref: ThemePref;
  /** What is actually applied after resolving "system". */
  resolved: "light" | "dark";
  setPref: (p: ThemePref) => void;
};

const ThemeContext = createContext<ThemeContextValue | null>(null);

const media = () => window.matchMedia("(prefers-color-scheme: dark)");

function apply(resolved: "light" | "dark") {
  document.documentElement.classList.toggle("dark", resolved === "dark");
}

/**
 * Theme state. The initial class is set before React loads by
 * /theme-init.js (an external script, because the CSP forbids inline ones),
 * so there is no flash of the wrong theme.
 */
export function ThemeProvider({ children }: { children: ReactNode }) {
  const [pref, setPrefState] = useState<ThemePref>(getThemePref);
  const [systemDark, setSystemDark] = useState(() => media().matches);

  useEffect(() => {
    const m = media();
    const onChange = (e: MediaQueryListEvent) => setSystemDark(e.matches);
    m.addEventListener("change", onChange);
    return () => m.removeEventListener("change", onChange);
  }, []);

  const resolved: "light" | "dark" = pref === "system" ? (systemDark ? "dark" : "light") : pref;

  useEffect(() => apply(resolved), [resolved]);

  const setPref = useCallback((p: ThemePref) => {
    setThemePref(p);
    setPrefState(p);
  }, []);

  const value = useMemo(() => ({ pref, resolved, setPref }), [pref, resolved, setPref]);
  return <ThemeContext value={value}>{children}</ThemeContext>;
}

export function useTheme(): ThemeContextValue {
  const ctx = useContext(ThemeContext);
  if (!ctx) throw new Error("useTheme must be used inside <ThemeProvider>");
  return ctx;
}
