/**
 * UI preferences persisted in localStorage — theme and language ONLY.
 *
 * This is the one module allowed to write localStorage (enforced by ESLint).
 * Credentials and tokens never live in browser storage: sessions are HttpOnly
 * cookies the JavaScript cannot read, which is what keeps an XSS from turning
 * into an account takeover.
 */

export type ThemePref = "system" | "light" | "dark";

const THEME_KEY = "ca.theme";
const LANG_KEY = "ca.lang";

function read(key: string): string | null {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null; // storage disabled (privacy mode, embedded webviews)
  }
}

function write(key: string, value: string): void {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    /* ignore: preference simply will not persist */
  }
}

export function getThemePref(): ThemePref {
  const v = read(THEME_KEY);
  return v === "light" || v === "dark" ? v : "system";
}

export function setThemePref(v: ThemePref): void {
  write(THEME_KEY, v);
}

export function getLangPref(): string | null {
  return read(LANG_KEY);
}

export function setLangPref(v: string): void {
  write(LANG_KEY, v);
}
