import i18next from "i18next";
import { initReactI18next, useTranslation } from "react-i18next";
import { getLangPref, setLangPref } from "@ca/ui";
import { en } from "./locales/en";
import { ja } from "./locales/ja";

export const SUPPORTED_LOCALES = ["ja", "en"] as const;
export type Locale = (typeof SUPPORTED_LOCALES)[number];
export const DEFAULT_LOCALE: Locale = "ja";

declare module "i18next" {
  interface CustomTypeOptions {
    defaultNS: "translation";
    resources: { translation: typeof en };
  }
}

export function isLocale(v: unknown): v is Locale {
  return typeof v === "string" && (SUPPORTED_LOCALES as readonly string[]).includes(v);
}

function syncHtmlLang(lng: string) {
  document.documentElement.lang = lng;
}

/**
 * Initialise i18next synchronously (resources are bundled — two small
 * dictionaries are cheaper than a network round-trip before first paint).
 * Order: saved preference → Japanese.
 */
export function initI18n() {
  const saved = getLangPref();
  const lng: Locale = isLocale(saved) ? saved : DEFAULT_LOCALE;
  void i18next.use(initReactI18next).init({
    lng,
    fallbackLng: "en",
    supportedLngs: [...SUPPORTED_LOCALES],
    resources: { en: { translation: en }, ja: { translation: ja } },
    interpolation: { escapeValue: false }, // React already escapes
    returnNull: false,
    initAsync: false,
  });
  syncHtmlLang(lng);
  i18next.on("languageChanged", syncHtmlLang);
  return i18next;
}

/** Apply the server's default locale, unless the user has chosen one. */
export function applyServerDefault(locale: string | undefined) {
  if (!getLangPref() && isLocale(locale) && i18next.language !== locale) {
    void i18next.changeLanguage(locale);
  }
}

export function setLanguage(lng: Locale) {
  setLangPref(lng);
  void i18next.changeLanguage(lng);
}

export function useLocale(): Locale {
  const { i18n } = useTranslation();
  return isLocale(i18n.language) ? i18n.language : DEFAULT_LOCALE;
}

export { useTranslation };
export { en, ja };
