import { setLanguage, useLocale, useTranslation, type Locale } from "@ca/i18n";
import { LanguageSwitcher, ThemeToggle } from "@ca/ui";

export function TopControls() {
  const { t } = useTranslation();
  const locale = useLocale();
  return (
    <div className="flex items-center gap-1">
      <LanguageSwitcher
        title={t("common.language")}
        value={locale}
        onChange={(v) => setLanguage(v as Locale)}
        options={[
          { value: "ja", label: t("common.languages.ja") },
          { value: "en", label: t("common.languages.en") },
        ]}
      />
      <ThemeToggle
        labels={{
          title: t("common.theme.title"),
          system: t("common.theme.system"),
          light: t("common.theme.light"),
          dark: t("common.theme.dark"),
        }}
      />
    </div>
  );
}
