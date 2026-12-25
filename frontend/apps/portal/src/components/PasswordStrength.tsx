import { useEffect, useState } from "react";
import { ShieldCheck } from "lucide-react";
import { useTranslation } from "@ca/i18n";
import { cn } from "@ca/ui";

type Scorer = (password: string, userInputs: string[]) => number;

let scorer: Promise<Scorer> | null = null;

/**
 * zxcvbn-ts and its dictionaries are large, so they load lazily (their own
 * chunk) the first time a strength meter is shown. The server remains the
 * authority — length policy and the breach check — this is guidance only.
 */
function loadScorer(): Promise<Scorer> {
  scorer ??= Promise.all([import("@zxcvbn-ts/core"), import("@zxcvbn-ts/language-common"), import("@zxcvbn-ts/language-en")]).then(
    ([core, common, en]) => {
      const z = new core.ZxcvbnFactory({
        translations: en.translations,
        graphs: common.adjacencyGraphs,
        dictionary: { ...common.dictionary, ...en.dictionary },
      });
      return (pw, inputs) => z.check(pw, inputs).score;
    },
  );
  return scorer;
}

const BAR = ["bg-destructive", "bg-destructive", "bg-warning", "bg-success", "bg-success"];

export function PasswordStrength({
  password,
  userInputs,
  minLength,
  breachCheck,
}: {
  password: string;
  userInputs: string[];
  minLength: number;
  breachCheck: boolean;
}) {
  const { t } = useTranslation();
  // The score is stored with the password it belongs to, so a stale result
  // (or an emptied field) simply is not shown — no synchronous reset needed.
  const [result, setResult] = useState<{ pw: string; score: number } | null>(null);
  const score = password && result?.pw === password ? result.score : null;
  const inputsKey = userInputs.join("\u0000");

  useEffect(() => {
    if (!password) return;
    let cancelled = false;
    const timer = window.setTimeout(() => {
      void loadScorer().then((scoreFn) => {
        if (!cancelled) {
          // Below the minimum length is never better than "weak".
          const s = scoreFn(password, inputsKey.split("\u0000"));
          setResult({ pw: password, score: Array.from(password).length < minLength ? Math.min(s, 1) : s });
        }
      });
    }, 120);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [password, inputsKey, minLength]);

  return (
    <div className="grid gap-1.5" aria-live="polite">
      <div className="flex gap-1.5" aria-hidden>
        {[0, 1, 2, 3].map((i) => (
          <span
            key={i}
            className={cn(
              "h-1.5 flex-1 rounded-full bg-muted transition-colors duration-300",
              score !== null && score > i ? BAR[score] : null,
            )}
          />
        ))}
      </div>
      <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
        <span>{score === null ? t("password.hint", { min: minLength }) : t(`password.strength.s${score as 0 | 1 | 2 | 3 | 4}`)}</span>
        {breachCheck ? (
          <span className="inline-flex items-center gap-1">
            <ShieldCheck className="size-3.5 text-success" />
            {t("password.breachNote")}
          </span>
        ) : null}
      </div>
    </div>
  );
}
