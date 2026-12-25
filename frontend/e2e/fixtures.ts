import { expect, test as base } from "@playwright/test";

/**
 * Every e2e test runs with a CSP guard: any Content-Security-Policy violation
 * (enforced or report-only / Trusted Types) during the test fails it.
 * Against `make up` this exercises the real Go CSP across whole user journeys,
 * including lazily loaded code that a static page load never touches. (The
 * Vite dev server does not send the Go CSP, so in `make dev` it is inert.)
 */
export const test = base.extend<{ cspGuard: void }>({
  cspGuard: [
    async ({ page }, use) => {
      const violations: string[] = [];
      await page.addInitScript(() => {
        document.addEventListener("securitypolicyviolation", (e) => {
          console.error(`CSPVIOLATION ${e.disposition} ${e.effectiveDirective} ${e.blockedURI} ${e.sourceFile}:${e.lineNumber}`);
        });
      });
      page.on("console", (m) => {
        if (m.text().startsWith("CSPVIOLATION")) violations.push(m.text());
      });
      await use();
      expect(violations, "CSP violations during the test").toEqual([]);
    },
    { auto: true },
  ],
});

export { expect };
