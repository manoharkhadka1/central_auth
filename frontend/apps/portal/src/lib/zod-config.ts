import { z } from "zod";

// Zod v4 compiles object schemas with `new Function` for speed, probing for
// eval support first. Our CSP forbids eval (script-src has no 'unsafe-eval'),
// so the probe is a CSP violation even though Zod falls back. jitless mode
// never attempts it. Imported first in main.tsx, before any schema exists.
z.config({ jitless: true });
