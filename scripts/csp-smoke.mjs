// CSP / render smoke test for the production build.   Run via: make smoke
//
//   node scripts/csp-smoke.mjs <devtools-port> <url> [<url>...]
//
// Opens each URL in a headless Chrome (started by the Makefile with
// --remote-debugging-port) and fails if the page logs a CSP violation —
// enforced OR report-only (Trusted Types) — throws, or does not render.
// The violation listener is injected via CDP before any page script runs, so
// it is not itself subject to the page's CSP.
//
// The dev stack (Vite) does not apply the Go server's CSP; run this against
// `make up`, which serves the real embedded bundle.
const [port, ...urls] = process.argv.slice(2);

const listener = `
  document.addEventListener('securitypolicyviolation', (e) => {
    console.error('CSPVIOLATION ' + JSON.stringify({
      directive: e.effectiveDirective, blocked: e.blockedURI, disposition: e.disposition, sample: e.sample, source: e.sourceFile + ':' + e.lineNumber
    }));
  });
`;

async function newTarget() {
  const res = await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: "PUT" });
  return res.json();
}

function cdp(wsUrl) {
  const ws = new WebSocket(wsUrl);
  let id = 0;
  const pending = new Map();
  const handlers = [];
  ws.onmessage = (m) => {
    const msg = JSON.parse(m.data);
    if (msg.id && pending.has(msg.id)) {
      pending.get(msg.id)(msg);
      pending.delete(msg.id);
    } else if (msg.method) handlers.forEach((h) => h(msg));
  };
  const ready = new Promise((r) => (ws.onopen = r));
  return {
    ready,
    send: (method, params = {}) =>
      new Promise((r) => {
        const i = ++id;
        pending.set(i, r);
        ws.send(JSON.stringify({ id: i, method, params }));
      }),
    on: (h) => handlers.push(h),
    close: () => ws.close(),
  };
}

let failed = false;
for (const url of urls) {
  const t = await newTarget();
  const c = cdp(t.webSocketDebuggerUrl);
  await c.ready;
  const violations = [];
  const errors = [];
  const failedReqs = [];
  c.on((m) => {
    if (m.method === "Runtime.consoleAPICalled") {
      const text = m.params.args.map((a) => a.value ?? a.description ?? "").join(" ");
      if (text.startsWith("CSPVIOLATION ")) violations.push(JSON.parse(text.slice(13)));
      else if (m.params.type === "error") errors.push(text);
    }
    if (m.method === "Runtime.exceptionThrown") errors.push(m.params.exceptionDetails.exception?.description ?? m.params.exceptionDetails.text);
    if (m.method === "Network.loadingFailed" && !m.params.canceled) failedReqs.push(m.params.errorText);
  });
  await c.send("Runtime.enable");
  await c.send("Network.enable");
  await c.send("Page.enable");
  await c.send("Page.addScriptToEvaluateOnNewDocument", { source: listener });
  await c.send("Page.navigate", { url });
  await new Promise((r) => setTimeout(r, 4000));
  const { result } = await c.send("Runtime.evaluate", {
    expression: "JSON.stringify({title: document.title, rootChildren: document.getElementById('root')?.childElementCount ?? -1, fontsLoaded: [...document.fonts].filter(f=>f.status==='loaded').length, stylesheetRules: [...document.styleSheets].reduce((n,s)=>{try{return n+s.cssRules.length}catch{return n}},0)})",
  }).then((r) => r.result);
  const state = JSON.parse(result.value ?? "{}");
  console.log(`\n== ${url}`);
  console.log(`   rendered: title=${JSON.stringify(state.title)} rootChildren=${state.rootChildren} cssRules=${state.stylesheetRules} fontsLoaded=${state.fontsLoaded}`);
  console.log(`   CSP violations: ${violations.length}`);
  violations.forEach((v) => console.log("     ", JSON.stringify(v)));
  console.log(`   console errors: ${errors.length}`);
  errors.slice(0, 5).forEach((e) => console.log("     ", e.slice(0, 200)));
  console.log(`   failed requests: ${failedReqs.length} ${failedReqs.slice(0, 3).join(", ")}`);
  if (!url.startsWith("data:") && (violations.length || errors.length || state.rootChildren < 1)) failed = true;
  c.close();
}
process.exit(failed ? 1 : 0);
