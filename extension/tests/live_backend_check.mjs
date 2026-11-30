// MANUAL end-to-end check (not part of `npm test`): drives the REAL extension modules against a RUNNING backend.
//   node tests/live_backend_check.mjs http://127.0.0.1:8765 <username> <password>
// It simulates Chrome's navigation events (chain.js), runs the real pipeline, and talks to the real API.
import { login, sendBrowserEvent } from "../src/lib/api.js";
import { newChain, onBeforeNavigate, onCommitted } from "../src/lib/chain.js";
import { analyzePage } from "../src/lib/pipeline.js";
import { DEFAULTS } from "../src/lib/settings.js";

const [backendUrl, username, password] = process.argv.slice(2);
const { token, expiresAt } = await login(fetch, backendUrl, username, password);
const settings = { ...DEFAULTS, backendUrl, token, tokenExpiresAt: expiresAt, mode: "block" };
const log = { badges: [], notifications: [], blocks: 0 };
const tab = { chain: newChain(), result: null, pendingUrl: null };

const deps = {
  now: () => Date.now(),
  getSettings: async () => settings,
  clearAuth: async () => {},
  getTab: async () => ({ ...tab }),
  setTab: async (_id, patch) => Object.assign(tab, patch),
  isAllowed: async () => false,
  send: (s, payload) => { console.log("  SENT:", JSON.stringify(payload)); return sendBrowserEvent(fetch, s, payload); },
  setBadge: async (_id, badge) => log.badges.push(badge.text),
  notify: async (_id, title) => log.notifications.push(title),
  block: async () => { log.blocks++; },
};

async function visit(label, url, qualifiers = [], requested = url) {
  tab.chain = onCommitted(onBeforeNavigate(tab.chain, { url: requested }), { url, transitionQualifiers: qualifiers });
  console.log(`\n${label}`);
  const result = await analyzePage(deps, 1, { url });
  const v = result.verdict;
  console.log(`  status=${result.status} level=${v?.level} score=${v?.score} badge=${log.badges.at(-1)} model=${v?.ml ? v.ml.probability : "none"}`);
}

await visit("1) Official sign-in page", "https://login.microsoftonline.com/common/oauth2/authorize?code=SECRET");
await visit("2) Look-alike domain reached through a redirect", "https://login.rnicrosoft-secure.example/signin?session=SECRET", ["server_redirect"], "https://short.example/r?token=ABC");
console.log(`\nnotifications=${JSON.stringify(log.notifications)} blocks=${log.blocks}`);
