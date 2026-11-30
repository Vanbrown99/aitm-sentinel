import test from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { AuthError, NetworkError } from "../src/lib/api.js";
import { newChain, onBeforeNavigate, onCommitted } from "../src/lib/chain.js";
import { DEDUPE_MS, analyzePage, reportPage } from "../src/lib/pipeline.js";
import { DEFAULTS } from "../src/lib/settings.js";

const NOW = 1_000_000_000;
const response = (level, score) => ({
  detection_status: "completed", alert_id: level === "low" ? null : 1,
  detection: { risk_score: score, risk_level: level, confidence: 0.5, explanation: { summary: "s", indicators: [], recommended_actions: [], notes: [] } },
});

// A mock world: records every side effect so tests can assert on exactly what happened.
function world({ settings = {}, tab = {}, send, allowed = false } = {}) {
  const log = { sent: [], badges: [], notifications: [], blocks: 0, cleared: 0 };
  const state = { chain: newChain(), result: null, pendingUrl: null, ...tab };
  let clock = NOW;
  const deps = {
    now: () => clock,
    getSettings: async () => ({ ...DEFAULTS, token: "T", tokenExpiresAt: NOW + 3_600_000, username: "analyst", ...settings }),
    clearAuth: async () => { log.cleared++; },
    getTab: async () => ({ ...state }),
    setTab: async (_id, patch) => { Object.assign(state, patch); },
    isAllowed: async () => allowed,
    send: async (s, payload) => { log.sent.push(payload); return send(payload); },
    setBadge: async (_id, badge) => { log.badges.push(badge); },
    notify: async (id, title, message) => { log.notifications.push({ id, title, message }); },
    block: async () => { log.blocks++; },
  };
  return { deps, log, state, advance: (ms) => { clock += ms; } };
}

const loadPage = (state, url, qualifiers = [], start = url) => {
  state.chain = onCommitted(onBeforeNavigate(state.chain, { url: start }), { url, transitionQualifiers: qualifiers });
};

test("non-monitorable pages are never sent anywhere", async () => {
  const w = world({ send: async () => response("low", 0) });
  loadPage(w.state, "chrome://settings");
  assert.equal(await analyzePage(w.deps, 1, { url: "chrome://settings" }), null);
  assert.equal(w.log.sent.length, 0);
});

test("a normal page: only the origin is sent, a verdict badge is shown, no notification for low risk", async () => {
  const w = world({ send: async () => response("low", 3) });
  loadPage(w.state, "https://www.example.org/account?token=SECRET");
  const result = await analyzePage(w.deps, 1, { url: "https://www.example.org/account?token=SECRET" });
  assert.equal(result.status, "analyzed");
  assert.deepEqual(w.log.sent, [{ page_origin: "https://www.example.org", redirect_chain: [], user_reported: false }]);
  assert.equal(w.log.badges.at(-1).text, "OK");
  assert.equal(w.log.notifications.length, 0);
});

test("redirect evidence reaches the backend as origins", async () => {
  const w = world({ send: async () => response("moderate", 30) });
  loadPage(w.state, "https://login.target.example/signin?s=1", ["server_redirect"], "https://short.example/x?y=1");
  await analyzePage(w.deps, 1, { url: "https://login.target.example/signin?s=1" });
  assert.deepEqual(w.log.sent[0].redirect_chain, [{ origin: "https://short.example", kind: "http" }]);
});

test("notify mode: high risk -> notification, no block", async () => {
  const w = world({ settings: { mode: "notify" }, send: async () => response("high", 63) });
  loadPage(w.state, "https://bad.example/");
  await analyzePage(w.deps, 1, { url: "https://bad.example/" });
  assert.equal(w.log.notifications.length, 1);
  assert.match(w.log.notifications[0].message, /do not enter passwords/);
  assert.equal(w.log.blocks, 0);
});

test("block mode: critical -> notification + warning page, and the full URL is kept ONLY in local tab state", async () => {
  const w = world({ settings: { mode: "block" }, send: async () => response("critical", 90) });
  loadPage(w.state, "https://bad.example/p?x=1");
  await analyzePage(w.deps, 1, { url: "https://bad.example/p?x=1" });
  assert.equal(w.log.blocks, 1);
  assert.equal(w.state.pendingUrl, "https://bad.example/p?x=1");
  assert.ok(!JSON.stringify(w.log.sent).includes("x=1"));
});

test("block mode respects 'continue anyway' for that origin", async () => {
  const w = world({ settings: { mode: "block" }, allowed: true, send: async () => response("critical", 90) });
  loadPage(w.state, "https://bad.example/");
  await analyzePage(w.deps, 1, { url: "https://bad.example/" });
  assert.equal(w.log.blocks, 0);
  assert.equal(w.log.badges.at(-1).text, "C"); // still visibly flagged
});

test("monitor mode never notifies or blocks", async () => {
  const w = world({ settings: { mode: "monitor" }, send: async () => response("critical", 90) });
  loadPage(w.state, "https://bad.example/");
  await analyzePage(w.deps, 1, { url: "https://bad.example/" });
  assert.deepEqual([w.log.notifications.length, w.log.blocks], [0, 0]);
});

test("paused monitoring and ignored origins send nothing", async () => {
  for (const settings of [{ monitoring: false }, { ignoredOrigins: ["https://intranet.example.org"] }]) {
    const w = world({ settings, send: async () => response("low", 0) });
    loadPage(w.state, "https://intranet.example.org/home");
    const result = await analyzePage(w.deps, 1, { url: "https://intranet.example.org/home" });
    assert.equal(result.status, "not_monitored");
    assert.equal(w.log.sent.length, 0);
  }
});

test("signed out or expired token: local check only, nothing sent", async () => {
  const out = world({ settings: { token: null }, send: async () => response("low", 0) });
  loadPage(out.state, "https://paypall.com/");
  const result = await analyzePage(out.deps, 1, { url: "https://paypall.com/" });
  assert.equal(result.status, "signed_out");
  assert.equal(out.log.sent.length, 0);
  assert.ok(result.local.suspicious);
  assert.equal(out.log.badges.at(-1).text, "?");

  const expired = world({ settings: { tokenExpiresAt: NOW - 1 }, send: async () => response("low", 0) });
  loadPage(expired.state, "https://www.example.org/");
  assert.equal((await analyzePage(expired.deps, 1, { url: "https://www.example.org/" })).status, "auth_error");
});

test("backend failures degrade gracefully and never block", async () => {
  const offline = world({ settings: { mode: "block" }, send: async () => { throw new NetworkError("down"); } });
  loadPage(offline.state, "https://rnicrosoft.com/");
  const r1 = await analyzePage(offline.deps, 1, { url: "https://rnicrosoft.com/" });
  assert.equal(r1.status, "offline");
  assert.deepEqual([offline.log.blocks, offline.log.badges.at(-1).text], [0, "?"]);

  const unauthorised = world({ send: async () => { throw new AuthError(401, "expired"); } });
  loadPage(unauthorised.state, "https://www.example.org/");
  assert.equal((await analyzePage(unauthorised.deps, 1, { url: "https://www.example.org/" })).status, "auth_error");
  assert.equal(unauthorised.log.cleared, 1);

  const forbidden = world({ send: async () => { throw new AuthError(403, "role"); } });
  loadPage(forbidden.state, "https://www.example.org/");
  await analyzePage(forbidden.deps, 1, { url: "https://www.example.org/" });
  assert.equal(forbidden.log.cleared, 0); // a role problem is not a reason to forget the token
});

test("the same page within 5 minutes is not sent twice; after 5 minutes it is", async () => {
  const w = world({ send: async () => response("low", 1) });
  loadPage(w.state, "https://www.example.org/");
  await analyzePage(w.deps, 1, { url: "https://www.example.org/" });
  loadPage(w.state, "https://www.example.org/other");
  await analyzePage(w.deps, 1, { url: "https://www.example.org/other" });
  assert.equal(w.log.sent.length, 1);
  w.advance(DEDUPE_MS + 1);
  await analyzePage(w.deps, 1, { url: "https://www.example.org/" });
  assert.equal(w.log.sent.length, 2);
});

test("report: always sent with user_reported, even if recently analysed; requires sign-in", async () => {
  const w = world({ send: async () => response("moderate", 30) });
  loadPage(w.state, "https://www.example.org/");
  await analyzePage(w.deps, 1, { url: "https://www.example.org/" });
  const reported = await reportPage(w.deps, 1);
  assert.equal(reported.ok, true);
  assert.equal(w.log.sent.at(-1).user_reported, true);
  assert.equal(w.state.result.verdict.level, "moderate");

  const signedOut = world({ settings: { token: null }, send: async () => response("low", 0) });
  loadPage(signedOut.state, "https://www.example.org/");
  assert.equal((await reportPage(signedOut.deps, 1)).ok, false);
  assert.equal(signedOut.log.sent.length, 0);
  assert.equal((await reportPage(world({ send: async () => response("low", 0) }).deps, 1)).ok, false); // no page in tab
});

// ---------------------------------------------------------------- manifest: permission minimisation
const extensionRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const manifest = JSON.parse(await readFile(join(extensionRoot, "manifest.json"), "utf8"));

test("manifest: Manifest V3 and an exact, minimal permission set", () => {
  assert.equal(manifest.manifest_version, 3);
  assert.deepEqual([...manifest.permissions].sort(), ["notifications", "storage", "webNavigation"]);
  for (const forbidden of ["tabs", "activeTab", "cookies", "history", "webRequest", "webRequestBlocking", "scripting", "declarativeNetRequest", "management", "downloads", "clipboardRead", "nativeMessaging"]) {
    assert.ok(!manifest.permissions.includes(forbidden), forbidden);
  }
});

test("manifest: no broad host access, no content scripts, no external messaging, no private-window access", () => {
  assert.ok(manifest.host_permissions.every((h) => /^http:\/\/(127\.0\.0\.1|localhost):\d+\/\*$/.test(h)), "only the local backend is pre-granted");
  assert.ok(!JSON.stringify(manifest).includes("<all_urls>"));
  assert.equal(manifest.content_scripts, undefined);
  assert.equal(manifest.externally_connectable, undefined);
  assert.equal(manifest.web_accessible_resources, undefined);
  assert.equal(manifest.incognito, "not_allowed");
  assert.match(manifest.content_security_policy.extension_pages, /script-src 'self'/);
  assert.ok(!/unsafe-inline|unsafe-eval/.test(manifest.content_security_policy.extension_pages));
});

test("manifest: every referenced file exists", () => {
  const referenced = [manifest.background.service_worker, manifest.action.default_popup, manifest.options_ui.page, ...Object.values(manifest.icons), "src/warning.html", "src/ui.css"];
  for (const file of referenced) assert.ok(existsSync(join(extensionRoot, file)), file);
});
