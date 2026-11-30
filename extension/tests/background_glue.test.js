import test from "node:test";
import assert from "node:assert/strict";

// A minimal in-memory fake of the chrome.* APIs that background.js uses.
function installFakeChrome() {
  const listeners = { beforeNavigate: [], committed: [], removed: [], message: [] };
  const area = (store) => ({
    get: async (keys) => {
      const list = typeof keys === "string" ? [keys] : keys;
      return Object.fromEntries(list.filter((k) => k in store).map((k) => [k, structuredClone(store[k])]));
    },
    set: async (patch) => { Object.assign(store, structuredClone(patch)); },
    remove: async (key) => { delete store[key]; },
  });
  const local = {}, session = {};
  const calls = { badges: [], notifications: [], tabUpdates: [], fetches: [] };
  globalThis.chrome = {
    runtime: { id: "ext-id", getURL: (p) => `chrome-extension://ext-id/${p}`, onMessage: { addListener: (fn) => listeners.message.push(fn) } },
    storage: { local: area(local), session: area(session) },
    webNavigation: {
      onBeforeNavigate: { addListener: (fn) => listeners.beforeNavigate.push(fn) },
      onCommitted: { addListener: (fn) => listeners.committed.push(fn) },
    },
    tabs: {
      onRemoved: { addListener: (fn) => listeners.removed.push(fn) },
      update: async (id, props) => { calls.tabUpdates.push({ id, ...props }); },
      goBack: async () => {},
    },
    action: {
      setBadgeText: async (a) => calls.badges.push(a.text),
      setBadgeBackgroundColor: async () => {},
      setTitle: async () => {},
    },
    notifications: { create: async (id, opts) => calls.notifications.push({ id, ...opts }) },
  };
  globalThis.fetch = async (url, init) => {
    calls.fetches.push({ url, body: JSON.parse(init.body), auth: init.headers.Authorization });
    return { status: 201, ok: true, json: async () => ({
      detection_status: "completed", alert_id: 5,
      detection: { risk_score: 80, risk_level: "critical", confidence: 0.9, explanation: { summary: "s", indicators: [], recommended_actions: [], notes: [] } },
    }) };
  };
  return { listeners, local, session, calls };
}

const until = async (predicate, ms = 2000) => {
  const end = Date.now() + ms;
  while (!predicate()) {
    if (Date.now() > end) throw new Error("condition not reached in time");
    await new Promise((r) => setTimeout(r, 5));
  }
};

const message = (listeners, payload, senderId = "ext-id") =>
  new Promise((resolve) => {
    const handled = listeners.message[0](payload, { id: senderId }, resolve);
    if (!handled) resolve(undefined);
  });

test("background.js: navigation events flow through to a blocked tab, and the warning page can be left or overridden", async () => {
  const env = installFakeChrome();
  env.local.token = "T"; env.local.tokenExpiresAt = Date.now() + 3_600_000; env.local.mode = "block";
  await import("../src/background.js");
  assert.equal(env.listeners.beforeNavigate.length, 1);
  assert.equal(env.listeners.committed.length, 1);
  assert.equal(env.listeners.message.length, 1);

  // frames other than the top frame are ignored
  env.listeners.beforeNavigate[0]({ tabId: 9, frameId: 3, url: "https://ads.example/" });
  env.listeners.committed[0]({ tabId: 9, frameId: 3, url: "https://ads.example/", transitionQualifiers: [] });

  const url = "https://login.bad-example.net/signin?session=SECRET";
  env.listeners.beforeNavigate[0]({ tabId: 7, frameId: 0, url: "https://short.example/x?t=1" });
  env.listeners.committed[0]({ tabId: 7, frameId: 0, url, transitionQualifiers: ["server_redirect"] });
  await until(() => env.calls.tabUpdates.length === 1);

  assert.equal(env.calls.fetches.length, 1, "only the top-frame navigation was analysed");
  assert.deepEqual(env.calls.fetches[0].body, {
    page_origin: "https://login.bad-example.net", redirect_chain: [{ origin: "https://short.example", kind: "http" }], user_reported: false,
  });
  assert.equal(env.calls.fetches[0].auth, "Bearer T");
  assert.match(env.calls.tabUpdates[0].url, /^chrome-extension:\/\/ext-id\/src\/warning\.html\?tab=7$/);
  assert.equal(env.calls.notifications.length, 1);
  assert.ok(!JSON.stringify(env.calls).includes("SECRET"), "no URL path/query ever leaves the extension");

  const info = await message(env.listeners, { type: "getBlockInfo", tabId: 7 });
  assert.equal(info.hasTarget, true);
  assert.equal(info.result.verdict.level, "critical");

  // messages from anything other than this extension are ignored
  assert.equal(await message(env.listeners, { type: "continueAnyway", tabId: 7 }, "some-other-extension"), undefined);
  assert.equal(env.calls.tabUpdates.length, 1);

  // the warning page's own navigation (non-http) must not be analysed
  env.listeners.committed[0]({ tabId: 7, frameId: 0, url: env.calls.tabUpdates[0].url, transitionQualifiers: [] });

  const reply = await message(env.listeners, { type: "continueAnyway", tabId: 7 });
  assert.deepEqual(reply, { ok: true });
  assert.equal(env.calls.tabUpdates.at(-1).url, url, "the user goes on to the original page");
  assert.ok(env.session["allow:https://login.bad-example.net"] > Date.now(), "30-minute allowance recorded");
  assert.equal(env.calls.fetches.length, 1, "the warning page itself was not sent to the backend");
});

test("background.js: closing a tab clears its state", async () => {
  const env = installFakeChrome();
  await import("../src/background.js?second");
  env.session["tab:4"] = { chain: {}, result: null };
  env.listeners.removed[0](4);
  await until(() => !("tab:4" in env.session));
});
