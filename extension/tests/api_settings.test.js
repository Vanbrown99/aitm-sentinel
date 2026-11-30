import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { ApiError, AuthError, NetworkError, buildBrowserPayload, login, normalizeBackendUrl, sendBrowserEvent } from "../src/lib/api.js";
import { DEFAULTS, createSettingsStore, isSignedIn, sanitizePatch } from "../src/lib/settings.js";

const fakeResponse = (status, body) => ({ status, ok: status >= 200 && status < 300, json: async () => body });

test("payload contains origins only, whitelisted fields only", () => {
  const payload = buildBrowserPayload({
    pageOrigin: "https://login.example.com/oauth?code=SECRET&session=ABC#token",
    hops: [{ origin: "https://hop.example.net/r?token=XYZ", kind: "http", cookie: "SID=1", status_code: 302 }],
    userReported: true,
  });
  assert.deepEqual(payload, {
    page_origin: "https://login.example.com",
    redirect_chain: [{ origin: "https://hop.example.net", kind: "http" }],
    user_reported: true,
  });
  const text = JSON.stringify(payload);
  for (const secret of ["SECRET", "ABC", "XYZ", "cookie", "SID", "oauth"]) assert.ok(!text.includes(secret), secret);
});

test("payload drops non-http hops, unknown kinds become 'unknown', chain is capped at 20", () => {
  const hops = [{ origin: "chrome://x", kind: "http" }, { origin: "https://a.example", kind: "weird" }, ...Array.from({ length: 30 }, (_, i) => ({ origin: `https://h${i}.example`, kind: "http" }))];
  const payload = buildBrowserPayload({ pageOrigin: "https://p.example", hops });
  assert.equal(payload.redirect_chain.length, 20);
  assert.ok(payload.redirect_chain.every((h) => h.origin.startsWith("https://")));
  assert.throws(() => buildBrowserPayload({ pageOrigin: "chrome://settings" }));
});

test("shared fixture: the payload the extension builds equals the one the Python contract test posts", async () => {
  const fixture = JSON.parse(await readFile(new URL("./fixtures/browser_event_payload.json", import.meta.url)));
  const built = buildBrowserPayload({
    pageOrigin: "https://login.rnicrosoft-secure.example/signin?session=SECRET",
    hops: [{ origin: "https://redir.example.net/r?token=ABC", kind: "http" }, { origin: "https://stage.third.example", kind: "javascript" }],
  });
  assert.deepEqual(built, fixture);
});

test("backend URL rules: plain http only for localhost, no credentials, origin only", () => {
  assert.equal(normalizeBackendUrl("http://127.0.0.1:8765/some/path"), "http://127.0.0.1:8765");
  assert.equal(normalizeBackendUrl("https://sentinel.example.org/"), "https://sentinel.example.org");
  for (const bad of ["http://sentinel.example.org", "ftp://x", "https://user:pw@x.example", "nonsense", ""]) {
    assert.throws(() => normalizeBackendUrl(bad), bad);
  }
});

test("sendBrowserEvent sends a bearer token, omits cookies, and maps failures to typed errors", async () => {
  let seen;
  const ok = async (url, init) => { seen = { url, init }; return fakeResponse(201, { detection_status: "completed" }); };
  const settings = { backendUrl: "http://127.0.0.1:8765", token: "T0KEN" };
  const body = await sendBrowserEvent(ok, settings, { page_origin: "https://x.example", redirect_chain: [], user_reported: false });
  assert.equal(body.detection_status, "completed");
  assert.equal(seen.url, "http://127.0.0.1:8765/api/events/browser");
  assert.equal(seen.init.headers.Authorization, "Bearer T0KEN");
  assert.equal(seen.init.credentials, "omit");

  await assert.rejects(sendBrowserEvent(async () => fakeResponse(401, {}), settings, {}), AuthError);
  await assert.rejects(sendBrowserEvent(async () => fakeResponse(403, {}), settings, {}), AuthError);
  await assert.rejects(sendBrowserEvent(async () => fakeResponse(500, { detail: "boom" }), settings, {}), ApiError);
  await assert.rejects(sendBrowserEvent(async () => { throw new TypeError("fetch failed"); }, settings, {}), NetworkError);
});

test("a hanging backend times out instead of blocking forever", async () => {
  const hang = (url, init) => new Promise((_, reject) => init.signal.addEventListener("abort", () => reject(Object.assign(new Error("aborted"), { name: "AbortError" }))));
  await assert.rejects(sendBrowserEvent(hang, { backendUrl: "http://127.0.0.1:8765", token: "t" }, {}, 50), NetworkError);
});

test("login returns a token and expiry, never the password", async () => {
  let sentBody;
  const fetchFn = async (url, init) => { sentBody = JSON.parse(init.body); return fakeResponse(200, { access_token: "JWT", expires_in: 3600 }); };
  const result = await login(fetchFn, "http://127.0.0.1:8765", "analyst", "pw-123456789", 1_000_000);
  assert.deepEqual(result, { token: "JWT", expiresAt: 1_000_000 + 3570 * 1000 });
  assert.equal(sentBody.username, "analyst");
  assert.ok(!JSON.stringify(result).includes("pw-123456789"));
  await assert.rejects(login(async () => fakeResponse(401, { detail: "Invalid credentials" }), "http://127.0.0.1:8765", "a", "b"), AuthError);
});

test("settings: defaults, validation, normalisation and token expiry", async () => {
  const memory = {};
  const area = { get: async (keys) => Object.fromEntries(keys.filter((k) => k in memory).map((k) => [k, memory[k]])), set: async (patch) => Object.assign(memory, patch) };
  const store = createSettingsStore(area);
  assert.deepEqual(await store.get(), DEFAULTS);

  await store.set({ mode: "block", ignoredOrigins: ["https://intranet.example.org/path", "garbage", "https://intranet.example.org"] });
  const saved = await store.get();
  assert.equal(saved.mode, "block");
  assert.deepEqual(saved.ignoredOrigins, ["https://intranet.example.org"]);

  assert.throws(() => sanitizePatch({ mode: "destroy" }));
  assert.throws(() => sanitizePatch({ unknown: 1 }));
  assert.throws(() => sanitizePatch({ backendUrl: "http://remote.example.org" }));

  assert.equal(isSignedIn({ token: "t", tokenExpiresAt: 2000 }, 1000), true);
  assert.equal(isSignedIn({ token: "t", tokenExpiresAt: 500 }, 1000), false);
  assert.equal(isSignedIn({ token: null, tokenExpiresAt: 9999 }, 1000), false);

  await store.set({ token: "T", tokenExpiresAt: 5, username: "u" });
  await store.clearAuth();
  assert.deepEqual([memory.token, memory.tokenExpiresAt, memory.username], [null, 0, null]);
});
