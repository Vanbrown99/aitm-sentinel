import test from "node:test";
import assert from "node:assert/strict";
import { ApiError, createApi } from "../js/lib/api.js";
import { describeError, ellipsis, fmtAgo, fmtTime, num, pct, queryString } from "../js/lib/format.js";
import { createLive, liveUrl } from "../js/lib/live.js";
import { matchRoute, parseHash } from "../js/lib/router.js";
import { layout } from "../js/lib/graph.js";

const memoryStorage = () => {
  const data = new Map();
  return { getItem: (k) => data.get(k) ?? null, setItem: (k, v) => data.set(k, v), removeItem: (k) => data.delete(k), data };
};
const reply = (status, body) => async () => ({ ok: status >= 200 && status < 300, status, json: async () => body, blob: async () => "BLOB" });

test("formatters", () => {
  assert.equal(pct(0.1234, 1), "12.3%");
  assert.equal(pct(null), "–");
  assert.equal(num(3.14159, 2), "3.14");
  assert.equal(num(undefined), "–");
  assert.equal(ellipsis("abcdef", 4), "abc…");
  assert.equal(fmtTime("garbage"), "–");
  assert.match(fmtTime("2025-06-01T12:00:00Z"), /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/);
  const now = Date.parse("2025-06-01T12:00:00Z");
  assert.equal(fmtAgo("2025-06-01T11:59:58Z", now), "just now");
  assert.equal(fmtAgo("2025-06-01T11:30:00Z", now), "30m ago");
  assert.equal(fmtAgo("2025-05-30T12:00:00Z", now), "2d ago");
  assert.equal(queryString({ a: 1, b: undefined, c: "x y", d: "" }), "?a=1&c=x%20y");
  assert.equal(queryString({}), "");
});

test("FastAPI error bodies become readable messages", () => {
  assert.equal(describeError("Invalid credentials", 401), "Invalid credentials");
  assert.equal(describeError([{ loc: ["body", "password"], msg: "too short" }], 422), "password: too short");
  assert.equal(describeError(undefined, 429), "Too many requests. Please wait and try again.");
  assert.equal(describeError(undefined, 500), "Request failed (500)");
});

test("api: sends the bearer token, JSON bodies and query strings; no cookies", async () => {
  const calls = [];
  const storage = memoryStorage();
  const api = createApi({ storage, fetchFn: async (url, init) => { calls.push({ url, init }); return reply(200, { ok: 1 })(); } });
  assert.equal(api.hasToken(), false);
  api.setToken("JWT");
  await api.post("/api/x", { a: 1 }, { q: "v" });
  await api.get("/api/y", { limit: 5 });
  assert.equal(calls[0].url, "/api/x?q=v");
  assert.equal(calls[0].init.headers.Authorization, "Bearer JWT");
  assert.equal(calls[0].init.headers["Content-Type"], "application/json");
  assert.equal(calls[0].init.body, '{"a":1}');
  assert.equal(calls[0].init.credentials, "omit");
  assert.equal(calls[1].url, "/api/y?limit=5");
  assert.equal(storage.data.get("aitm.token"), "JWT");
});

test("api: multipart uploads let the browser set the content type", async () => {
  let init;
  const api = createApi({ storage: memoryStorage(), fetchFn: async (u, i) => { init = i; return reply(200, {})(); } });
  const form = new FormData();
  form.append("file", new Blob(["x"]), "a.pcap");
  await api.upload("/api/network/pcap", form);
  assert.equal(init.body, form);
  assert.equal(init.headers["Content-Type"], undefined);
});

test("api: a 401 clears the token and signals the app, except on the login call itself", async () => {
  const storage = memoryStorage();
  let signalled = 0;
  const api = createApi({ storage, onUnauthorized: () => signalled++, fetchFn: reply(401, { detail: "Not authenticated" }) });
  api.setToken("OLD");
  await assert.rejects(api.get("/api/dashboard/overview"), (e) => e instanceof ApiError && e.status === 401 && e.message === "Not authenticated");
  assert.equal(api.hasToken(), false);
  assert.equal(signalled, 1);

  await assert.rejects(api.post("/api/auth/login", { username: "a", password: "b" }));
  assert.equal(signalled, 1, "a failed login must not look like an expired session");
});

test("api: validation errors, rate limits and unreachable servers", async () => {
  const msg = async (fetchFn) => { try { await createApi({ storage: memoryStorage(), fetchFn }).get("/x"); } catch (e) { return [e.status, e.message]; } };
  assert.deepEqual(await msg(reply(422, { detail: [{ loc: ["query", "limit"], msg: "must be >= 1" }] })), [422, "limit: must be >= 1"]);
  assert.deepEqual(await msg(reply(429, { error: "x" })), [429, "Too many requests. Please wait and try again."]);
  assert.deepEqual(await msg(async () => { throw new TypeError("fetch failed"); }), [0, "Cannot reach the server. Check that the backend is running."]);
});

test("api: blob download", async () => {
  const api = createApi({ storage: memoryStorage(), fetchFn: reply(200, null) });
  assert.equal(await api.blob("/api/reports/1/download"), "BLOB");
  await assert.rejects(createApi({ storage: memoryStorage(), fetchFn: reply(404, { detail: "Report not found" }) }).blob("/x"), /Report not found/);
});

// ---- live socket ----
class FakeSocket {
  static instances = [];
  constructor(url) { this.url = url; this.sent = []; FakeSocket.instances.push(this); }
  send(data) { this.sent.push(JSON.parse(data)); }
  close() { this.closed = true; this.onclose?.({ code: 1000 }); }
}
function liveHarness() {
  FakeSocket.instances = [];
  const timers = [];
  const live = createLive({ url: () => "ws://h/ws/live", getToken: () => "JWT", WebSocketImpl: FakeSocket, setTimer: (fn, ms) => { timers.push({ fn, ms }); return timers.length; }, clearTimer: () => {} });
  return { live, timers, socket: () => FakeSocket.instances.at(-1) };
}

test("live: authenticates with the first MESSAGE (token never in the URL), then dispatches events", () => {
  const { live, socket } = liveHarness();
  const seen = [];
  live.on("detection", (data) => seen.push(data));
  live.on("status", (s) => seen.push(s));
  live.start();
  socket().onopen();
  assert.deepEqual(socket().sent, [{ type: "auth", token: "JWT" }]);
  assert.ok(!socket().url.includes("JWT"));
  socket().onmessage({ data: JSON.stringify({ type: "ready" }) });
  socket().onmessage({ data: JSON.stringify({ type: "detection", data: { id: 7 } }) });
  socket().onmessage({ data: "not json" });
  assert.deepEqual(seen, ["connecting", "connected", { id: 7 }]);
  assert.equal(live.status, "connected");
});

test("live: reconnects with growing back-off; stops for refused or expired sessions", () => {
  const { live, timers, socket } = liveHarness();
  live.start();
  socket().onclose({ code: 1006 });
  assert.equal(live.status, "reconnecting");
  assert.equal(timers.at(-1).ms, 1000);
  timers.at(-1).fn();
  socket().onclose({ code: 1006 });
  assert.equal(timers.at(-1).ms, 2000);
  timers.at(-1).fn();
  socket().onmessage({ data: JSON.stringify({ type: "ready" }) });
  socket().onclose({ code: 1006 });
  assert.equal(timers.at(-1).ms, 1000, "back-off resets after a successful connection");

  const failures = [];
  live.on("auth-failed", (d) => failures.push(d.code));
  timers.at(-1).fn();
  const before = timers.length;
  socket().onclose({ code: 4401 });
  assert.deepEqual(failures, [4401]);
  assert.equal(live.status, "unauthorized");
  assert.equal(timers.length, before, "no reconnect after the token expired");
});

test("live: stop() closes the socket and prevents reconnecting; ws/wss follows the page protocol", () => {
  const { live, timers, socket } = liveHarness();
  live.start();
  const s = socket();
  live.stop();
  assert.ok(s.closed);
  assert.equal(live.status, "disconnected");
  assert.equal(timers.length, 0);
  assert.equal(liveUrl({ protocol: "https:", host: "a.example:8765" }), "wss://a.example:8765/ws/live");
  assert.equal(liveUrl({ protocol: "http:", host: "127.0.0.1:8765" }), "ws://127.0.0.1:8765/ws/live");
});

// ---- router + graph ----
test("router", () => {
  assert.deepEqual(parseHash(""), { path: "/", query: {} });
  assert.deepEqual(parseHash("#/alerts?status=open&x=1"), { path: "/alerts", query: { status: "open", x: "1" } });
  const routes = [{ path: "/" }, { path: "/explanations" }, { path: "/explanations/:id" }];
  assert.equal(matchRoute(routes, "/").route.path, "/");
  assert.deepEqual(matchRoute(routes, "/explanations/42").params, { id: "42" });
  assert.equal(matchRoute(routes, "/explanations").route.path, "/explanations");
  assert.equal(matchRoute(routes, "/nope"), null);
  assert.equal(matchRoute(routes, "/explanations/a%20b").params.id, "a b");
});

test("graph layout is deterministic, bounded and finite", () => {
  const nodes = Array.from({ length: 25 }, (_, i) => ({ id: `n${i}` }));
  const edges = nodes.slice(1).map((n, i) => ({ source: "n0", target: n.id })).concat([{ source: "n3", target: "ghost" }, { source: "n4", target: "n4" }]);
  const a = layout(nodes, edges, { width: 900, height: 560 });
  const b = layout(nodes, edges, { width: 900, height: 560 });
  assert.deepEqual([...a.entries()].map(([k, v]) => [k, v.x, v.y]), [...b.entries()].map(([k, v]) => [k, v.x, v.y]));
  for (const p of a.values()) {
    assert.ok(Number.isFinite(p.x) && Number.isFinite(p.y));
    assert.ok(p.x >= 30 && p.x <= 870 && p.y >= 30 && p.y <= 530);
  }
  const dist = (p, q) => Math.hypot(p.x - q.x, p.y - q.y);
  const linked = dist(a.get("n0"), a.get("n1"));
  const average = [...a.values()].reduce((s, p) => s + dist(p, a.get("n0")), 0) / a.size;
  assert.ok(linked < average * 1.5, "connected nodes are not pushed to the edge of the picture");
  assert.equal(layout([], []).size, 0);
  assert.equal(layout([{ id: "solo" }], []).size, 1);
  const overlap = layout([{ id: "a" }, { id: "b" }], []);
  assert.ok(Number.isFinite(overlap.get("a").x));
});
