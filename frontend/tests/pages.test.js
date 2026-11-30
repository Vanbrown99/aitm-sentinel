// Runs every page's REAL code against a fake DOM and stubbed API responses shaped like the backend's.
// It cannot prove the pages look right (see the browser check), but it catches runtime mistakes: undefined
// variables, wrong property names, unhandled empty states, unescaped data.
import test from "node:test";
import assert from "node:assert/strict";
import { createFakeDocument, FakeElement } from "./fakeDom.js";
import { setDocument } from "../js/lib/dom.js";

const doc = createFakeDocument();
setDocument(doc);
globalThis.document = doc;
globalThis.alert = () => {};

const EVIL = "<script>alert(1)</script>";
const NOW = "2025-06-01T12:00:00+00:00";
const level = (l, score) => ({ risk_level: l, risk_score: score });

const detection = (id, l = "high", score = 63, extra = {}) => ({
  id, event_type: "browser", event_id: id, subject: `https://login.${EVIL}.example`, is_simulated: id % 2 === 0, ...level(l, score),
  model_prediction: 0.88, confidence: 0.92, created_at: NOW,
  explanation: {
    summary: `Rule-based suspicion score ${score}/100. ${EVIL}`, coverage: 1, floor_applied: true, baseline_latency_ms: 50,
    indicators: [
      { indicator: "domain_similarity", points: 20, max_points: 20, applicable: true, reasons: [EVIL] },
      { indicator: "certificate", points: 0, max_points: 15, applicable: false, reasons: ["No data of this kind was available for this event."] },
    ],
    recommended_actions: ["Leave the page."], notes: ["Not proof."], correlated_events: { browser: [1], network: [2] },
    ml: { model_version: "v20250101T000000Z-s1", rf_probability: 0.9, anomaly_score: 0.4, combined_score: 0.7, note: "Synthetic." }, ...extra,
  },
});
const alertRow = (id) => ({ id, detection_id: id, subject: "https://x.example", is_simulated: true, title: `[SIMULATED] ${EVIL}`, description: "desc", severity: "high", status: "open", created_at: NOW, updated_at: NOW });
const metrics = (f1) => ({ n: 10, tp: 5, fp: 0, tn: 5, fn: 0, accuracy: 1, precision: 1, recall: 1, f1_score: f1, false_positive_rate: 0, roc_auc: 0.99, average_precision: 0.9, threshold: 0.5 });
const DETECTORS = ["rule_based_default", "rule_based_tuned", "random_forest", "isolation_forest", "combined"];
const perSplit = (f1) => Object.fromEntries(DETECTORS.map((d) => [d, metrics(f1)]));
const perFamily = () => Object.fromEntries(DETECTORS.map((d) => [d, { benign_cdn_short_ttl: { label: "benign", n: 5, flagged_rate: 0.1 }, attack_unusual_tls: { label: "attack", n: 5, flagged_rate: 0.5 } }]));
const timing = { events: 10, mean_ms: 4, p95_ms: 6, cpu_ms_per_event: 3, rss_delta_mb: 0.1 };

const RESPONSES = {
  "/api/dashboard/overview": { browser_events: 3, network_events: 2, simulated_events: 4, detections: 5, open_alerts: 1, alerts_by_severity: { low: 0, moderate: 0, high: 1, critical: 0 }, detections_by_risk_level: { low: 1, moderate: 1, high: 2, critical: 1 }, last_event_at: NOW },
  "/api/dashboard/statistics": { events_per_day: [{ day: "2025-06-01", browser_events: 3, network_events: 2 }], top_domains: [{ domain_name: EVIL, events: 3 }] },
  "/api/alerts": { items: [alertRow(1), alertRow(2)], total: 2, limit: 50, offset: 0 },
  "/api/detection/results": { items: [detection(1), detection(2, "low", 3)], total: 2, limit: 50, offset: 0 },
  "/api/detection/1": detection(1), "/api/detection/analyze": { detection: detection(9) },
  "/api/events": { items: [{ id: 1, event_type: "browser", timestamp: NOW, summary: `https://${EVIL}`, is_simulated: false, user_reported: true }], total: 1, limit: 25, offset: 0 },
  "/api/network/overview": { events_considered: 2, by_protocol: { TLS: 2 }, tls_versions: { "TLS1.2": 1, "TLS1.3": 1 }, self_signed_certificates: 1, top_destinations: [{ destination: EVIL, events: 2 }], latency: { samples: 2, mean_ms: 100, p95_ms: 200 }, simulated_events: 2 },
  "/api/threats": { items: [{ id: 1, domain_name: EVIL, first_seen: NOW, last_seen: NOW, reputation_status: "unknown", browser_events: 2, max_risk_score: 60, max_risk_level: "high" }], total: 1, limit: 100, offset: 0 },
  "/api/threats/relationships": { nodes: [{ id: "domain:a", type: "domain", label: EVIL, simulated: true, events: 2, risk_level: "high", risk_score: 60 }, { id: "ip:1.2.3.4", type: "ip", label: "1.2.3.4", simulated: false, events: 0, risk_level: null, risk_score: null }, { id: "cert:ab", type: "certificate", label: "CN=x", simulated: true, events: 0, risk_level: null, risk_score: null }],
    edges: [{ source: "domain:a", target: "ip:1.2.3.4", kind: "resolves_to", weight: 2, simulated: true }, { source: "domain:a", target: "cert:ab", kind: "presents_cert", weight: 1, simulated: false }], shared_infrastructure: [{ node: "ip:1.2.3.4", type: "ip", label: "1.2.3.4", domains: ["a", "b"] }], truncated: false, evidence: { browser_events: 1, network_events: 2 }, note: "n" },
  "/api/investigations": { items: [{ id: 1, alert_id: 1, analyst_notes: EVIL, investigation_status: "open", created_at: NOW }], total: 1, limit: 100, offset: 0 },
  "/api/ml/status": { active_version: "v20250101T000000Z-s1", versions: [{ version: "v20250101T000000Z-s1", created_at: NOW, seed: 1, samples_per_family: 50, active: true, is_synthetic: true }], feature_count: 35, warning: "Synthetic only." },
  "/api/ml/evaluation": { version: "v1", disclaimer: "All data is SYNTHETIC.", metrics: { validation: perSplit(1), test_seen: perSplit(0.99), test_unseen: perSplit(0.85) }, per_family: { test_unseen: perFamily() }, performance: { note: "indicative", rule_based: timing, random_forest: timing, isolation_forest: timing, combined: timing } },
  "/api/lab/scenarios": [{ id: "combined_indicators", title: "Combined", description: "d", category: "attack-like", events: 2 }, { id: "legitimate_authentication", title: "Legit", description: "d", category: "benign", events: 2 }],
  "/api/lab/run": { scenario_id: "combined_indicators", title: "Combined", category: "attack-like", simulated: true, note: "SIMULATED: synthetic.", final: { detection_id: 3, event_type: "browser", event_id: 1, analyzed: true, subject: "https://x", risk_score: 70, risk_level: "high", confidence: 1, alert_id: 4, model_prediction: 0.9 }, results: [{ event_type: "browser", event_id: 1, analyzed: true, detection_id: 3, subject: "https://x", risk_score: 70, risk_level: "high", confidence: 1, alert_id: 4, model_prediction: null }] },
  "/api/reports": { items: [{ id: 1, report_type: "summary_pdf", generated_at: NOW, generated_by: 1 }], total: 1, limit: 50, offset: 0 },
  "/api/system/settings": { environment: "development", database_dialect: "sqlite", access_token_minutes: 60, cors_origins: ["http://x"], rate_limiting: true, max_pcap_mb: 20, lab_enabled: true, live_capture_interfaces_configured: 0, detection: { weights: { domain_similarity: 20, redirect_chain: 20, tls_anomaly: 15, certificate: 15, connection_behavior: 15, origin_inconsistency: 15 }, level_thresholds: { moderate: 25, high: 50, critical: 75 }, alert_min_level: "high", allowlisted_domains: 0, expected_auth_hosts: 0, weights_note: "illustrative" } },
  "/api/auth/users": [{ id: 1, username: "admin", email: "a@x", role: "admin", is_active: true, created_at: NOW }, { id: 2, username: "bob", email: "b@x", role: "viewer", is_active: true, created_at: NOW }],
};

const EMPTY = {
  "/api/dashboard/overview": { browser_events: 0, network_events: 0, simulated_events: 0, detections: 0, open_alerts: 0, alerts_by_severity: { low: 0, moderate: 0, high: 0, critical: 0 }, detections_by_risk_level: { low: 0, moderate: 0, high: 0, critical: 0 }, last_event_at: null },
  "/api/dashboard/statistics": { events_per_day: [], top_domains: [] },
  "/api/network/overview": { events_considered: 0, by_protocol: {}, tls_versions: {}, self_signed_certificates: 0, top_destinations: [], latency: { samples: 0, mean_ms: null, p95_ms: null }, simulated_events: 0 },
  "/api/threats/relationships": { nodes: [], edges: [], shared_infrastructure: [], truncated: false, evidence: { browser_events: 0, network_events: 0 }, note: "n" },
  "/api/ml/status": { active_version: null, versions: [], feature_count: 35, warning: "Synthetic only." },
};

function stubApi(responses, fallbackEmpty = false) {
  const calls = [];
  const lookup = (path) => {
    if (path in responses) return responses[path];
    if (fallbackEmpty) return { items: [], total: 0, limit: 50, offset: 0 };
    throw new Error(`unexpected request ${path}`);
  };
  return {
    calls,
    get: async (path, query) => { calls.push(["GET", path, query]); return lookup(path); },
    post: async (path, body) => { calls.push(["POST", path, body]); return lookup(path); },
    patch: async (path, body) => { calls.push(["PATCH", path, body]); return { id: 1 }; },
    upload: async (path) => { calls.push(["UPLOAD", path]); return { ingested: 1, skipped: 0, simulated: true, warnings: [], results: [{ destination: "x.example", protocol: "TLS", latency_ms: 5, latency_source: "tcp_rtt", risk_score: 10, risk_level: "low" }] }; },
    blob: async () => new Blob(["x"]),
  };
}

const fakeLive = () => {
  const handlers = {};
  return { status: "connected", on: (type, fn) => { handlers[type] = fn; return () => {}; }, handlers };
};

async function mountPage(name, { api, user = { id: 1, username: "admin", email: "a@x", role: "admin" }, params = {}, live = fakeLive() }) {
  const container = new FakeElement("main");
  const cleanups = [];
  const navigations = [];
  const module = await import(`../js/pages/${name}.js`);
  await module.default({ api, live, user, params, query: {}, container, onCleanup: (fn) => cleanups.push(fn), navigate: (h) => navigations.push(h) });
  return { container, cleanups, navigations, live };
}

const assertSafe = (container) => {
  const all = [...container.walk()];
  assert.ok(!all.some((n) => n.tag === "script" || n.tag === "img" || n.tag === "iframe"), "attacker markup became an element");
  assert.ok(all.every((n) => !n.attributes.style && !Object.keys(n.attributes).some((a) => a.startsWith("on"))), "inline style/handler attribute found");
};

const PAGES = ["overview", "live", "network", "browser", "threats", "explanations", "alerts", "investigations", "ml", "lab", "reports", "settings"];

for (const name of PAGES) {
  test(`${name}: renders with data, shows hostile text as text, and creates no unsafe elements`, async () => {
    const { container } = await mountPage(name, { api: stubApi(RESPONSES), params: name === "explanations" ? { id: "1" } : {} });
    assert.ok(container.textContent.length > 40, "page rendered content");
    assertSafe(container);
  });
}

for (const name of ["overview", "network", "threats", "ml", "browser", "explanations"]) {
  test(`${name}: renders honest empty states when the backend has no data`, async () => {
    const { container } = await mountPage(name, { api: stubApi(EMPTY, true), params: {} });
    assert.ok(container.textContent.length > 20);
    assertSafe(container);
  });
}

test("overview shows no invented numbers: an empty backend gives an explicit empty state", async () => {
  const { container } = await mountPage("overview", { api: stubApi(EMPTY, true) });
  assert.match(container.textContent, /No data yet/);
  assert.ok(![...container.walk()].some((n) => n.className === "stat-value" && !["0", "–"].includes(n.textContent)), "all counters are zero or empty");
});

test("simulated records are labelled SIMULATED on the pages that list them", async () => {
  for (const name of ["alerts", "live", "browser", "network"]) {
    const { container } = await mountPage(name, { api: stubApi(RESPONSES), user: { id: 1, username: "a", email: "a@x", role: "analyst" } });
    assert.match(container.textContent, /SIMULATED/, name);
  }
});

test("viewers do not get write controls", async () => {
  const viewer = { id: 3, username: "v", email: "v@x", role: "viewer" };
  const alerts = await mountPage("alerts", { api: stubApi(RESPONSES), user: viewer });
  assert.ok(!/Acknowledge|Resolve|Investigate/.test(alerts.container.textContent));
  const network = await mountPage("network", { api: stubApi(RESPONSES), user: viewer });
  assert.ok(!/Analyse capture/.test(network.container.textContent));
  const lab = await mountPage("lab", { api: stubApi(RESPONSES), user: viewer });
  assert.ok(lab.container.findAll((n) => n.tag === "button").every((b) => b.disabled === true));
  const ml = await mountPage("ml", { api: stubApi(RESPONSES), user: viewer });
  assert.ok(!/Generate synthetic data and train/.test(ml.container.textContent));
  const settings = await mountPage("settings", { api: stubApi(RESPONSES), user: viewer });
  assert.match(settings.container.textContent, /Only administrators/);
});

test("analyst actions call the right endpoints", async () => {
  const analyst = { id: 2, username: "an", email: "an@x", role: "analyst" };
  const api = stubApi(RESPONSES);
  const { container, navigations } = await mountPage("alerts", { api, user: analyst });
  const button = (label) => container.find((n) => n.tag === "button" && n.textContent === label);
  button("Acknowledge").click();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(api.calls.find((c) => c[0] === "PATCH"), ["PATCH", "/api/alerts/1", { status: "acknowledged" }]);
  button("Investigate").click();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(api.calls.find((c) => c[0] === "POST"), ["POST", "/api/investigations", { alert_id: 1, analyst_notes: "" }]);
  assert.deepEqual(navigations, ["#/investigations"]);
});

test("live page prepends pushed detections and survives a resync request", async () => {
  const api = stubApi(RESPONSES);
  const { container, live } = await mountPage("live", { api });
  const before = container.textContent;
  live.handlers.detection({ id: 99, event_type: "network", subject: "pushed.example", is_simulated: true, risk_score: 80, risk_level: "critical", model_prediction: null, alert_id: 5 });
  assert.match(container.textContent, /pushed\.example/);
  assert.ok(container.textContent.length > before.length);
  await live.handlers.resync();
  assert.ok(!/pushed\.example/.test(container.textContent), "resync reloads from the database");
});

test("lab run shows the simulated note and the explanation link", async () => {
  const analyst = { id: 2, username: "an", email: "an@x", role: "analyst" };
  const api = stubApi(RESPONSES);
  const { container } = await mountPage("lab", { api, user: analyst });
  container.find((n) => n.tag === "button" && n.textContent === "Run scenario").click();
  await new Promise((r) => setTimeout(r, 0));
  assert.match(container.textContent, /SIMULATED: synthetic/);
  const link = container.find((n) => n.tag === "a" && n.textContent === "Open the full explanation");
  assert.equal(link.attributes.href, "#/explanations/3");
});
