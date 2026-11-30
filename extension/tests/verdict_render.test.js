import test from "node:test";
import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { decideAction, normalizeVerdict, statusBadge } from "../src/lib/verdict.js";
import { buildVerdictView, mount } from "../src/lib/render.js";

const completed = (level, score, extra = {}) => ({
  detection_status: "completed", alert_id: 7,
  detection: {
    risk_score: score, risk_level: level, confidence: 0.92, model_prediction: 0.88,
    explanation: {
      summary: "Rule-based suspicion score.", recommended_actions: ["Leave the page."], notes: ["Not proof."],
      indicators: [
        { indicator: "domain_similarity", points: 20, max_points: 20, reasons: ["look-alike"] },
        { indicator: "certificate", points: 0, max_points: 15, reasons: ["none"] },
      ],
      ml: { model_version: "v20250101T000000Z-s1", rf_probability: 0.88, anomaly_score: 0.4 },
      ...extra,
    },
  },
});

test("normalizeVerdict keeps only indicators that scored and coerces fields", () => {
  const v = normalizeVerdict(completed("high", 63));
  assert.equal(v.level, "high");
  assert.deepEqual(v.indicators.map((i) => i.name), ["Domain similarity"]);
  assert.equal(v.ml.probability, 0.88);
  assert.equal(v.alertId, 7);
});

test("normalizeVerdict handles skipped, failed and malformed responses", () => {
  assert.deepEqual(normalizeVerdict({ detection_status: "failed" }), { status: "failed", level: null });
  assert.equal(normalizeVerdict(null), null);
  assert.equal(normalizeVerdict({ detection_status: "completed", detection: { risk_level: "weird", explanation: {} } }).level, null);
});

test("normalizeVerdict caps oversized attacker-influenced strings", () => {
  const v = normalizeVerdict(completed("high", 60, { summary: "x".repeat(5000) }));
  assert.equal(v.summary.length, 300);
});

test("decideAction by mode and level", () => {
  const verdict = (level) => normalizeVerdict(completed(level, 80));
  assert.deepEqual(decideAction({ verdict: verdict("low"), mode: "block" }).block, false);
  const monitor = decideAction({ verdict: verdict("critical"), mode: "monitor" });
  assert.deepEqual([monitor.notify, monitor.block], [false, false]);
  const notify = decideAction({ verdict: verdict("high"), mode: "notify" });
  assert.deepEqual([notify.notify, notify.block], [true, false]);
  const block = decideAction({ verdict: verdict("high"), mode: "block" });
  assert.deepEqual([block.notify, block.block], [true, true]);
  assert.equal(decideAction({ verdict: verdict("critical"), mode: "block", allowed: true }).block, false);
  assert.equal(decideAction({ verdict: verdict("moderate"), mode: "block" }).block, false);
});

test("local-only warnings show a '?' badge and never block", () => {
  const action = decideAction({ verdict: null, local: { suspicious: true, reasons: ["x"] }, mode: "block" });
  assert.deepEqual([action.badge.text, action.block, action.notify], ["?", false, false]);
  assert.equal(statusBadge("auth_error").text, "!");
  assert.equal(statusBadge("whatever").text, "!");
});

// ---- rendering safety: hostile strings must only ever become text ----
function fakeDocument() {
  const make = (tag) => ({ tag, className: "", textContent: "", children: [], appendChild(c) { this.children.push(c); return c; } });
  return { createElement: make };
}
function collect(node, out = []) {
  out.push(node);
  node.children.forEach((c) => collect(c, out));
  return out;
}

test("hostile hostnames and reasons are rendered as text, never as markup", () => {
  const evil = "<img src=x onerror=alert(1)>";
  const verdict = normalizeVerdict(completed("high", 70, { indicators: [{ indicator: "domain_similarity", points: 20, max_points: 20, reasons: [evil] }], summary: evil }));
  const doc = fakeDocument();
  const root = doc.createElement("div");
  mount(doc, root, buildVerdictView({ origin: `https://${evil}.example`, status: "analyzed", verdict: { ...verdict, status: "completed" }, local: { suspicious: true, reasons: [evil] } }));
  const nodes = collect(root);
  assert.ok(nodes.some((n) => n.textContent.includes(evil)));
  assert.ok(nodes.every((n) => ["div", "p", "h3", "ul", "li", "strong"].includes(n.tag)), "only inert tags are ever created");
  assert.ok(nodes.every((n) => !("innerHTML" in n)));
});

test("view shows the right message for each non-analysed status", () => {
  for (const status of ["signed_out", "auth_error", "offline", "not_monitored", "error"]) {
    const doc = fakeDocument();
    const root = doc.createElement("div");
    mount(doc, root, buildVerdictView({ origin: "https://x.example", status, verdict: null, local: { suspicious: false, reasons: [] } }));
    assert.ok(collect(root).some((n) => n.className === "muted" && n.textContent.length > 20), status);
  }
});

test("source scan: no dynamic-code or raw-HTML sinks anywhere in the extension", async () => {
  const root = fileURLToPath(new URL("../src", import.meta.url));
  const files = [];
  const walk = async (dir) => {
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) await walk(path);
      else if (path.endsWith(".js") || path.endsWith(".html")) files.push(path);
    }
  };
  await walk(root);
  assert.ok(files.length >= 10);
  for (const file of files) {
    const code = await readFile(file, "utf8");
    for (const sink of ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "setTimeout(\"", "javascript:"]) {
      assert.ok(!code.includes(sink), `${file} contains ${sink}`);
    }
    if (file.endsWith(".html")) assert.ok(!/<script(?![^>]*\bsrc=)/i.test(code), `${file} has an inline script`);
  }
});
