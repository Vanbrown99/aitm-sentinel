import { chartsAvailable, makeChart } from "../lib/charts.js";
import { card, emptyState, h, render, table } from "../lib/dom.js";
import { fmtTime, num, pct } from "../lib/format.js";

const NAMES = {
  rule_based_default: "Rule-based (default threshold 50)", rule_based_tuned: "Rule-based (threshold tuned on validation)",
  random_forest: "Random Forest", isolation_forest: "Isolation Forest", combined: "Combined (rule + RF + IF)",
};
const SPLITS = { test_unseen: "Test: UNSEEN scenario families", test_seen: "Test: seen families", validation: "Validation (used for tuning)" };

export default async function ml({ api, user, container, onCleanup }) {
  const isAdmin = user.role === "admin";
  const cleanups = [];
  onCleanup(() => cleanups.splice(0).forEach((fn) => fn()));
  const host = h("div", {});
  const message = h("p", { class: "form-error", role: "status" });

  async function load() {
    cleanups.splice(0).forEach((fn) => fn());
    const status = await api.get("/api/ml/status");
    const parts = [h("div", { class: "notice warn" }, h("strong", {}, "Synthetic data only. "), status.warning)];
    let report = null;
    if (status.active_version) {
      try { report = await api.get("/api/ml/evaluation"); } catch { report = null; }
    }

    if (isAdmin) parts.push(trainCard());
    parts.push(card("Model versions", status.versions.length ? table([
      { label: "Version", render: (v) => h("span", { class: "mono" }, v.version) }, { label: "Created", render: (v) => fmtTime(v.created_at) },
      { label: "Seed", key: "seed" }, { label: "Samples / family", key: "samples_per_family" },
      { label: "State", render: (v) => (v.active ? h("span", { class: "badge level-low" }, "ACTIVE") : isAdmin ? h("button", { class: "btn small", type: "button", onclick: () => activate(v.version) }, "Activate") : "–") },
    ], status.versions) : emptyState("No model trained yet", isAdmin ? "Use the form above. Training takes about 40 seconds." : "An administrator can train one.")));

    if (report) {
      parts.push(h("div", { class: "notice sim-note" }, report.disclaimer));
      const canvas = h("canvas", { role: "img", "aria-label": "F1-score and false-positive rate by detector" });
      const detectors = Object.keys(NAMES);
      const unseen = report.metrics.test_unseen;
      const seen = report.metrics.test_seen;
      parts.push(card("Detector comparison: F1-score on seen vs UNSEEN families",
        chartsAvailable() ? h("div", { class: "chart-box" }, canvas) : h("p", { class: "muted" }, "Charts unavailable; see the tables below."),
        h("p", { class: "muted" }, "Near-perfect scores on seen families mostly show that the synthetic scenarios are easy to separate. The unseen-family result is the more informative one.")));
      for (const split of Object.keys(SPLITS)) {
        parts.push(card(SPLITS[split], table([
          { label: "Detector", render: (d) => NAMES[d.name] }, { label: "Accuracy", render: (d) => pct(d.m.accuracy, 1) }, { label: "Precision", render: (d) => pct(d.m.precision, 1) },
          { label: "Recall", render: (d) => pct(d.m.recall, 1) }, { label: "F1", render: (d) => num(d.m.f1_score, 3) }, { label: "False-positive rate", render: (d) => pct(d.m.false_positive_rate, 1) },
          { label: "ROC AUC", render: (d) => num(d.m.roc_auc, 3) }, { label: "Threshold", render: (d) => num(d.m.threshold, 2) },
        ], detectors.map((name) => ({ name, m: report.metrics[split][name] })), { caption: SPLITS[split] })));
      }
      const fam = report.per_family.test_unseen;
      const families = Object.keys(fam.random_forest);
      parts.push(card("Per-family flag rate on UNSEEN families",
        h("p", { class: "muted" }, "For attack-like families this is recall; for benign families it is the false-positive rate."),
        table([{ label: "Family", render: (f) => f.name }, { label: "Intent", render: (f) => fam.random_forest[f.name].label }, { label: "Samples", render: (f) => fam.random_forest[f.name].n },
          ...detectors.map((d) => ({ label: NAMES[d].split(" (")[0] + (d.startsWith("rule") ? (d.endsWith("tuned") ? " (tuned)" : " (default)") : ""), render: (f) => pct(fam[d][f.name].flagged_rate) }))],
        families.map((name) => ({ name })), { caption: "Per-family flag rate" })));
      const perf = report.performance;
      parts.push(card("Cost per event", h("p", { class: "muted" }, perf.note + " Rule-based and combined timings include feature extraction."),
        table([{ label: "Detector", render: (r) => r.name }, { label: "Mean (ms)", render: (r) => num(r.v.mean_ms, 2) }, { label: "p95 (ms)", render: (r) => num(r.v.p95_ms, 2) },
          { label: "CPU (ms/event)", render: (r) => num(r.v.cpu_ms_per_event, 2) }, { label: "RSS change (MB)", render: (r) => num(r.v.rss_delta_mb, 2) }],
        Object.entries(perf).filter(([k]) => k !== "note").map(([name, v]) => ({ name, v })), { caption: "Cost per event" })));
      render(host, ...parts);
      if (chartsAvailable()) {
        makeChart(canvas, { type: "bar", data: { labels: detectors.map((d) => NAMES[d].split(" (")[0] + (d.startsWith("rule") ? (d.endsWith("tuned") ? " (tuned)" : " (default)") : "")),
          datasets: [{ label: "F1 on seen families", data: detectors.map((d) => seen[d].f1_score), backgroundColor: "#4493f8" },
            { label: "F1 on UNSEEN families", data: detectors.map((d) => unseen[d].f1_score), backgroundColor: "#f0883e" },
            { label: "False-positive rate (unseen)", data: detectors.map((d) => unseen[d].false_positive_rate), backgroundColor: "#f85149" }] },
          options: { scales: { y: { min: 0, max: 1 } } } }, cleanups);
      }
      return;
    }
    render(host, ...parts);
  }

  function trainCard() {
    const seed = h("input", { id: "seed", type: "number", min: 0, value: 42 });
    const per = h("input", { id: "per", type: "number", min: 50, max: 1000, value: 300 });
    const btn = h("button", { class: "btn primary", type: "submit" }, "Generate synthetic data and train");
    const form = h("form", {}, h("div", { class: "inline" }, h("label", { for: "seed" }, "Seed"), seed, h("label", { for: "per" }, "Samples per scenario family"), per, btn), message);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      btn.disabled = true;
      message.textContent = "Training… this takes about 40 seconds.";
      try { const out = await api.post("/api/ml/train", { seed: Number(seed.value), samples_per_family: Number(per.value) }); message.textContent = `Trained and activated ${out.version}.`; await load(); } catch (err) { message.textContent = err.message; } finally { btn.disabled = false; }
    });
    return card("Train a new model version", h("p", { class: "muted" }, "Generates a labelled SYNTHETIC dataset (some scenario families are held out for testing), trains both models, tunes thresholds on validation data only, and activates the result."), form);
  }

  async function activate(version) {
    message.textContent = "";
    try { await api.post("/api/ml/activate", { version }); await load(); } catch (err) { message.textContent = err.message; }
  }

  render(container, h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Machine-learning performance"),
    h("p", { class: "muted" }, "Rule-based detection compared with Random Forest, Isolation Forest and the combined framework, on separate training, validation and test data."))), host);
  await load();
}
