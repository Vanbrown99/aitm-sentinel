import { card, emptyState, h, levelBadge, render, simBadge } from "../lib/dom.js";
import { INDICATOR_LABELS, fmtTime, num, pct } from "../lib/format.js";

function meterRow(label, value, max, text) {
  return h("div", { class: "meter-row" }, h("span", {}, label), h("meter", { min: 0, max: max || 1, value, "aria-label": `${label}: ${text}` }), h("span", { class: "mono" }, text));
}

function detail(d, { canAnalyze, api, reload }) {
  const x = d.explanation ?? {};
  const indicators = x.indicators ?? [];
  const ml = x.ml && x.ml.model_version ? x.ml : null;
  const correlated = x.correlated_events ?? { browser: [], network: [] };
  const reanalyze = h("button", { class: "btn small", type: "button" }, "Re-analyse");
  reanalyze.addEventListener("click", async () => {
    reanalyze.disabled = true;
    try {
      const out = await api.post("/api/detection/analyze", { event_type: d.event_type, event_id: d.event_id });
      reload(out.detection.id);
    } catch (e) { alert(e.message); reanalyze.disabled = false; }
  });

  return h("div", {},
    card(null,
      h("div", { class: "score-row" }, h("span", { class: "score-big" }, `${d.risk_score}`), h("span", { class: "muted" }, "/ 100 rule-based suspicion score"), levelBadge(d.risk_level), simBadge(d.is_simulated)),
      h("p", { class: "mono" }, d.subject), h("p", { class: "muted" }, `Detection #${d.id} · ${d.event_type} event #${d.event_id} · ${fmtTime(d.created_at)}`),
      x.summary ? h("p", {}, x.summary) : null,
      h("div", { class: "inline" }, canAnalyze ? reanalyze : null)),
    h("div", { class: "grid cols-2" },
      card("Rule-based assessment", meterRow("Score", d.risk_score, 100, `${d.risk_score}/100`),
        meterRow("Evidence confidence", d.confidence ?? 0, 1, pct(d.confidence)),
        meterRow("Evidence coverage", x.coverage ?? 0, 1, pct(x.coverage)),
        h("p", { class: "muted" }, "Confidence describes how much evidence was available and how much of it agrees. It is a heuristic, not a probability.")),
      card("Machine-learning view (advisory)", ml ? h("div", {},
        meterRow("Random Forest", ml.rf_probability, 1, pct(ml.rf_probability)), meterRow("Anomaly (Isolation Forest)", ml.anomaly_score, 1, pct(ml.anomaly_score)),
        meterRow("Combined", ml.combined_score, 1, pct(ml.combined_score)),
        h("p", { class: "muted" }, `Model ${ml.model_version}. ${ml.note}`))
        : h("p", { class: "muted" }, "No model was active when this detection was made. Train one on the ML performance page."),
        h("p", { class: "muted" }, "Kept separate from the rule score on purpose: the two are different kinds of evidence."))),
    card("Evidence: why this score",
      indicators.length ? indicators.map((i) => h("div", {},
        meterRow(INDICATOR_LABELS[i.indicator] ?? i.indicator, i.points, i.max_points, i.applicable ? `${i.points}/${i.max_points}` : "no data"),
        i.reasons.length ? h("ul", {}, i.reasons.map((r) => h("li", { class: i.points ? "" : "muted" }, r))) : null)) : h("p", { class: "muted" }, "No indicator details were stored."),
      x.floor_applied ? h("p", { class: "muted" }, "A single very strong indicator raised the score to the configured minimum.") : null),
    h("div", { class: "grid cols-2" },
      card("Recommended actions", (x.recommended_actions ?? []).length ? h("ul", {}, x.recommended_actions.map((a) => h("li", {}, a))) : h("p", { class: "muted" }, "None")),
      card("Notes and context", h("ul", {}, (x.notes ?? []).map((n) => h("li", {}, n))),
        h("p", { class: "muted" }, `Correlated events: ${correlated.browser.length} browser, ${correlated.network.length} network.${x.baseline_latency_ms ? ` Latency baseline ${num(x.baseline_latency_ms)} ms.` : ""}`))));
}

export default async function explanations({ api, user, params, container, navigate }) {
  const canAnalyze = user.role === "analyst" || user.role === "admin";
  let level = "";
  const listHost = h("div", {});
  const detailHost = h("div", {}, card(null, emptyState("Select a detection", "Pick one from the list to see exactly why it received its score.")));
  const filter = h("select", { id: "lvl", onchange: (e) => { level = e.target.value; loadList(); } },
    h("option", { value: "" }, "all levels"), ["critical", "high", "moderate", "low"].map((l) => h("option", { value: l }, l)));

  async function show(id) {
    render(detailHost, h("p", { class: "muted" }, "Loading…"));
    try {
      const d = await api.get(`/api/detection/${id}`);
      render(detailHost, detail(d, { canAnalyze, api, reload: (newId) => navigate(`#/explanations/${newId}`) }));
      for (const el of listHost.querySelectorAll(".list-item")) {
        if (el.dataset.id === String(id)) el.setAttribute("aria-current", "true");
        else el.removeAttribute("aria-current");
      }
    } catch (error) {
      render(detailHost, h("div", { class: "notice error", role: "alert" }, error.message));
    }
  }

  async function loadList() {
    const page = await api.get("/api/detection/results", { limit: 50, risk_level: level || undefined });
    render(listHost, page.items.length ? page.items.map((d) => h("div", {
      class: "list-item", tabindex: 0, role: "button", dataset: { id: String(d.id) }, "aria-current": String(d.id) === String(params.id) ? "true" : undefined,
      onclick: () => navigate(`#/explanations/${d.id}`), onkeydown: (e) => { if (e.key === "Enter") navigate(`#/explanations/${d.id}`); },
    }, h("div", {}, levelBadge(d.risk_level), " ", simBadge(d.is_simulated), " ", `${d.risk_score}/100`), h("div", { class: "mono" }, d.subject), h("div", { class: "muted" }, fmtTime(d.created_at))))
      : emptyState("No detections", "Detections are created when events are ingested."));
  }

  render(container, h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Detection explanations"),
    h("p", { class: "muted" }, "Every score is explained: which indicators fired, how many points each added, and what evidence was missing."))),
    h("div", { class: "split" }, h("div", {}, h("div", { class: "inline" }, h("label", { for: "lvl" }, "Filter"), filter), listHost), detailHost));
  await loadList();
  if (params.id) await show(params.id);
}
