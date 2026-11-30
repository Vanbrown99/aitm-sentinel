import { card, emptyState, h, levelBadge, render, simBadge, table } from "../lib/dom.js";
import { pct } from "../lib/format.js";

export default async function lab({ api, user, container }) {
  const canRun = user.role === "analyst" || user.role === "admin";
  const resultHost = h("div", {});
  let scenarios;
  try {
    scenarios = await api.get("/api/lab/scenarios");
  } catch (error) {
    render(container, h("div", { class: "notice error", role: "alert" }, error.message));
    return;
  }

  async function run(scenario, button) {
    button.disabled = true;
    render(resultHost, h("p", { class: "muted" }, `Running “${scenario.title}”…`));
    try {
      const out = await api.post("/api/lab/run", { scenario_id: scenario.id });
      const f = out.final;
      const observed = f ? f.risk_level : "n/a";
      const agrees = f && ((scenario.category === "benign" && ["low", "moderate"].includes(f.risk_level) && f.alert_id === null) || (scenario.category === "attack-like" && ["moderate", "high", "critical"].includes(f.risk_level)));
      render(resultHost, card(`Result: ${out.title}`,
        h("div", { class: "notice sim-note" }, out.note),
        h("p", {}, simBadge(true), " Design intent: ", h("strong", {}, out.category), " · Observed level: ", levelBadge(observed), f ? ` ${f.risk_score}/100` : "",
          f && f.model_prediction !== null ? ` · ML (synthetic-trained, advisory) ${pct(f.model_prediction)}` : ""),
        h("p", { class: agrees ? "" : "muted" }, agrees ? "The detector's verdict is consistent with the scenario's design intent." : "The detector's verdict differs from the scenario's design intent. That is a finding to examine (a miss or a false alarm), not a bug to hide."),
        table([{ label: "Event", key: "event_type" }, { label: "Role", render: (r) => (r.analyzed ? "analysed" : "baseline history") },
          { label: "Subject", render: (r) => h("span", { class: "mono" }, r.subject ?? "–") }, { label: "Score", render: (r) => (r.risk_score === null ? "–" : `${r.risk_score}/100`) },
          { label: "Level", render: (r) => levelBadge(r.risk_level) }, { label: "Alert", render: (r) => (r.alert_id ? `#${r.alert_id}` : "–") }], out.results, { caption: "Scenario events" }),
        f ? h("p", {}, h("a", { class: "btn small", href: `#/explanations/${f.detection_id}` }, "Open the full explanation")) : null));
    } catch (error) {
      render(resultHost, h("div", { class: "notice error", role: "alert" }, error.message));
    } finally {
      button.disabled = false;
    }
  }

  render(container, h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Simulation laboratory"),
    h("p", { class: "muted" }, "Controlled scenarios made of synthetic telemetry. No real service is contacted and no real credentials, cookies or tokens exist. Everything created is flagged SIMULATED."))),
    scenarios.length ? h("div", { class: "grid cols-3" }, scenarios.map((s) => {
      const button = h("button", { class: "btn primary small", type: "button", disabled: !canRun, title: canRun ? "" : "Requires an analyst or admin account" }, "Run scenario");
      button.addEventListener("click", () => run(s, button));
      return card(s.title, h("p", {}, h("span", { class: `badge ${s.category === "benign" ? "level-low" : "level-high"}` }, s.category === "benign" ? "BENIGN" : "ATTACK-LIKE"), ` ${s.events} events`), h("p", { class: "muted" }, s.description), button);
    })) : card(null, emptyState("No scenarios")),
    resultHost);
}
