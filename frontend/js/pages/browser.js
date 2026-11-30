import { card, emptyState, h, levelBadge, render, simBadge, stat, table } from "../lib/dom.js";
import { fmtTime, pct } from "../lib/format.js";

export default async function browserProtection({ api, container, navigate }) {
  const [events, detections, overview] = await Promise.all([
    api.get("/api/events", { event_type: "browser", limit: 25 }),
    api.get("/api/detection/results", { limit: 200 }),
    api.get("/api/dashboard/overview"),
  ]);
  const browserDetections = detections.items.filter((d) => d.event_type === "browser").slice(0, 20);
  const reported = events.items.filter((e) => e.user_reported);

  render(container,
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Browser protection"),
      h("p", { class: "muted" }, "Telemetry from the Chrome extension: page origins and redirect origins only. Never paths, cookies, tokens or form contents."))),
    h("div", { class: "grid cols-stats" }, stat("Browser events", overview.browser_events), stat("Pages reported by users", reported.length, "in the latest 25 events"),
      stat("Browser detections", browserDetections.length, "latest 200 detections scanned")),
    overview.browser_events === 0 ? h("div", { class: "card" }, emptyState("No browser telemetry yet", "Load the extension from the extension/ folder (see extension/README.md), sign in with an analyst account, and browse. Or run a lab scenario.")) : null,
    h("div", { class: "grid cols-2" },
      card("Latest browser detections", browserDetections.length ? table([
        { label: "Time", render: (d) => fmtTime(d.created_at) }, { label: "Source", render: (d) => simBadge(d.is_simulated) },
        { label: "Page origin", render: (d) => h("span", { class: "mono" }, d.subject) }, { label: "Score", render: (d) => `${d.risk_score}/100` },
        { label: "Level", render: (d) => levelBadge(d.risk_level) },
      ], browserDetections, { caption: "Latest browser detections", onRow: (d) => navigate(`#/explanations/${d.id}`) }) : emptyState("No browser detections")),
      card("Latest browser events", events.items.length ? table([
        { label: "Time", render: (e) => fmtTime(e.timestamp) }, { label: "Source", render: (e) => simBadge(e.is_simulated) },
        { label: "Origin", render: (e) => h("span", { class: "mono" }, e.summary) }, { label: "User report", render: (e) => (e.user_reported ? h("span", { class: "badge level-moderate" }, "REPORTED") : "–") },
      ], events.items) : emptyState("No events"))),
    card("How the protection works",
      h("ul", {}, h("li", {}, "The extension watches top-level navigations and rebuilds the redirect chain from Chrome's navigation events."),
        h("li", {}, "It sends only origins to this backend, which scores them with the explainable rule engine."),
        h("li", {}, "High and critical results can trigger a notification or a warning page that you must confirm before continuing."),
        h("li", {}, "A score is a suspicion indicator, not proof. Legitimate redirects, VPNs and corporate gateways can raise it."))),
    detections.items.some((d) => d.model_prediction !== null) ? h("p", { class: "muted" }, `Advisory ML probabilities (trained on SYNTHETIC data) are available for some detections, e.g. ${pct(detections.items.find((d) => d.model_prediction !== null).model_prediction)}.`) : null);
}
