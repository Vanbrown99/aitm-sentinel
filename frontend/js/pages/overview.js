import { chartsAvailable, levelDataset, makeChart } from "../lib/charts.js";
import { card, emptyState, h, levelBadge, render, simBadge, stat, table } from "../lib/dom.js";
import { fmtAgo, fmtTime } from "../lib/format.js";

export default async function overview({ api, live, container, onCleanup, navigate }) {
  const root = h("div", {});
  render(container, h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Security overview"),
    h("p", { class: "muted" }, "Every number on this page is read from the backend database. Nothing is pre-filled."))), root);
  const cleanups = [];
  onCleanup(() => cleanups.splice(0).forEach((fn) => fn()));

  async function load() {
    const [overview, stats, alerts] = await Promise.all([
      api.get("/api/dashboard/overview"), api.get("/api/dashboard/statistics", { days: 14 }),
      api.get("/api/alerts", { status: "open", limit: 8 }),
    ]);
    cleanups.splice(0).forEach((fn) => fn());
    const total = overview.browser_events + overview.network_events;
    const simShare = total ? Math.round((overview.simulated_events / total) * 100) : 0;
    const parts = [];

    if (total === 0 && overview.detections === 0) {
      parts.push(h("div", { class: "card" }, emptyState("No data yet",
        "Connect the browser extension, upload a PCAP on the Network page, or run a scenario in the Simulation laboratory. This dashboard shows only what the backend has stored.")));
    }
    if (overview.simulated_events > 0) {
      parts.push(h("div", { class: "notice sim-note" }, `${overview.simulated_events} of ${total} stored events (${simShare}%) are SIMULATED laboratory data and are labelled as such throughout.`));
    }
    parts.push(h("div", { class: "grid cols-stats" },
      stat("Browser events", overview.browser_events), stat("Network events", overview.network_events),
      stat("Detections", overview.detections), stat("Open alerts", overview.open_alerts),
      stat("Last event", overview.last_event_at ? fmtAgo(overview.last_event_at) : "–", overview.last_event_at ? fmtTime(overview.last_event_at) : "none yet")));

    const canvases = { days: h("canvas", { role: "img", "aria-label": "Events per day" }), levels: h("canvas", { role: "img", "aria-label": "Detections by risk level" }), sev: h("canvas", { role: "img", "aria-label": "Open alerts by severity" }) };
    const chartCard = (title, canvas, table) => card(title, chartsAvailable() ? h("div", { class: "chart-box" }, canvas) : table);
    const dayRows = stats.events_per_day.map((d) => ({ day: d.day, browser: d.browser_events, network: d.network_events }));
    parts.push(h("div", { class: "grid cols-2" },
      chartCard("Events per day (last 14 days)", canvases.days, table([{ label: "Day", key: "day" }, { label: "Browser", key: "browser" }, { label: "Network", key: "network" }], dayRows)),
      chartCard("Detections by risk level", canvases.levels, table([{ label: "Level", render: (r) => levelBadge(r.level) }, { label: "Count", key: "count" }],
        Object.entries(overview.detections_by_risk_level).map(([level, count]) => ({ level, count })))),
      chartCard("Open alerts by severity", canvases.sev, table([{ label: "Severity", render: (r) => levelBadge(r.level) }, { label: "Count", key: "count" }],
        Object.entries(overview.alerts_by_severity).map(([level, count]) => ({ level, count })))),
      card("Most visited domains", stats.top_domains.length ? table([{ label: "Domain", render: (r) => h("span", { class: "mono" }, r.domain_name) }, { label: "Events", key: "events" }], stats.top_domains)
        : emptyState("No browser events yet"))));

    parts.push(card("Latest open alerts", alerts.items.length ? table([
      { label: "Severity", render: (a) => levelBadge(a.severity) }, { label: "Alert", render: (a) => a.title },
      { label: "Source", render: (a) => simBadge(a.is_simulated) }, { label: "Created", render: (a) => fmtAgo(a.created_at) },
    ], alerts.items, { caption: "Latest open alerts", onRow: (a) => navigate(`#/explanations/${a.detection_id}`) }) : emptyState("No open alerts")));
    render(root, ...parts);

    if (chartsAvailable()) {
      makeChart(canvases.days, { type: "bar", data: { labels: stats.events_per_day.map((d) => d.day.slice(5)), datasets: [
        { label: "Browser", data: stats.events_per_day.map((d) => d.browser_events), backgroundColor: "#4493f8" },
        { label: "Network", data: stats.events_per_day.map((d) => d.network_events), backgroundColor: "#a371f7" }] },
        options: { scales: { x: { stacked: true }, y: { stacked: true, beginAtZero: true, ticks: { precision: 0 } } } } }, cleanups);
      makeChart(canvases.levels, { type: "doughnut", data: levelDataset(overview.detections_by_risk_level), options: { plugins: { legend: { position: "right" } } } }, cleanups);
      makeChart(canvases.sev, { type: "bar", data: { ...levelDataset(overview.alerts_by_severity) }, options: { plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } } }, cleanups);
    }
  }

  await load();
  let timer = null;
  const refresh = () => { clearTimeout(timer); timer = setTimeout(() => load().catch(() => {}), 800); };
  onCleanup(live.on("detection", refresh));
  onCleanup(live.on("alert_updated", refresh));
  onCleanup(() => clearTimeout(timer));
}
