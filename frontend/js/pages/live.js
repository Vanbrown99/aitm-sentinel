import { emptyState, h, levelBadge, render, simBadge, table } from "../lib/dom.js";
import { fmtTime, pct } from "../lib/format.js";

const MAX_ROWS = 60;

export default async function liveMonitoring({ api, live, container, onCleanup, navigate }) {
  let rows = [];
  let paused = false;
  let status = live.status;
  const statusEl = h("span", { class: "muted" });
  const tableHost = h("div", {});
  const pauseBtn = h("button", { class: "btn", type: "button" }, "Pause");
  const clearBtn = h("button", { class: "btn", type: "button" }, "Clear view");
  const note = h("p", { class: "muted" });

  const paint = () => {
    render(statusEl, h("span", { class: `live-dot ${status}` }), ` Connection: ${status}`);
    note.textContent = paused ? "Paused: new detections are still being received and will appear when you resume." : "";
    render(tableHost, rows.length ? table([
      { label: "Time", render: (r) => fmtTime(r.at) }, { label: "Source", render: (r) => simBadge(r.is_simulated) },
      { label: "Type", key: "event_type" }, { label: "Subject", render: (r) => h("span", { class: "mono" }, r.subject) },
      { label: "Rule score", render: (r) => `${r.risk_score}/100` }, { label: "Level", render: (r) => levelBadge(r.risk_level) },
      { label: "ML (synthetic-trained)", render: (r) => (r.model_prediction === null || r.model_prediction === undefined ? "–" : pct(r.model_prediction)) },
      { label: "Alert", render: (r) => (r.alert_id ? `#${r.alert_id}` : "–") },
    ], rows, { caption: "Live detections", onRow: (r) => navigate(`#/explanations/${r.id}`) })
      : emptyState("Waiting for detections", "New detections appear here the moment the backend creates them. Nothing is simulated by this page."));
  };

  render(container, h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Live monitoring"),
    h("p", { class: "muted" }, "Real-time detections pushed over an authenticated WebSocket. Click a row for its full explanation.")),
    h("div", { class: "inline" }, statusEl, pauseBtn, clearBtn)), note, h("div", { class: "card" }, tableHost));

  // initial backlog from the database, so the page is useful immediately
  const backlog = await api.get("/api/detection/results", { limit: 25 });
  rows = backlog.items.map((d) => ({ ...d, at: d.created_at }));
  let held = [];
  paint();

  const add = (data, at = new Date().toISOString()) => {
    const row = { ...data, at };
    if (paused) { held.unshift(row); return; }
    rows = [row, ...rows].slice(0, MAX_ROWS);
    paint();
  };
  onCleanup(live.on("detection", (data) => add(data)));
  onCleanup(live.on("resync", async () => {
    const fresh = await api.get("/api/detection/results", { limit: 25 });
    rows = fresh.items.map((d) => ({ ...d, at: d.created_at }));
    paint();
  }));
  onCleanup(live.on("status", (s) => { status = s; paint(); }));
  pauseBtn.addEventListener("click", () => {
    paused = !paused;
    pauseBtn.textContent = paused ? "Resume" : "Pause";
    if (!paused) { rows = [...held, ...rows].slice(0, MAX_ROWS); held = []; }
    paint();
  });
  clearBtn.addEventListener("click", () => { rows = []; held = []; paint(); });
}
