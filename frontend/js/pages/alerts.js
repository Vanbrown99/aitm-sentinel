import { emptyState, h, levelBadge, render, simBadge, table } from "../lib/dom.js";
import { fmtAgo, fmtTime } from "../lib/format.js";

const STATUSES = ["open", "acknowledged", "resolved", "false_positive"];
const statusBadge = (s) => h("span", { class: `badge status-${s}` }, s.replace("_", " ").toUpperCase());

export default async function alerts({ api, live, user, container, onCleanup, navigate }) {
  const canAct = user.role === "analyst" || user.role === "admin";
  const filters = { status: "", severity: "" };
  const host = h("div", { class: "card" });
  const message = h("p", { class: "form-error", role: "status" });

  const select = (id, label, key, options) => {
    const el = h("select", { id, onchange: (e) => { filters[key] = e.target.value; load(); } }, h("option", { value: "" }, "any"), options.map((o) => h("option", { value: o }, o)));
    return h("div", { class: "inline" }, h("label", { for: id }, label), el);
  };

  async function setStatus(alert, status) {
    message.textContent = "";
    try { await api.patch(`/api/alerts/${alert.id}`, { status }); await load(); } catch (e) { message.textContent = e.message; }
  }

  async function investigate(alert) {
    message.textContent = "";
    try { await api.post("/api/investigations", { alert_id: alert.id, analyst_notes: "" }); navigate("#/investigations"); } catch (e) { message.textContent = e.message; }
  }

  async function load() {
    const page = await api.get("/api/alerts", { limit: 100, status: filters.status || undefined, severity: filters.severity || undefined });
    render(host, page.items.length ? table([
      { label: "Severity", render: (a) => levelBadge(a.severity) }, { label: "Status", render: (a) => statusBadge(a.status) },
      { label: "Alert", render: (a) => h("div", {}, h("div", {}, a.title), h("div", { class: "muted" }, a.description.slice(0, 160))) },
      { label: "Source", render: (a) => simBadge(a.is_simulated) }, { label: "Created", render: (a) => h("span", { title: fmtTime(a.created_at) }, fmtAgo(a.created_at)) },
      { label: "Actions", render: (a) => h("div", {},
        h("a", { class: "btn small", href: `#/explanations/${a.detection_id}` }, "Explain"),
        canAct && a.status === "open" ? [" ", h("button", { class: "btn small", type: "button", onclick: () => setStatus(a, "acknowledged") }, "Acknowledge")] : null,
        canAct && a.status !== "resolved" && a.status !== "false_positive" ? [" ", h("button", { class: "btn small", type: "button", onclick: () => setStatus(a, "resolved") }, "Resolve"), " ",
          h("button", { class: "btn small", type: "button", onclick: () => setStatus(a, "false_positive") }, "False positive")] : null,
        canAct ? [" ", h("button", { class: "btn small primary", type: "button", onclick: () => investigate(a) }, "Investigate")] : null) },
    ], page.items, { caption: "Alerts" }) : emptyState("No alerts match", "Alerts are raised when a detection reaches the configured level (default: high)."));
  }

  render(container, h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Alerts"),
    h("p", { class: "muted" }, "Alerts for simulated lab events are titled [SIMULATED] and carry a SIMULATED badge.")),
    h("div", { class: "inline" }, select("st", "Status", "status", STATUSES), select("sev", "Severity", "severity", ["critical", "high", "moderate", "low"]))), message, host);
  await load();
  let timer = null;
  const refresh = () => { clearTimeout(timer); timer = setTimeout(() => load().catch(() => {}), 600); };
  onCleanup(live.on("detection", (d) => { if (d.alert_new) refresh(); }));
  onCleanup(live.on("alert_updated", refresh));
  onCleanup(() => clearTimeout(timer));
}
