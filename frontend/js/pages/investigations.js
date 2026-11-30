import { card, emptyState, h, levelBadge, render, simBadge } from "../lib/dom.js";
import { fmtTime } from "../lib/format.js";

export default async function investigations({ api, user, container }) {
  const canEdit = user.role === "analyst" || user.role === "admin";
  const host = h("div", {});

  async function load() {
    const [page, alerts] = await Promise.all([api.get("/api/investigations", { limit: 100 }), api.get("/api/alerts", { limit: 200 })]);
    const alertById = new Map(alerts.items.map((a) => [a.id, a]));
    render(host, page.items.length ? page.items.map((inv) => {
      const alert = alertById.get(inv.alert_id);
      const notes = h("textarea", { id: `n${inv.id}`, rows: 4, maxlength: 5000, readOnly: !canEdit }, "");
      notes.value = inv.analyst_notes; // set as a property: the text is never parsed as markup
      const status = h("select", { id: `s${inv.id}`, disabled: !canEdit }, ["open", "in_progress", "closed"].map((s) => h("option", { value: s, selected: s === inv.investigation_status }, s.replace("_", " "))));
      const msg = h("span", { class: "muted", role: "status" });
      const save = h("button", { class: "btn small primary", type: "button" }, "Save");
      save.addEventListener("click", async () => {
        msg.textContent = "Saving…";
        try { await api.patch(`/api/investigations/${inv.id}`, { analyst_notes: notes.value, investigation_status: status.value }); msg.textContent = "Saved."; } catch (e) { msg.textContent = e.message; }
      });
      return card(`Investigation #${inv.id}`,
        h("p", {}, alert ? [levelBadge(alert.severity), " ", simBadge(alert.is_simulated), " ", alert.title] : `Alert #${inv.alert_id}`),
        h("p", { class: "muted" }, `Opened ${fmtTime(inv.created_at)} · `, alert ? h("a", { href: `#/explanations/${alert.detection_id}` }, "view the detection's explanation") : null),
        h("label", { for: `n${inv.id}` }, "Analyst notes (plain text; stored and shown as text only)"), notes,
        h("label", { for: `s${inv.id}` }, "Status"), status, canEdit ? h("div", { class: "inline" }, save, msg) : null);
    }) : card(null, emptyState("No investigations", "Open one from the Alerts page with the Investigate button.")));
  }

  render(container, h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Investigations"),
    h("p", { class: "muted" }, "Track what was found about an alert. Never paste passwords, session cookies or tokens into notes."))), host);
  await load();
}
