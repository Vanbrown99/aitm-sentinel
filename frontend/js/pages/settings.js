import { card, h, render, table } from "../lib/dom.js";
import { fmtTime } from "../lib/format.js";

const LABELS = { domain_similarity: "Domain similarity", redirect_chain: "Redirect chain", tls_anomaly: "TLS metadata", certificate: "Certificate", connection_behavior: "Connection behaviour", origin_inconsistency: "Browser origin" };

export default async function settings({ api, live, user, container }) {
  const parts = [card("Your account", h("p", {}, h("strong", {}, user.username), ` · ${user.email} · role `, h("span", { class: "badge real" }, user.role.toUpperCase())),
    h("p", { class: "muted" }, `Live connection: ${live.status}. Your session token lives only in this browser tab and expires automatically.`))];
  const host = h("div", {});
  const message = h("p", { class: "form-error", role: "status" });

  if (user.role === "admin") {
    const [system, users] = await Promise.all([api.get("/api/system/settings"), api.get("/api/auth/users")]);
    const d = system.detection;
    parts.push(card("Users and roles", message, table([
      { label: "User", render: (u) => u.username }, { label: "Email", render: (u) => u.email }, { label: "Created", render: (u) => fmtTime(u.created_at) },
      { label: "Role", render: (u) => h("select", { "aria-label": `Role of ${u.username}`, disabled: u.id === user.id, onchange: (e) => patch(u, { role: e.target.value }, e.target) },
        ["viewer", "analyst", "admin"].map((r) => h("option", { value: r, selected: r === u.role }, r))) },
      { label: "Active", render: (u) => h("input", { type: "checkbox", checked: u.is_active, disabled: u.id === user.id, "aria-label": `${u.username} is active`, onchange: (e) => patch(u, { is_active: e.target.checked }, e.target) }) },
    ], users, { caption: "Users" })));
    parts.push(h("div", { class: "grid cols-2" },
      card("Detection configuration (read-only)", h("p", { class: "muted" }, d.weights_note),
        Object.entries(d.weights).map(([k, v]) => h("div", { class: "meter-row" }, h("span", {}, LABELS[k] ?? k), h("meter", { min: 0, max: 30, value: v, "aria-label": `${LABELS[k] ?? k} weight ${v}` }), h("span", { class: "mono" }, `${v} pts`))),
        h("p", {}, `Risk levels: moderate ≥ ${d.level_thresholds.moderate}, high ≥ ${d.level_thresholds.high}, critical ≥ ${d.level_thresholds.critical}. Alerts from level “${d.alert_min_level}”.`),
        h("p", { class: "muted" }, `Allowlisted domains: ${d.allowlisted_domains} · expected login hosts: ${d.expected_auth_hosts}`)),
      card("System (read-only, non-secret)", table([{ label: "Setting", key: "k" }, { label: "Value", render: (r) => h("span", { class: "mono" }, String(r.v)) }], [
        { k: "environment", v: system.environment }, { k: "database", v: system.database_dialect }, { k: "token lifetime", v: `${system.access_token_minutes} min` },
        { k: "rate limiting", v: system.rate_limiting ? "on" : "off" }, { k: "CORS origins", v: system.cors_origins.join(", ") || "none" }, { k: "max PCAP size", v: `${system.max_pcap_mb} MB` },
        { k: "simulation lab", v: system.lab_enabled ? "enabled" : "disabled" }, { k: "live-capture interfaces configured", v: system.live_capture_interfaces_configured },
      ]), h("p", { class: "muted" }, "Secrets and the database URL are never shown. Change settings in the .env file and restart."))));
  } else {
    parts.push(card("System settings", h("p", { class: "muted" }, "Only administrators can view or manage system settings and users.")));
  }

  async function patch(u, body, control) {
    message.textContent = "";
    try { await api.patch(`/api/auth/users/${u.id}`, body); message.textContent = `Updated ${u.username}.`; } catch (e) { message.textContent = e.message; if (control) { control.value = u.role; if (control.type === "checkbox") control.checked = u.is_active; } }
  }

  render(container, h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Settings"))), ...parts, host);
}
