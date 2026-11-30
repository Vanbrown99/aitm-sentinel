import { layout } from "../lib/graph.js";
import { card, emptyState, h, levelBadge, render, simBadge, svg, table } from "../lib/dom.js";
import { LEVEL_COLORS, ellipsis, fmtTime } from "../lib/format.js";

const W = 900;
const H = 560;
const KIND_TEXT = {
  redirects_to: "redirects to", resolves_to: "resolves to", cname: "alias of", presents_cert: "presents certificate", cert_covers: "certificate covers",
};

function buildGraph(data, onSelect) {
  const positions = layout(data.nodes, data.edges, { width: W, height: H });
  const byId = new Map(data.nodes.map((n) => [n.id, n]));
  const edgeEls = data.edges.map((e) => {
    const a = positions.get(e.source);
    const b = positions.get(e.target);
    if (!a || !b) return null;
    return svg("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y, class: `edge ${e.kind}${e.simulated ? " sim" : ""}`, "stroke-width": Math.min(1.4 + e.weight * 0.6, 5) },
    );
  });
  const nodeEls = data.nodes.map((n) => {
    const p = positions.get(n.id);
    const r = 9 + Math.min(Math.sqrt(n.events || 1) * 3, 12);
    const fill = n.risk_level ? LEVEL_COLORS[n.risk_level] : n.type === "certificate" ? "#a371f7" : n.type === "ip" ? "#4493f8" : "#6e7681";
    const stroke = n.simulated ? "#d2bffc" : "#e6edf3";
    const dash = n.simulated ? "4 3" : undefined;
    const shape = n.type === "ip"
      ? svg("rect", { x: -r, y: -r, width: 2 * r, height: 2 * r, fill, stroke, "stroke-width": 1.6, "stroke-dasharray": dash, class: "shape" })
      : n.type === "certificate"
        ? svg("polygon", { points: `0,${-r - 3} ${r + 3},0 0,${r + 3} ${-r - 3},0`, fill, stroke, "stroke-width": 1.6, "stroke-dasharray": dash, class: "shape" })
        : svg("circle", { r, fill, stroke, "stroke-width": 1.6, "stroke-dasharray": dash, class: "shape" });
    return svg("g", {
      class: "node", transform: `translate(${p.x.toFixed(1)} ${p.y.toFixed(1)})`, role: "button", tabindex: 0,
      "aria-label": `${n.type} ${n.label}${n.risk_level ? `, risk ${n.risk_level}` : ""}${n.simulated ? ", simulated" : ""}`,
      onclick: () => onSelect(n), onkeydown: (event) => { if (event.key === "Enter") onSelect(n); },
    }, shape, svg("text", { y: r + 14, "text-anchor": "middle", text: ellipsis(n.label, 26) }));
  });
  return svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "group", "aria-label": "Infrastructure relationship graph", preserveAspectRatio: "xMidYMid meet" }, ...edgeEls, ...nodeEls);
}

export default async function threats({ api, user, container }) {
  const canTriage = user.role === "analyst" || user.role === "admin";
  let tab = "graph";
  let scope = "";
  const body = h("div", {});
  const tabs = h("div", { class: "tabs", role: "tablist" });

  const paintTabs = () => render(tabs, ...[["graph", "Relationship graph"], ["domains", "Domains"]].map(([id, label]) =>
    h("button", { class: "tab", role: "tab", type: "button", "aria-selected": String(tab === id), onclick: () => { tab = id; paintTabs(); paintBody(); } }, label)));

  async function paintBody() {
    render(body, h("p", { class: "muted" }, "Loading…"));
    try {
      render(body, tab === "graph" ? await graphView() : await domainsView());
    } catch (error) {
      render(body, h("div", { class: "notice error", role: "alert" }, error.message));
    }
  }

  async function graphView() {
    const data = await api.get("/api/threats/relationships", { simulated: scope || undefined });
    const detail = h("div", {}, h("p", { class: "muted" }, "Select a node to see its details."));
    const scopeSelect = h("select", { id: "scope", onchange: (e) => { scope = e.target.value; paintBody(); } },
      h("option", { value: "" }, "all evidence"), h("option", { value: "true" }, "simulated (lab) only"), h("option", { value: "false" }, "real only"));
    scopeSelect.value = scope;
    const header = h("div", { class: "inline" }, h("label", { for: "scope" }, "Show"), scopeSelect,
      h("span", { class: "muted" }, `${data.nodes.length} nodes · ${data.edges.length} links · built from ${data.evidence.browser_events} browser and ${data.evidence.network_events} network events`));
    if (!data.nodes.length) return h("div", {}, header, card(null, emptyState("No relationships yet", "Relationships appear once browser redirects, DNS answers or certificates have been stored.")));

    const select = (node) => {
      const links = data.edges.filter((e) => e.source === node.id || e.target === node.id);
      const label = (id) => data.nodes.find((n) => n.id === id)?.label ?? id;
      render(detail, h("h3", {}, node.type), h("p", { class: "mono" }, node.label), h("p", {}, simBadge(node.simulated), " ", node.risk_level ? levelBadge(node.risk_level) : null),
        node.risk_score !== null ? h("p", {}, `Worst rule score recorded: ${node.risk_score}/100`) : null, node.events ? h("p", {}, `${node.events} event(s)`) : null,
        h("h3", {}, "Links"), links.length ? h("ul", {}, links.slice(0, 20).map((e) => h("li", {}, e.source === node.id ? `${KIND_TEXT[e.kind]} → ${label(e.target)}` : `${label(e.source)} ${KIND_TEXT[e.kind]} → this`))) : h("p", { class: "muted" }, "none"));
    };
    return h("div", {}, header, h("div", { class: "split" },
      h("div", {}, h("div", { class: "graph-wrap" }, buildGraph(data, select)),
        h("div", { class: "legend" }, h("span", {}, "● domain"), h("span", {}, "■ IP address"), h("span", {}, "◆ certificate"), h("span", {}, "dashed outline = simulated"),
          h("span", {}, "node colour = worst risk level (grey/blue/purple = none)"))),
      h("div", {}, card("Selected", detail),
        card("Shared infrastructure", data.shared_infrastructure.length ? h("ul", {}, data.shared_infrastructure.map((s) => h("li", {}, `${s.type} `, h("span", { class: "mono" }, s.label), `: ${s.domains.join(", ")}`)))
          : h("p", { class: "muted" }, "No IP address or certificate is shared by several domains in the stored evidence."),
        h("p", { class: "muted" }, data.note)))));
  }

  async function domainsView() {
    const page = await api.get("/api/threats", { limit: 100 });
    if (!page.items.length) return card(null, emptyState("No domains yet", "Domains are recorded from browser telemetry."));
    const reputation = (d) => (canTriage
      ? h("select", { "aria-label": `Reputation of ${d.domain_name}`, onchange: async (e) => { try { await api.patch(`/api/threats/${d.id}`, { reputation_status: e.target.value }); } catch (err) { e.target.value = d.reputation_status; alert(err.message); } } },
        ["unknown", "trusted", "suspicious", "malicious"].map((r) => h("option", { value: r, selected: r === d.reputation_status }, r)))
      : d.reputation_status);
    return card(`Domains (${page.total})`, h("p", { class: "muted" }, "The reputation label is an analyst note. It does not change detection scoring."),
      table([{ label: "Domain", render: (d) => h("span", { class: "mono" }, d.domain_name) }, { label: "Events", key: "browser_events" },
        { label: "Worst risk", render: (d) => (d.max_risk_level ? levelBadge(d.max_risk_level) : "–") }, { label: "Last seen", render: (d) => fmtTime(d.last_seen) },
        { label: "Reputation", render: reputation }], page.items, { caption: "Domains" }));
  }

  render(container, h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Threat intelligence"),
    h("p", { class: "muted" }, "Relationships between domains, IP addresses, certificates and redirects. Only evidence actually collected or supplied by the lab is used; nothing is looked up or invented."))), tabs, body);
  paintTabs();
  await paintBody();
}
