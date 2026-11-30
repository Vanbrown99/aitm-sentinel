// Safe DOM construction. SECURITY: strings from the API (hostnames, reasons, analyst notes) are attacker-influenced.
// They are therefore only ever inserted as TEXT NODES / textContent. No raw-HTML parsing is used anywhere in this app,
// and `h()` refuses inline event-handler attributes, style attributes and any link that is not an in-app, blob or https URL.

let doc = globalThis.document;

/** Tests inject a fake document. */
export function setDocument(replacement) {
  doc = replacement;
}

const ATTRS = new Set([
  "id", "type", "name", "placeholder", "for", "role", "title", "tabindex", "rows", "cols", "colspan", "scope", "min", "max",
  "step", "accept", "autocomplete", "maxlength", "minlength", "target", "rel", "href", "download", "lang",
]);
const PROPS = new Set(["value", "checked", "disabled", "selected", "multiple", "required", "hidden", "readOnly"]);
const SVG_NS = "http://www.w3.org/2000/svg";
const SVG_ATTRS = new Set([
  "x", "y", "cx", "cy", "r", "rx", "ry", "x1", "y1", "x2", "y2", "width", "height", "viewBox", "fill", "stroke", "stroke-width",
  "d", "points", "text-anchor", "font-size", "stroke-dasharray", "opacity", "role", "aria-label", "transform", "tabindex",
  "class", "id", "dominant-baseline", "preserveAspectRatio",
]);

function safeHref(value) {
  const v = String(value).trim().toLowerCase();
  return v.startsWith("#") || v.startsWith("/app/") || v.startsWith("blob:") || v.startsWith("https://");
}

function append(parent, child) {
  if (child === null || child === undefined || child === false || child === true) return;
  if (Array.isArray(child)) {
    child.forEach((c) => append(parent, c));
  } else if (typeof child === "string" || typeof child === "number") {
    parent.appendChild(doc.createTextNode(String(child)));
  } else {
    parent.appendChild(child);
  }
}

/** h("div", {class: "card"}, "text", h("b", {}, "bold")) */
export function h(tag, props = {}, ...children) {
  const el = doc.createElement(tag);
  for (const [key, value] of Object.entries(props ?? {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "class") el.className = value;
    else if (key === "text") el.textContent = String(value);
    else if (key.startsWith("on")) {
      if (typeof value === "function") el.addEventListener(key.slice(2).toLowerCase(), value);
    } else if (key === "dataset") Object.assign(el.dataset, value);
    else if (PROPS.has(key)) el[key] = value;
    else if (key.startsWith("aria-")) el.setAttribute(key, String(value));
    else if (ATTRS.has(key)) {
      if (key === "href" && !safeHref(value)) continue;
      el.setAttribute(key, String(value));
    }
    // anything else (style, srcdoc, on*, unknown) is silently ignored on purpose
  }
  children.forEach((c) => append(el, c));
  return el;
}

/** SVG element builder with an attribute allow-list. */
export function svg(tag, attrs = {}, ...children) {
  const el = doc.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs ?? {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "text") el.textContent = String(value);
    else if (key.startsWith("on") && typeof value === "function") el.addEventListener(key.slice(2).toLowerCase(), value);
    else if (SVG_ATTRS.has(key) || key.startsWith("aria-")) el.setAttribute(key, String(value));
  }
  children.forEach((c) => append(el, c));
  return el;
}

export function clear(element) {
  while (element.firstChild) element.removeChild(element.firstChild);
  return element;
}

export function render(element, ...children) {
  clear(element);
  children.forEach((c) => append(element, c));
  return element;
}

// ---- small shared widgets ----
export function levelBadge(level) {
  return h("span", { class: `badge level-${level ?? "none"}` }, level ? level.toUpperCase() : "–");
}

export function simBadge(simulated) {
  return simulated
    ? h("span", { class: "badge sim", title: "Synthetic data produced by the laboratory, not real telemetry" }, "SIMULATED")
    : h("span", { class: "badge real", title: "Real collected telemetry" }, "REAL");
}

export function emptyState(title, hint) {
  return h("div", { class: "empty", role: "status" }, h("strong", {}, title), hint ? h("p", {}, hint) : null);
}

/** Table from column definitions: [{label, key | render(row)}]. Cells are text unless render returns a node. */
export function table(columns, rows, { caption, onRow } = {}) {
  const body = rows.map((row) =>
    h("tr", onRow ? { tabindex: 0, class: "clickable", onclick: () => onRow(row), onkeydown: (e) => { if (e.key === "Enter") onRow(row); } } : {},
      columns.map((c) => h("td", {}, c.render ? c.render(row) : row[c.key]))));
  return h("div", { class: "table-wrap" }, h("table", {},
    caption ? h("caption", { class: "sr-only" }, caption) : null,
    h("thead", {}, h("tr", {}, columns.map((c) => h("th", { scope: "col" }, c.label)))),
    h("tbody", {}, body)));
}

export function card(title, ...children) {
  return h("section", { class: "card" }, title ? h("h2", {}, title) : null, ...children);
}

export function stat(label, value, note) {
  return h("div", { class: "stat" }, h("span", { class: "stat-label" }, label), h("strong", { class: "stat-value" }, value), note ? h("span", { class: "stat-note" }, note) : null);
}
