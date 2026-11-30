// Safe UI building. Hostnames, reasons and origins come from attacker-controlled data, so no raw-HTML sink
// is ever used: every string reaches the page through textContent.
import { INDICATOR_LABELS } from "./verdict.js";

const node = (tag, props = {}, children = []) => ({ tag, ...props, children });

export function buildVerdictView({ origin, status, verdict, local, offline = false }) {
  const parts = [node("p", { className: "origin", text: origin ?? "No monitorable page in this tab" })];

  if (status === "analyzed" && verdict?.level) {
    parts.push(node("p", { className: `pill level-${verdict.level}`, text: `${verdict.level.toUpperCase()} · rule-based suspicion score ${verdict.score}/100` }));
    if (verdict.confidence !== null) parts.push(node("p", { className: "muted", text: `Evidence confidence ${Math.round(verdict.confidence * 100)}% (how much evidence was available — not a probability)` }));
    if (verdict.summary) parts.push(node("p", { text: verdict.summary }));
    if (verdict.indicators.length) {
      parts.push(node("h3", { text: "Why" }));
      parts.push(node("ul", {}, verdict.indicators.map((i) =>
        node("li", {}, [
          node("strong", { text: `${i.name}: +${i.points}/${i.maxPoints}` }),
          node("ul", {}, i.reasons.map((r) => node("li", { text: r }))),
        ]))));
    }
    if (verdict.ml) {
      parts.push(node("h3", { text: "Machine learning (advisory)" }));
      parts.push(node("p", { className: "muted", text: `Random Forest ${(verdict.ml.probability * 100).toFixed(0)}% · anomaly ${(verdict.ml.anomaly * 100).toFixed(0)}% — trained on SYNTHETIC data, separate from the score above.` }));
    }
    if (verdict.actions.length) {
      parts.push(node("h3", { text: "Recommended" }));
      parts.push(node("ul", {}, verdict.actions.map((a) => node("li", { text: a }))));
    }
    if (verdict.notes.length) parts.push(node("p", { className: "muted", text: verdict.notes.join(" ") }));
  } else {
    const messages = {
      signed_out: "Not signed in: only the quick local check ran. Sign in from the extension options for server analysis.",
      auth_error: "Your session expired or this account may not send events. Sign in again from the options page.",
      offline: "The backend could not be reached. Only the quick local check ran.",
      not_monitored: "Monitoring is paused or this origin is on your ignore list. Nothing was sent.",
      error: "The backend returned an error. Only the quick local check ran.",
    };
    parts.push(node("p", { className: "muted", text: messages[status] ?? "No server verdict for this page." }));
  }

  if (local) {
    parts.push(node("h3", { text: "Quick local check" }));
    parts.push(local.suspicious
      ? node("ul", {}, local.reasons.map((r) => node("li", { text: r })))
      : node("p", { className: "muted", text: "No warning signs found by the local heuristics (they are intentionally simple)." }));
  }
  return node("div", { className: "view" }, parts);
}

/** Mount a node tree. `doc` is a Document (or a minimal fake in tests). */
export function mount(doc, parent, tree) {
  const element = doc.createElement(tree.tag);
  if (tree.className) element.className = tree.className;
  if (tree.text !== undefined) element.textContent = String(tree.text);
  for (const child of tree.children ?? []) mount(doc, element, child);
  parent.appendChild(element);
  return element;
}

export function clear(element) {
  while (element.firstChild) element.removeChild(element.firstChild);
}

export { INDICATOR_LABELS };
