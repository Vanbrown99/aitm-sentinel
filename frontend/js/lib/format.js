// Formatting helpers. Pure functions, no DOM.
export function fmtTime(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "–";
  const p = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

export function fmtAgo(iso, now = Date.now()) {
  const seconds = Math.round((now - new Date(iso).getTime()) / 1000);
  if (!Number.isFinite(seconds)) return "–";
  if (seconds < 5) return "just now";
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

export const pct = (v, digits = 0) => (v === null || v === undefined || Number.isNaN(v) ? "–" : `${(v * 100).toFixed(digits)}%`);
export const num = (v, digits = 0) => (v === null || v === undefined || Number.isNaN(v) ? "–" : Number(v).toFixed(digits));
export const ellipsis = (text, max = 60) => (String(text).length > max ? `${String(text).slice(0, max - 1)}…` : String(text));

export const LEVELS = ["low", "moderate", "high", "critical"];
export const LEVEL_COLORS = { low: "#3fb950", moderate: "#d29922", high: "#f0883e", critical: "#f85149" };

export const INDICATOR_LABELS = {
  domain_similarity: "Domain similarity", redirect_chain: "Redirect chain", tls_anomaly: "TLS metadata",
  certificate: "Certificate", connection_behavior: "Connection behaviour", origin_inconsistency: "Browser origin",
};

/** FastAPI error bodies: {detail: "text"} or {detail: [{loc, msg}]}. */
export function describeError(detail, status) {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) return detail.map((d) => `${(d.loc ?? []).slice(1).join(".") || "input"}: ${d.msg}`).join("; ");
  if (status === 429) return "Too many requests. Please wait and try again.";
  return `Request failed (${status})`;
}

export function queryString(params) {
  const parts = Object.entries(params ?? {})
    .filter(([, v]) => v !== undefined && v !== null && v !== "")
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`);
  return parts.length ? `?${parts.join("&")}` : "";
}
