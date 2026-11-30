// Turning backend responses into something the UI can show, and deciding how loudly to react.
export const LEVEL_ORDER = { low: 0, moderate: 1, high: 2, critical: 3 };

export function levelAtLeast(level, minimum) {
  return (LEVEL_ORDER[level] ?? -1) >= LEVEL_ORDER[minimum];
}

export const INDICATOR_LABELS = {
  domain_similarity: "Domain similarity",
  redirect_chain: "Redirect chain",
  tls_anomaly: "TLS metadata",
  certificate: "Certificate",
  connection_behavior: "Connection behaviour",
  origin_inconsistency: "Browser origin",
};

const text = (value, max = 300) => String(value ?? "").slice(0, max);
const list = (value, max = 10) => (Array.isArray(value) ? value.slice(0, max) : []);

/** Defensive: the backend is trusted but its data contains attacker-controlled strings (hostnames), so every field is coerced and capped. */
export function normalizeVerdict(body) {
  if (!body || typeof body !== "object") return null;
  const detection = body.detection;
  if (body.detection_status !== "completed" || !detection) {
    return { status: text(body.detection_status || "unknown", 20), level: null };
  }
  const explanation = detection.explanation ?? {};
  const ml = explanation.ml && explanation.ml.model_version ? explanation.ml : null;
  return {
    status: "completed",
    level: LEVEL_ORDER[detection.risk_level] !== undefined ? detection.risk_level : null,
    score: Number.isFinite(detection.risk_score) ? detection.risk_score : null,
    confidence: Number.isFinite(detection.confidence) ? detection.confidence : null,
    summary: text(explanation.summary),
    indicators: list(explanation.indicators)
      .filter((i) => i && i.points > 0)
      .map((i) => ({
        name: INDICATOR_LABELS[i.indicator] ?? text(i.indicator, 40),
        points: Number(i.points) || 0,
        maxPoints: Number(i.max_points) || 0,
        reasons: list(i.reasons, 5).map((r) => text(r)),
      })),
    actions: list(explanation.recommended_actions).map((a) => text(a)),
    notes: list(explanation.notes).map((n) => text(n)),
    ml: ml ? {
      probability: Number(ml.rf_probability), anomaly: Number(ml.anomaly_score), version: text(ml.model_version, 60),
    } : null,
    alertId: Number.isInteger(body.alert_id) ? body.alert_id : null,
  };
}

const BADGES = {
  low: { text: "OK", color: "#1a7f37" },
  moderate: { text: "M", color: "#9a6700" },
  high: { text: "H", color: "#cf222e" },
  critical: { text: "C", color: "#82071e" },
};

/**
 * How to react to a result.
 *  badge  : always shown (letters as well as colours, for colour-blind users)
 *  notify : high/critical in "notify" or "block" mode
 *  block  : high/critical in "block" mode, unless the user already chose to continue on this origin
 */
export function decideAction({ verdict, local, mode, allowed = false }) {
  if (verdict?.status === "completed" && verdict.level) {
    const high = levelAtLeast(verdict.level, "high");
    return {
      badge: { ...BADGES[verdict.level], title: `AiTM Sentinel: ${verdict.level} risk (${verdict.score}/100)` },
      notify: high && (mode === "notify" || mode === "block"),
      block: high && mode === "block" && !allowed,
    };
  }
  if (local?.suspicious) {
    return { badge: { text: "?", color: "#9a6700", title: "AiTM Sentinel: local check found warning signs (no server verdict)" }, notify: false, block: false };
  }
  return { badge: { text: "", color: "#57606a", title: "AiTM Sentinel" }, notify: false, block: false };
}

export function statusBadge(status) {
  const table = {
    signed_out: { text: "", color: "#57606a", title: "AiTM Sentinel: sign in to enable server analysis" },
    auth_error: { text: "!", color: "#9a6700", title: "AiTM Sentinel: session expired, sign in again" },
    offline: { text: "–", color: "#57606a", title: "AiTM Sentinel: backend unreachable" },
    not_monitored: { text: "", color: "#57606a", title: "AiTM Sentinel: monitoring paused or origin ignored" },
    error: { text: "!", color: "#9a6700", title: "AiTM Sentinel: backend error" },
  };
  return table[status] ?? table.error;
}
