// The decision flow, free of any chrome.* calls: every side effect goes through `deps`, so it is unit-tested with mocks.
//
// deps = { now, getSettings, clearAuth, getTab, setTab, isAllowed, send, setBadge, notify, block }
import { AuthError, ApiError, NetworkError, buildBrowserPayload } from "./api.js";
import { snapshot } from "./chain.js";
import { analyzeLocal } from "./localCheck.js";
import { isSignedIn } from "./settings.js";
import { decideAction, normalizeVerdict, statusBadge } from "./verdict.js";

export const DEDUPE_MS = 5 * 60 * 1000;

function describeFailure(error) {
  if (error instanceof AuthError) return { status: "auth_error", error: error.message, expired: error.status === 401 };
  if (error instanceof NetworkError) return { status: "offline", error: error.message };
  if (error instanceof ApiError) return { status: "error", error: error.message };
  return { status: "error", error: "Unexpected error" };
}

async function applyResult(deps, tabId, settings, result, url) {
  if (result.status === "analyzed") {
    const allowed = await deps.isAllowed(result.origin);
    const action = decideAction({ verdict: result.verdict, local: result.local, mode: settings.mode, allowed });
    await deps.setBadge(tabId, action.badge);
    if (action.notify) {
      await deps.notify(`aitm-${tabId}-${result.origin}`, `AiTM Sentinel: ${result.verdict.level} risk`,
        `${result.origin} — do not enter passwords or approve MFA prompts on this page.`);
    }
    if (action.block && url) {
      await deps.setTab(tabId, { pendingUrl: url });
      await deps.block(tabId);
    }
    return;
  }
  const action = result.local?.suspicious
    ? decideAction({ verdict: null, local: result.local, mode: settings.mode })
    : { badge: statusBadge(result.status) };
  await deps.setBadge(tabId, action.badge);
}

/** Called when a top-level page has committed. Returns the stored result (or null for non-monitorable pages). */
export async function analyzePage(deps, tabId, { url } = {}) {
  const settings = await deps.getSettings();
  const tab = await deps.getTab(tabId);
  const { pageOrigin, hops } = snapshot(tab.chain);
  if (!pageOrigin) {
    await deps.setTab(tabId, { result: null });
    await deps.setBadge(tabId, { text: "", color: "#57606a", title: "AiTM Sentinel" });
    return null;
  }

  const now = deps.now();
  const signature = JSON.stringify([pageOrigin, hops.map((h) => h.origin)]);
  const base = { origin: pageOrigin, hops, local: analyzeLocal({ pageOrigin, hops }), signature, at: now, verdict: null, error: null };

  let result;
  if (!settings.monitoring || settings.ignoredOrigins.includes(pageOrigin)) {
    result = { ...base, status: "not_monitored" };
  } else if (!isSignedIn(settings, now)) {
    result = { ...base, status: settings.token ? "auth_error" : "signed_out", error: settings.token ? "Session expired" : null };
  } else if (tab.result?.status === "analyzed" && tab.result.signature === signature && now - tab.result.at < DEDUPE_MS) {
    result = tab.result; // same page again within 5 minutes: do not send the same telemetry twice
    await deps.setBadge(tabId, decideAction({ verdict: result.verdict, local: result.local, mode: settings.mode, allowed: true }).badge);
    return result;
  } else {
    try {
      const body = await deps.send(settings, buildBrowserPayload({ pageOrigin, hops }));
      const verdict = normalizeVerdict(body);
      result = verdict?.status === "completed" ? { ...base, status: "analyzed", verdict } : { ...base, status: "error", error: "The server stored the event but could not score it" };
    } catch (error) {
      const failure = describeFailure(error);
      if (failure.expired) await deps.clearAuth();
      result = { ...base, status: failure.status, error: failure.error };
    }
  }
  await deps.setTab(tabId, { result });
  await applyResult(deps, tabId, settings, result, url);
  return result;
}

/** User pressed "Report this page": always sends (no de-duplication), flagged user_reported. */
export async function reportPage(deps, tabId) {
  const settings = await deps.getSettings();
  const tab = await deps.getTab(tabId);
  const { pageOrigin, hops } = snapshot(tab.chain);
  if (!pageOrigin) return { ok: false, message: "This tab has no monitorable page." };
  if (!isSignedIn(settings, deps.now())) return { ok: false, message: "Sign in from the options page first." };
  try {
    const body = await deps.send(settings, buildBrowserPayload({ pageOrigin, hops, userReported: true }));
    const verdict = normalizeVerdict(body);
    if (verdict?.status === "completed") {
      const result = { origin: pageOrigin, hops, local: analyzeLocal({ pageOrigin, hops }), signature: JSON.stringify([pageOrigin, hops.map((h) => h.origin)]),
        at: deps.now(), status: "analyzed", verdict, error: null };
      await deps.setTab(tabId, { result });
    }
    return { ok: true, message: "Thank you. The page was reported and re-analysed.", verdict };
  } catch (error) {
    const failure = describeFailure(error);
    if (failure.expired) await deps.clearAuth();
    return { ok: false, message: failure.error ?? "Could not send the report." };
  }
}
