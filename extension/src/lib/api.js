// Backend client. The fetch function is injected so the logic can be tested without a network.
import { toOrigin } from "./origin.js";

export class AuthError extends Error {
  constructor(status, message) {
    super(message);
    this.name = "AuthError";
    this.status = status;
  }
}
export class NetworkError extends Error {
  constructor(message) {
    super(message);
    this.name = "NetworkError";
  }
}
export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** Accept only an http(s) origin; plain HTTP is allowed only for the local machine so tokens never cross the network unencrypted. */
export function normalizeBackendUrl(raw) {
  let parsed;
  try {
    parsed = new URL(String(raw).trim());
  } catch {
    throw new Error("Enter a valid URL such as http://127.0.0.1:8765");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") throw new Error("The backend URL must start with http:// or https://");
  if (parsed.username || parsed.password) throw new Error("Do not put credentials in the URL");
  if (parsed.protocol === "http:" && !LOCAL_HOSTS.has(parsed.hostname)) {
    throw new Error("Plain http:// is only allowed for localhost. Use https:// for remote servers.");
  }
  return parsed.origin;
}

/**
 * The ONLY telemetry the extension sends. Whitelisted fields, origins only: no paths, queries, cookies,
 * tokens, form data or page content ever enter this function.
 */
export function buildBrowserPayload({ pageOrigin, hops = [], userReported = false }) {
  const page = toOrigin(pageOrigin);
  if (!page) throw new Error("Not a monitorable page");
  const chain = hops
    .map((hop) => ({ origin: toOrigin(hop.origin), kind: ["http", "meta", "javascript"].includes(hop.kind) ? hop.kind : "unknown" }))
    .filter((hop) => hop.origin)
    .slice(-20)
    .map((hop) => ({ origin: hop.origin, kind: hop.kind }));
  return { page_origin: page, redirect_chain: chain, user_reported: Boolean(userReported) };
}

async function request(fetchFn, url, init, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let response;
  try {
    response = await fetchFn(url, { ...init, signal: controller.signal, credentials: "omit", cache: "no-store" });
  } catch (error) {
    throw new NetworkError(error?.name === "AbortError" ? "The backend did not answer in time" : "The backend is unreachable");
  } finally {
    clearTimeout(timer);
  }
  let body = null;
  try {
    body = await response.json();
  } catch {
    body = null;
  }
  if (response.status === 401) throw new AuthError(401, "Session expired or invalid. Sign in again.");
  if (response.status === 403) throw new AuthError(403, "This account may not send events (an analyst or admin role is required).");
  if (!response.ok) throw new ApiError(response.status, typeof body?.detail === "string" ? body.detail : `Server error (${response.status})`);
  return body;
}

/** Returns {token, expiresAt}. The password is used once and never stored. */
export async function login(fetchFn, backendUrl, username, password, now = Date.now(), timeoutMs = 8000) {
  const base = normalizeBackendUrl(backendUrl);
  const body = await request(fetchFn, `${base}/api/auth/login`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username, password }),
  }, timeoutMs);
  if (!body?.access_token) throw new ApiError(500, "Unexpected login response");
  return { token: body.access_token, expiresAt: now + Math.max(0, (body.expires_in ?? 0) - 30) * 1000 };
}

export async function sendBrowserEvent(fetchFn, settings, payload, timeoutMs = 8000) {
  const base = normalizeBackendUrl(settings.backendUrl);
  return request(fetchFn, `${base}/api/events/browser`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${settings.token}` },
    body: JSON.stringify(payload),
  }, timeoutMs);
}
