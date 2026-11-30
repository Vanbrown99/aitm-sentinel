import { normalizeBackendUrl } from "./api.js";
import { toOrigin } from "./origin.js";

export const MODES = ["monitor", "notify", "block"];
export const DEFAULTS = {
  backendUrl: "http://127.0.0.1:8765",
  token: null,
  tokenExpiresAt: 0,
  username: null,
  monitoring: true,
  mode: "notify", // monitor = badge only, notify = badge + notification, block = warning page you must confirm
  ignoredOrigins: [],
};

export function isSignedIn(settings, now = Date.now()) {
  return Boolean(settings.token) && settings.tokenExpiresAt > now;
}

export function sanitizePatch(patch) {
  const clean = {};
  for (const [key, value] of Object.entries(patch)) {
    if (!(key in DEFAULTS)) throw new Error(`Unknown setting: ${key}`);
    if (key === "backendUrl") clean[key] = normalizeBackendUrl(value);
    else if (key === "mode") {
      if (!MODES.includes(value)) throw new Error("Invalid mode");
      clean[key] = value;
    } else if (key === "ignoredOrigins") {
      if (!Array.isArray(value) || value.length > 200) throw new Error("Too many ignored origins");
      clean[key] = [...new Set(value.map((v) => toOrigin(v)).filter(Boolean))];
    } else if (key === "monitoring") clean[key] = Boolean(value);
    else clean[key] = value;
  }
  return clean;
}

/** `area` is chrome.storage.local (or any object with async get/set). */
export function createSettingsStore(area) {
  return {
    async get() {
      return { ...DEFAULTS, ...(await area.get(Object.keys(DEFAULTS))) };
    },
    async set(patch) {
      await area.set(sanitizePatch(patch));
    },
    async clearAuth() {
      await area.set({ token: null, tokenExpiresAt: 0, username: null });
    },
  };
}
