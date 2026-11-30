// Origin helpers. PRIVACY RULE: the extension only ever handles ORIGINS (scheme://host[:port]).
// Paths, query strings and fragments can contain tokens, so they are dropped here, before anything else happens.

const TWO_PART_SUFFIXES = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "co.in", "co.nz",
  "co.za", "com.br", "com.cn", "com.mx", "com.tr", "com.sg", "com.hk",
]);

/** Origin of an http(s) URL, or null for anything else (chrome://, file:, data:, garbage). */
export function toOrigin(url) {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    return parsed.origin; // lower-case, punycode host, default port removed, no credentials, no path
  } catch {
    return null;
  }
}

export function hostOf(origin) {
  try {
    return new URL(origin).hostname;
  } catch {
    return "";
  }
}

export function isIpHost(host) {
  const bare = host.replace(/^\[|\]$/g, "");
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(bare) || bare.includes(":");
}

/** The part of a hostname a person actually registers (e.g. login.x.example.com -> example.com). */
export function registrableDomain(host) {
  host = host.toLowerCase().replace(/\.$/, "");
  if (isIpHost(host)) return host;
  const labels = host.split(".");
  if (labels.length <= 2) return host;
  if (TWO_PART_SUFFIXES.has(labels.slice(-2).join("."))) return labels.slice(-3).join(".");
  return labels.slice(-2).join(".");
}
