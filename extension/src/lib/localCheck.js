// QUICK LOCAL CHECK. A deliberately small heuristic that runs in the browser without any server.
// It is NOT the backend's risk score: it only gives the user an early hint when the backend is unreachable
// or the user is signed out, and it never blocks anything by itself.
// Limitations: tiny brand list, simplified registrable-domain logic, no TLS or network evidence.
import { hostOf, isIpHost, registrableDomain } from "./origin.js";

export const BRANDS = {
  microsoft: ["microsoft.com", "microsoftonline.com", "live.com", "office.com", "office365.com", "outlook.com", "sharepoint.com", "msauth.net", "msftauth.net"],
  google: ["google.com", "gmail.com", "youtube.com", "gstatic.com", "googleusercontent.com"],
  okta: ["okta.com", "oktapreview.com"],
  github: ["github.com", "githubusercontent.com"],
  paypal: ["paypal.com"],
  apple: ["apple.com", "icloud.com"],
  amazon: ["amazon.com", "amazonaws.com"],
  dropbox: ["dropbox.com"],
  linkedin: ["linkedin.com"],
  docusign: ["docusign.com", "docusign.net"],
};

// Words imitators put into names, mapped to the brand they imitate.
const KEYWORDS = {
  microsoft: "microsoft", microsoftonline: "microsoft", office365: "microsoft", outlook: "microsoft", onedrive: "microsoft", sharepoint: "microsoft",
  google: "google", gmail: "google", okta: "okta", github: "github", paypal: "paypal", apple: "apple", icloud: "apple",
  amazon: "amazon", dropbox: "dropbox", linkedin: "linkedin", docusign: "docusign",
};

const OFFICIAL = new Set(Object.values(BRANDS).flat());
const AUTH_WORDS = new Set(["login", "signin", "logon", "secure", "verify", "account", "auth", "oauth", "sso", "password", "portal"]);
const CONFUSABLES = { "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ѕ": "s" };

export function levenshtein(a, b) {
  if (a === b) return 0;
  let previous = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const current = [i];
    for (let j = 1; j <= b.length; j++) {
      current.push(Math.min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (a[i - 1] !== b[j - 1] ? 1 : 0)));
    }
    previous = current;
  }
  return previous[b.length];
}

export function skeleton(token) {
  let out = "";
  for (const ch of token.toLowerCase()) out += CONFUSABLES[ch] ?? ch;
  return out.replace(/rn/g, "m").replace(/vv/g, "w").replace(/[1i|!]/g, "l").replace(/0/g, "o").replace(/5/g, "s").replace(/3/g, "e");
}

function tokens(text) {
  return text.toLowerCase().split(/[-_.]+/).filter(Boolean);
}

/** Returns {suspicious: boolean, reasons: string[]}. */
export function analyzeLocal({ pageOrigin, hops = [] }) {
  const reasons = [];
  const host = hostOf(pageOrigin);
  if (!host) return { suspicious: false, reasons };
  const registrable = registrableDomain(host);
  const official = OFFICIAL.has(registrable);

  if (isIpHost(host)) reasons.push("The page is served from a bare IP address instead of a domain name.");
  if (host.split(".").some((l) => l.startsWith("xn--"))) reasons.push("The domain uses internationalised characters (punycode), which can imitate other names.");

  if (!official && !isIpHost(host)) {
    const labels = registrable.split(".");
    const subdomain = host.slice(0, Math.max(0, host.length - registrable.length - 1));
    const candidates = [...tokens(labels[0]).map((t) => ["name", t]), ...tokens(subdomain).map((t) => ["subdomain", t])];
    outer: for (const [where, token] of candidates) {
      for (const [keyword, brand] of Object.entries(KEYWORDS)) {
        if (token === keyword) {
          reasons.push(where === "subdomain"
            ? `The brand name "${keyword}" appears in a subdomain of an unrelated domain (${registrable}).`
            : `The domain contains the brand name "${keyword}" but is not an official ${brand} domain.`);
          break outer;
        }
        if (keyword.length >= 6 && (skeleton(token) === skeleton(keyword) || levenshtein(token, keyword) <= 1)) {
          reasons.push(`The domain looks like a misspelling or look-alike of "${keyword}".`);
          break outer;
        }
      }
    }
  }

  const registrables = new Set([...hops.map((h) => registrableDomain(hostOf(h.origin))), registrable]);
  if (registrables.size >= 3) reasons.push(`The page was reached through ${registrables.size} different domains.`);
  if (hops.some((h) => h.origin.startsWith("https:")) && pageOrigin.startsWith("http:")) {
    reasons.push("The page loaded over unencrypted HTTP after an encrypted hop.");
  }
  if (pageOrigin.startsWith("http:") && tokens(host).some((t) => AUTH_WORDS.has(t)) && !/^(localhost|127\.)/.test(host)) {
    reasons.push("A login-looking address is served over unencrypted HTTP.");
  }
  return { suspicious: reasons.length > 0, reasons };
}
