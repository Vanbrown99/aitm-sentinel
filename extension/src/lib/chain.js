// Redirect-chain tracking for the top-level frame, as a pure state machine (easy to test).
//
// What Chrome's webNavigation API can and cannot tell us (stated honestly):
//  - onBeforeNavigate gives the URL that was REQUESTED; onCommitted gives the URL that finally loaded,
//    plus qualifiers "server_redirect" / "client_redirect".
//  - Intermediate server-side hops inside one request are NOT visible (that needs the much broader
//    webRequest permission, which this extension deliberately does not request). We therefore see the
//    requested origin and the final origin of a server redirect, and every page-driven redirect.
import { toOrigin } from "./origin.js";

export const MAX_HOPS = 20; // the backend rejects longer chains

export function newChain() {
  return { current: null, hops: [], pendingStart: null };
}

export function onBeforeNavigate(chain, { url }) {
  return { ...chain, pendingStart: toOrigin(url) };
}

function pushHop(hops, origin, kind) {
  if (origin && (hops.length === 0 || hops[hops.length - 1].origin !== origin)) hops.push({ origin, kind });
}

export function onCommitted(chain, { url, transitionQualifiers = [] }) {
  const origin = toOrigin(url);
  if (!origin) return newChain();

  const server = transitionQualifiers.includes("server_redirect");
  const client = transitionQualifiers.includes("client_redirect");
  let hops = [];
  if (server || client) {
    hops = chain.hops.map((h) => ({ ...h }));
    if (client && chain.current && chain.current !== origin) pushHop(hops, chain.current, "javascript");
    if (server && chain.pendingStart && chain.pendingStart !== origin) pushHop(hops, chain.pendingStart, "http");
    hops = hops.slice(-MAX_HOPS);
  }
  return { current: origin, hops, pendingStart: null };
}

/** What is analysed: the page that loaded and the hops that led to it (final page excluded). */
export function snapshot(chain) {
  return { pageOrigin: chain.current, hops: chain.hops.map((h) => ({ ...h })) };
}
