// Hash router helpers. Pure matching logic (no DOM) so it can be unit-tested.
export function parseHash(hash) {
  const raw = (hash || "").replace(/^#/, "") || "/";
  const [path, queryText = ""] = raw.split("?");
  const query = Object.fromEntries(new URLSearchParams(queryText));
  return { path: path.startsWith("/") ? path : `/${path}`, query };
}

/** routes: [{path: "/explanations/:id", ...}] -> {route, params} or null */
export function matchRoute(routes, path) {
  const parts = path.split("/").filter(Boolean);
  for (const route of routes) {
    const pattern = route.path.split("/").filter(Boolean);
    if (pattern.length !== parts.length) continue;
    const params = {};
    const ok = pattern.every((segment, i) => {
      if (segment.startsWith(":")) {
        params[segment.slice(1)] = decodeURIComponent(parts[i]);
        return true;
      }
      return segment === parts[i];
    });
    if (ok) return { route, params };
  }
  return null;
}
