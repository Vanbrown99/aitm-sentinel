// Application shell: sidebar, top bar, route table, page lifecycle.
import { createApi } from "./lib/api.js";
import { clear, h, render } from "./lib/dom.js";
import { createLive, liveUrl } from "./lib/live.js";
import { matchRoute, parseHash } from "./lib/router.js";

const PAGES = [
  { path: "/", title: "Overview", load: () => import("./pages/overview.js") },
  { path: "/live", title: "Live monitoring", load: () => import("./pages/live.js") },
  { path: "/network", title: "Network analysis", load: () => import("./pages/network.js") },
  { path: "/browser", title: "Browser protection", load: () => import("./pages/browser.js") },
  { path: "/threats", title: "Threat intelligence", load: () => import("./pages/threats.js") },
  { path: "/explanations", title: "Detection explanations", load: () => import("./pages/explanations.js") },
  { path: "/explanations/:id", title: "Detection explanations", hidden: true, load: () => import("./pages/explanations.js") },
  { path: "/alerts", title: "Alerts", load: () => import("./pages/alerts.js") },
  { path: "/investigations", title: "Investigations", load: () => import("./pages/investigations.js") },
  { path: "/ml", title: "ML performance", load: () => import("./pages/ml.js") },
  { path: "/lab", title: "Simulation laboratory", load: () => import("./pages/lab.js") },
  { path: "/reports", title: "Reports", load: () => import("./pages/reports.js") },
  { path: "/settings", title: "Settings", load: () => import("./pages/settings.js") },
];

const app = document.getElementById("app");
const api = createApi({ onUnauthorized: () => goLogin() });
const live = createLive({ url: () => liveUrl(location), getToken: () => api.token() });
let user = null;
let cleanups = [];
let renderToken = 0;

const goLogin = () => {
  live.stop();
  user = null;
  location.hash = "#/login";
};

function runCleanups() {
  cleanups.forEach((fn) => { try { fn(); } catch { /* a failing cleanup must not block navigation */ } });
  cleanups = [];
}

async function showLogin() {
  runCleanups();
  const { default: page } = await import("./pages/login.js");
  render(app);
  await page({ api, container: app, onLogin: () => { location.hash = "#/"; } });
}

function shell(current) {
  const nav = h("ul", { class: "nav" }, PAGES.filter((p) => !p.hidden).map((p) =>
    h("li", {}, h("a", { href: `#${p.path}`, "aria-current": p.path === current ? "page" : undefined, onclick: () => sidebar.classList.remove("open") }, p.title))));
  const sidebar = h("nav", { class: "sidebar", "aria-label": "Main" }, h("div", { class: "brand" }, h("span", { class: "brand-mark" }), "AiTM Sentinel"), nav);
  const liveStatus = h("span", { class: "muted", id: "live-status" }, h("span", { class: "live-dot" }), "live: off");
  const main = h("main", { id: "main", tabindex: -1 });
  const top = h("header", { class: "topbar" },
    h("button", { class: "btn menu-btn", type: "button", "aria-label": "Open menu", onclick: () => sidebar.classList.toggle("open") }, "☰"),
    h("span", { class: "grow" }),
    liveStatus,
    h("span", { class: "muted" }, `${user.username} · ${user.role}`),
    h("button", { class: "btn small", type: "button", onclick: () => { api.logout(); goLogin(); } }, "Sign out"));
  render(app, h("div", { class: "shell" }, sidebar, h("div", { class: "main-col" }, top, main)));
  return { main, liveStatus };
}

function showLiveStatus(el, status) {
  const labels = { connected: "live: connected", connecting: "live: connecting…", reconnecting: "live: reconnecting…", disconnected: "live: off", unauthorized: "live: session ended" };
  render(el, h("span", { class: `live-dot ${status}` }), labels[status] ?? status);
}

async function route() {
  const token = ++renderToken;
  const { path, query } = parseHash(location.hash);
  if (path === "/login") return showLogin();
  if (!api.hasToken()) return goLogin();
  if (!user) {
    try { user = await api.get("/api/auth/me"); } catch { return goLogin(); }
  }
  const match = matchRoute(PAGES, path) ?? matchRoute(PAGES, "/");
  const { main, liveStatus } = shell(match.route.path.startsWith("/explanations") ? "/explanations" : match.route.path);
  runCleanups();
  cleanups.push(live.on("status", (status) => showLiveStatus(liveStatus, status)));
  showLiveStatus(liveStatus, live.status);
  if (live.status === "disconnected") live.start();
  document.title = `${match.route.title} · AiTM Sentinel`;
  try {
    const module = await match.route.load();
    if (token !== renderToken) return; // the user navigated away while the page was loading
    await module.default({
      api, live, user, params: match.params, query, container: main,
      onCleanup: (fn) => cleanups.push(fn), navigate: (hash) => { location.hash = hash; },
    });
  } catch (error) {
    if (token === renderToken) {
      clear(main);
      main.appendChild(h("div", { class: "notice error", role: "alert" }, `This page could not be loaded: ${error.message}`));
    }
  }
}

live.on("auth-failed", () => goLogin());
window.addEventListener("hashchange", route);
route();
