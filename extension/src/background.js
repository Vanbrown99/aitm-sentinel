// Service worker: wires Chrome events to the tested logic in lib/. Keep this file thin.
//
// MV3 service workers are shut down when idle, so NO state lives in variables: per-tab state is kept in
// chrome.storage.session, and all listeners are registered synchronously at the top level.
import { sendBrowserEvent } from "./lib/api.js";
import { newChain, onBeforeNavigate, onCommitted } from "./lib/chain.js";
import { toOrigin } from "./lib/origin.js";
import { analyzePage, reportPage } from "./lib/pipeline.js";
import { createSettingsStore } from "./lib/settings.js";

const settingsStore = createSettingsStore(chrome.storage.local);
const ALLOW_MS = 30 * 60 * 1000;
const WARNING_PAGE = chrome.runtime.getURL("src/warning.html");

const tabKey = (tabId) => `tab:${tabId}`;
const queues = new Map();

// Events for one tab are processed one after another, so async storage reads/writes cannot interleave.
function serial(tabId, task) {
  const next = (queues.get(tabId) ?? Promise.resolve()).catch(() => {}).then(task);
  queues.set(tabId, next);
  return next;
}

const deps = {
  now: () => Date.now(),
  getSettings: () => settingsStore.get(),
  clearAuth: () => settingsStore.clearAuth(),
  async getTab(tabId) {
    const stored = (await chrome.storage.session.get(tabKey(tabId)))[tabKey(tabId)];
    return { chain: newChain(), result: null, pendingUrl: null, ...stored };
  },
  async setTab(tabId, patch) {
    const current = await deps.getTab(tabId);
    await chrome.storage.session.set({ [tabKey(tabId)]: { ...current, ...patch } });
  },
  async isAllowed(origin) {
    const entry = (await chrome.storage.session.get(`allow:${origin}`))[`allow:${origin}`];
    return Boolean(entry) && entry > Date.now();
  },
  send: (settings, payload) => sendBrowserEvent(fetch, settings, payload),
  async setBadge(tabId, badge) {
    await chrome.action.setBadgeText({ tabId, text: badge.text });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: badge.color });
    await chrome.action.setTitle({ tabId, title: badge.title });
  },
  async notify(id, title, message) {
    await chrome.notifications.create(id, { type: "basic", iconUrl: chrome.runtime.getURL("icons/icon128.png"), title, message });
  },
  async block(tabId) {
    await chrome.tabs.update(tabId, { url: `${WARNING_PAGE}?tab=${tabId}` });
  },
};

chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (details.frameId !== 0) return;
  serial(details.tabId, async () => {
    const tab = await deps.getTab(details.tabId);
    await deps.setTab(details.tabId, { chain: onBeforeNavigate(tab.chain, details) });
  });
});

chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId !== 0) return;
  serial(details.tabId, async () => {
    const tab = await deps.getTab(details.tabId);
    await deps.setTab(details.tabId, { chain: onCommitted(tab.chain, details) });
    if (toOrigin(details.url)) await analyzePage(deps, details.tabId, { url: details.url });
  }).catch((error) => console.warn("AiTM Sentinel: analysis failed", error?.name));
});

chrome.tabs.onRemoved.addListener((tabId) => {
  queues.delete(tabId);
  chrome.storage.session.remove(tabKey(tabId));
});

// Only this extension's own pages (popup, options, warning page) may talk to the service worker.
// There are no content scripts and no externally_connectable entry, so web pages cannot send messages here.
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) return false;
  const tabId = message?.tabId;
  const respond = (promise) => {
    promise.then(sendResponse, () => sendResponse({ ok: false, message: "Internal error" }));
    return true; // keep the channel open for the async response
  };

  switch (message?.type) {
    case "getTabState":
      return respond(deps.getTab(tabId).then(async (tab) => ({
        result: tab.result,
        signedIn: Boolean((await settingsStore.get()).token),
      })));
    case "report":
      return respond(serial(tabId, () => reportPage(deps, tabId)));
    case "getBlockInfo":
      return respond(deps.getTab(tabId).then((tab) => ({ result: tab.result, hasTarget: Boolean(tab.pendingUrl) })));
    case "continueAnyway":
      return respond(serial(tabId, async () => {
        const tab = await deps.getTab(tabId);
        if (!tab.pendingUrl || !tab.result) return { ok: false };
        await chrome.storage.session.set({ [`allow:${tab.result.origin}`]: Date.now() + ALLOW_MS });
        const target = tab.pendingUrl;
        await deps.setTab(tabId, { pendingUrl: null });
        await chrome.tabs.update(tabId, { url: target });
        return { ok: true };
      }));
    case "leave":
      return respond(serial(tabId, async () => {
        await deps.setTab(tabId, { pendingUrl: null });
        try {
          await chrome.tabs.goBack(tabId);
        } catch {
          await chrome.tabs.update(tabId, { url: "chrome://newtab" });
        }
        return { ok: true };
      }));
    default:
      return false;
  }
});
