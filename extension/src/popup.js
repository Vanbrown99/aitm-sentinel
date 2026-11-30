import { buildVerdictView, clear, mount } from "./lib/render.js";

const content = document.getElementById("content");
const statusLine = document.getElementById("status");

async function currentTabId() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab?.id;
}

async function render() {
  clear(content);
  const tabId = await currentTabId();
  const state = tabId === undefined ? null : await chrome.runtime.sendMessage({ type: "getTabState", tabId });
  const result = state?.result;
  const view = buildVerdictView(result
    ? { origin: result.origin, status: result.status, verdict: result.verdict, local: result.local }
    : { origin: null, status: "not_monitored", verdict: null, local: null });
  mount(document, content, view);
  document.getElementById("report").disabled = !result;
}

document.getElementById("report").addEventListener("click", async () => {
  statusLine.textContent = "Sending report…";
  const tabId = await currentTabId();
  const response = await chrome.runtime.sendMessage({ type: "report", tabId });
  statusLine.textContent = response?.message ?? "No response from the extension.";
  if (response?.ok) await render();
});

document.getElementById("options").addEventListener("click", () => chrome.runtime.openOptionsPage());

render();
