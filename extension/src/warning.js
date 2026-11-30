import { buildVerdictView, clear, mount } from "./lib/render.js";

const details = document.getElementById("details");
const statusLine = document.getElementById("status");
const continueButton = document.getElementById("continue");
let tabId;

async function init() {
  tabId = (await chrome.tabs.getCurrent())?.id;
  const info = await chrome.runtime.sendMessage({ type: "getBlockInfo", tabId });
  clear(details);
  const result = info?.result;
  mount(document, details, buildVerdictView(result
    ? { origin: result.origin, status: result.status, verdict: result.verdict, local: result.local }
    : { origin: null, status: "error", verdict: null, local: null }));
  continueButton.disabled = !info?.hasTarget;
}

document.getElementById("leave").addEventListener("click", () => chrome.runtime.sendMessage({ type: "leave", tabId }));

// Two deliberate clicks are needed: continuing is the risky choice.
let armed = false;
continueButton.addEventListener("click", async () => {
  if (!armed) {
    armed = true;
    continueButton.textContent = "Click again to confirm: I understand the risk";
    continueButton.className = "danger";
    statusLine.textContent = "You will not be warned again about this site for 30 minutes.";
    return;
  }
  await chrome.runtime.sendMessage({ type: "continueAnyway", tabId });
});

init();
