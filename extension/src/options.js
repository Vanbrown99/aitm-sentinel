import { login, normalizeBackendUrl } from "./lib/api.js";
import { createSettingsStore, isSignedIn } from "./lib/settings.js";

const store = createSettingsStore(chrome.storage.local);
const $ = (id) => document.getElementById(id);

function say(id, message) {
  $(id).textContent = message;
}

async function load() {
  const s = await store.get();
  $("backend").value = s.backendUrl;
  $("username").value = s.username ?? "";
  $("monitoring").value = s.monitoring ? "on" : "off";
  $("mode").value = s.mode;
  $("ignored").value = s.ignoredOrigins.join("\n");
  say("auth", isSignedIn(s) ? `Signed in as ${s.username}.` : "Not signed in. Only the quick local check runs until you sign in.");
}

// Backends other than the two local addresses in the manifest need a one-time permission from the user.
async function ensureHostPermission(origin) {
  const pattern = `${origin}/*`;
  if (await chrome.permissions.contains({ origins: [pattern] })) return true;
  return chrome.permissions.request({ origins: [pattern] });
}

$("signin").addEventListener("click", async () => {
  try {
    const origin = normalizeBackendUrl($("backend").value);
    if (!(await ensureHostPermission(origin))) return say("auth", "Permission to contact that server was not granted.");
    say("auth", "Signing in…");
    const username = $("username").value.trim();
    const { token, expiresAt } = await login(fetch, origin, username, $("password").value);
    await store.set({ backendUrl: origin, token, tokenExpiresAt: expiresAt, username });
    $("password").value = "";
    await load();
  } catch (error) {
    say("auth", error.message ?? "Sign-in failed.");
  }
});

$("signout").addEventListener("click", async () => {
  await store.clearAuth();
  await load();
});

$("save").addEventListener("click", async () => {
  try {
    await store.set({
      backendUrl: $("backend").value,
      monitoring: $("monitoring").value === "on",
      mode: $("mode").value,
      ignoredOrigins: $("ignored").value.split("\n").map((l) => l.trim()).filter(Boolean),
    });
    say("status", "Saved.");
    await load();
  } catch (error) {
    say("status", error.message);
  }
});

load();
