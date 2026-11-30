import { h, render } from "../lib/dom.js";

export default async function login({ api, container, onLogin }) {
  const error = h("p", { class: "form-error", role: "alert" });
  const info = h("p", { class: "muted" }, "Sign in with an account created by your administrator, or create a read-only viewer account.");
  let registering = false;

  const username = h("input", { id: "u", type: "text", autocomplete: "username", required: true, maxlength: 32 });
  const email = h("input", { id: "e", type: "text", autocomplete: "email", maxlength: 254 });
  const password = h("input", { id: "p", type: "password", autocomplete: "current-password", required: true, maxlength: 128 });
  const emailRow = h("div", { hidden: true }, h("label", { for: "e" }, "Email"), email);
  const submit = h("button", { class: "btn primary", type: "submit" }, "Sign in");
  const toggle = h("button", { class: "btn small", type: "button" }, "Create a viewer account");

  toggle.addEventListener("click", () => {
    registering = !registering;
    emailRow.hidden = !registering;
    password.autocomplete = registering ? "new-password" : "current-password";
    submit.textContent = registering ? "Create account" : "Sign in";
    toggle.textContent = registering ? "I already have an account" : "Create a viewer account";
    info.textContent = registering ? "New accounts are read-only viewers. Passwords need at least 12 characters." : "Sign in with an account created by your administrator, or create a read-only viewer account.";
    error.textContent = "";
  });

  const form = h("form", { class: "card login-card" },
    h("h1", {}, "AiTM Sentinel"), h("p", { class: "muted" }, "Intelligent, explainable Adversary-in-the-Middle detection"), info,
    h("label", { for: "u" }, "Username"), username, emailRow, h("label", { for: "p" }, "Password"), password,
    error, h("div", { class: "inline" }, submit, toggle));

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    error.textContent = "";
    submit.disabled = true;
    try {
      if (registering) await api.post("/api/auth/register", { username: username.value.trim(), email: email.value.trim(), password: password.value });
      const token = await api.post("/api/auth/login", { username: username.value.trim(), password: password.value });
      api.setToken(token.access_token);
      password.value = "";
      onLogin();
    } catch (e) {
      error.textContent = e.message;
    } finally {
      submit.disabled = false;
    }
  });

  render(container, h("div", { class: "login-wrap" }, form));
  username.focus();
}
