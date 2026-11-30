# AiTM Sentinel – Chrome extension

Manifest V3 extension that watches top-level navigations and redirects, asks your AiTM Sentinel backend for an explainable risk verdict, and warns you.

## What it sends (and never sends)

| Sent to *your* backend | Never collected |
|---|---|
| Origin of the page (`https://login.example.com`) | Paths, query strings, fragments |
| Origins of redirects that led to it | Cookies, session tokens, passwords |
| Whether *you* pressed "Report this page" | Form contents, page content, headers |

Private (incognito) windows are never monitored (`"incognito": "not_allowed"`). Monitoring can be paused, and origins can be ignored, in Settings.

## Permissions (minimal, enforced by a test)

`webNavigation` (navigation + redirect events), `storage` (settings, token, per-tab state), `notifications` (warnings).
Host access is pre-granted only for the local backend (`127.0.0.1:8765`, `localhost:8765`). Any other backend asks you for permission when you sign in. No `tabs`, `cookies`, `webRequest`, `history`, `scripting`, content scripts or `<all_urls>`.

## Install (developer mode)

1. Start the backend: `cd backend; ..\.venv\Scripts\python.exe -m uvicorn app.main:app --port 8765`
2. Create an **analyst** account (viewers cannot send events). As admin, promote a registered user with `PATCH /api/auth/users/{id}` in `/docs`, or create an admin with `python scripts/create_admin.py`.
3. Chrome → `chrome://extensions` → turn on **Developer mode** → **Load unpacked** → select this `extension` folder.
4. Open the extension's **Settings**, enter the backend URL and your analyst credentials, press **Sign in**. The password is used once and is not stored; only the token (valid 60 minutes) is kept in `chrome.storage.local`.
5. Pin the extension. Browse: the badge shows `OK` / `M` / `H` / `C` (letters as well as colours). Click it for the explanation.

## Modes (Settings → "When a page is rated high or critical")

| Mode | Behaviour |
|---|---|
| Only show a badge | Never interrupts you |
| Badge and notification (default) | Also shows a notification |
| Warning page | Replaces the page with a warning; you must click twice to continue; that origin is then allowed for 30 minutes |

## Tests

```powershell
cd extension
npm test                      # 49 tests, Node's built-in runner, no dependencies to install
node tests\live_backend_check.mjs http://127.0.0.1:8765 <analyst-user> <password>   # manual end-to-end check
```

## Known limitations (be honest about these in the report)

- **Intermediate server-side redirect hops are invisible.** `webNavigation` reports the requested and the final URL of a server redirect, plus every page-driven (client) redirect. Seeing every hop needs `webRequest` with broad host access, which was rejected for privacy.
- **Warnings appear after the page starts loading** (on `onCommitted`). Stopping a load before it begins would need `declarativeNetRequest` and broad host access.
- **Only the origin is analysed**, so path-specific attacks on an otherwise legitimate site are out of scope.
- **After "Continue anyway"** the redirect chain of that visit is not re-analysed.
- **The token expires after 60 minutes**; the badge shows `!` and you sign in again. There are no refresh tokens yet.
- **Chrome only.** Firefox compatibility is a later, optional extension.
- The quick local check uses a tiny brand list and is not the backend's score.
