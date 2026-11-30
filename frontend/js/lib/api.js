// API client. fetch and storage are injected so the logic is testable without a browser.
// The JWT lives in sessionStorage: it disappears when the tab closes and is never persisted to disk storage or cookies.
import { describeError, queryString } from "./format.js";

export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

const TOKEN_KEY = "aitm.token";

export function createApi({ fetchFn = (...a) => globalThis.fetch(...a), storage = globalThis.sessionStorage, onUnauthorized = () => {} } = {}) {
  const getToken = () => storage.getItem(TOKEN_KEY);

  async function request(method, path, { body, form, query, raw } = {}) {
    const headers = {};
    const token = getToken();
    if (token) headers.Authorization = `Bearer ${token}`;
    const init = { method, headers, credentials: "omit", cache: "no-store" };
    if (form) init.body = form; // multipart: the browser sets the boundary header itself
    else if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(body);
    }
    let response;
    try {
      response = await fetchFn(`${path}${queryString(query)}`, init);
    } catch {
      throw new ApiError(0, "Cannot reach the server. Check that the backend is running.");
    }
    if (raw && response.ok) return response;
    let data = null;
    try {
      data = await response.json();
    } catch {
      data = null;
    }
    if (!response.ok) {
      if (response.status === 401 && token && path !== "/api/auth/login") {
        storage.removeItem(TOKEN_KEY);
        onUnauthorized();
      }
      throw new ApiError(response.status, describeError(data?.detail, response.status));
    }
    return data;
  }

  return {
    hasToken: () => Boolean(getToken()),
    setToken: (token) => storage.setItem(TOKEN_KEY, token),
    token: getToken,
    logout: () => storage.removeItem(TOKEN_KEY),
    get: (path, query) => request("GET", path, { query }),
    post: (path, body, query) => request("POST", path, { body, query }),
    patch: (path, body) => request("PATCH", path, { body }),
    upload: (path, form) => request("POST", path, { form }),
    /** Authenticated file download -> Blob (a plain <a href> cannot send the Authorization header). */
    async blob(path) {
      return (await request("GET", path, { raw: true })).blob();
    },
  };
}
