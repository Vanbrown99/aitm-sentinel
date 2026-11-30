// WebSocket client for /ws/live with authentication-by-message and automatic reconnection.
// The token is sent as the first message (never in the URL, so it cannot leak into logs).
export function createLive({ url, getToken, WebSocketImpl = globalThis.WebSocket, setTimer = setTimeout, clearTimer = clearTimeout }) {
  const listeners = new Map();
  let socket = null;
  let timer = null;
  let attempt = 0;
  let stopped = true;
  let status = "disconnected";

  const emit = (type, data) => [...(listeners.get(type) ?? []), ...(listeners.get("*") ?? [])].forEach((fn) => fn(data, type));
  const setStatus = (value) => {
    status = value;
    emit("status", value);
  };

  function connect() {
    if (stopped) return;
    setStatus("connecting");
    socket = new WebSocketImpl(url());
    socket.onopen = () => socket.send(JSON.stringify({ type: "auth", token: getToken() }));
    socket.onmessage = (event) => {
      let message;
      try {
        message = JSON.parse(event.data);
      } catch {
        return;
      }
      if (message.type === "ready") {
        attempt = 0;
        setStatus("connected");
      } else {
        emit(message.type, message.data ?? {});
      }
    };
    socket.onclose = (event) => {
      socket = null;
      if (stopped) return setStatus("disconnected");
      if (event.code === 1008 || event.code === 4401) {  // refused or token expired: reconnecting would not help
        stopped = true;
        setStatus("unauthorized");
        return emit("auth-failed", { code: event.code });
      }
      setStatus("reconnecting");
      timer = setTimer(connect, Math.min(30_000, 1000 * 2 ** attempt++));
    };
  }

  return {
    start() {
      if (!stopped) return;
      stopped = false;
      attempt = 0;
      connect();
    },
    stop() {
      stopped = true;
      clearTimer(timer);
      if (socket) socket.close();
      setStatus("disconnected");
    },
    on(type, fn) {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type).add(fn);
      return () => listeners.get(type).delete(fn);
    },
    get status() {
      return status;
    },
  };
}

export function liveUrl(location) {
  return `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws/live`;
}
