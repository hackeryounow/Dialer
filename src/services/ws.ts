/**
 * ws.ts — shared WebSocket hub for backend events.
 *
 * One connection to /ws is shared by all subscribers; it reconnects with a
 * 3 s backoff and sends a keepalive ping every 30 s. Messages have the
 * shape { type, data } (see backend api/ws.py).
 */
import { wsUrl } from './backend';

export type WsCallback = (type: string, data: any) => void;

const subscribers = new Set<WsCallback>();
let socket: WebSocket | null = null;
let started = false;
let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
let pingTimer: ReturnType<typeof setInterval> | null = null;

async function connect() {
  if (!started) return;
  try {
    const url = await wsUrl('/ws');
    const ws = new WebSocket(url);
    socket = ws;

    ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        subscribers.forEach((cb) => cb(msg.type, msg.data));
      } catch {
        /* ignore non-JSON frames (e.g. "pong") */
      }
    };
    ws.onclose = () => {
      socket = null;
      if (started) reconnectTimer = setTimeout(connect, 3000);
    };
    ws.onerror = () => ws.close();
  } catch {
    if (started) reconnectTimer = setTimeout(connect, 3000);
  }
}

function ensureStarted() {
  if (started) return;
  started = true;
  connect();
  pingTimer = setInterval(() => {
    if (socket?.readyState === WebSocket.OPEN) socket.send('ping');
  }, 30000);
}

function maybeStop() {
  if (subscribers.size > 0) return;
  started = false;
  if (reconnectTimer) clearTimeout(reconnectTimer);
  if (pingTimer) clearInterval(pingTimer);
  reconnectTimer = pingTimer = null;
  try {
    socket?.close();
  } catch {
    /* noop */
  }
  socket = null;
}

/** Subscribe to hub events; returns an unsubscribe function. */
export function subscribeWs(cb: WsCallback): () => void {
  subscribers.add(cb);
  ensureStarted();
  return () => {
    subscribers.delete(cb);
    maybeStop();
  };
}

/** Send a JSON control message (sip_online / call_* tracking). */
export function sendWs(type: string, data: any) {
  if (socket?.readyState === WebSocket.OPEN) {
    socket.send(JSON.stringify({ type, data }));
  }
}
