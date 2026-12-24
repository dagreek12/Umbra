'use strict';
/* global WebSocket */
/*
 * The page side of src/p2p/browser-link.js: opens WebSockets when the app's main process
 * asks, and passes bytes between them and it. It knows nothing about Umbra: what it
 * carries is already encrypted, and it holds no keys.
 *
 * Every message to and from the main process is bytes: op (1), link id (4), payload.
 * The channel (window.umbraLinkChannel: send(bytes), onMessage(fn)) comes from the
 * page's preload script (link-preload.js); tests supply their own.
 */
(function () {
  const OP = { OPEN: 1, SEND: 2, CLOSE: 3, HELLO: 4, OPENED: 5, MESSAGE: 6, CLOSED: 7, FLUSHED: 8 };
  const FLUSH_MS = 40;
  const channel = window.umbraLinkChannel;
  if (!channel) return;
  const socks = new Map(); // id -> { ws, sent, told, timer }
  const text = new TextEncoder();

  function toMain(op, id, payload) {
    const n = payload ? payload.length : 0;
    const b = new Uint8Array(5 + n);
    b[0] = op;
    new DataView(b.buffer).setUint32(1, id);
    if (n) b.set(payload, 5);
    channel.send(b);
  }

  // How much of what was handed to a socket has left for the network: the main process
  // slows down by this, as it would for a TCP socket of its own.
  function tellFlushed(id, s) {
    s.timer = null;
    const flushed = s.sent - s.ws.bufferedAmount;
    if (flushed !== s.told) {
      s.told = flushed;
      const p = new Uint8Array(8);
      new DataView(p.buffer).setFloat64(0, flushed);
      toMain(OP.FLUSHED, id, p);
    }
    if (s.ws.bufferedAmount > 0 && socks.get(id) === s) s.timer = setTimeout(tellFlushed, FLUSH_MS, id, s);
  }

  function open(id, url) {
    let ws;
    try {
      ws = new WebSocket(url);
    } catch (_) {
      return toMain(OP.CLOSED, id, null);
    }
    ws.binaryType = 'arraybuffer';
    const s = { ws, sent: 0, told: 0, timer: null };
    socks.set(id, s);
    ws.onopen = () => toMain(OP.OPENED, id, null);
    ws.onmessage = (e) => {
      if (socks.get(id) !== s) return;
      toMain(OP.MESSAGE, id, typeof e.data === 'string' ? text.encode(e.data) : new Uint8Array(e.data));
    };
    ws.onclose = () => {
      if (socks.get(id) !== s) return;
      socks.delete(id);
      clearTimeout(s.timer);
      toMain(OP.CLOSED, id, null);
    };
    // (an error is always followed by close, which is what gets reported)
    ws.onerror = () => {};
  }

  channel.onMessage((data) => {
    const u = data instanceof Uint8Array ? data : new Uint8Array(data);
    if (u.length < 5) return;
    const op = u[0];
    const id = new DataView(u.buffer, u.byteOffset, u.byteLength).getUint32(1);
    const payload = u.subarray(5);
    if (op === OP.OPEN) {
      if (!socks.has(id)) open(id, new TextDecoder().decode(payload));
      return;
    }
    const s = socks.get(id);
    if (!s) return;
    if (op === OP.SEND) {
      if (s.ws.readyState !== 1) return;
      s.ws.send(payload);
      s.sent += payload.length;
      if (!s.timer) s.timer = setTimeout(tellFlushed, 0, id, s);
    } else if (op === OP.CLOSE) {
      socks.delete(id);
      clearTimeout(s.timer);
      try {
        s.ws.close();
      } catch (_) {
        /* closed already */
      }
    }
  });

  toMain(OP.HELLO, 0, text.encode(JSON.stringify({ v: 1, ua: navigator.userAgent })));
})();
