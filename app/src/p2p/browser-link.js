// @ts-check
'use strict';
/**
 * Disguised links through a browser's own network code.
 *
 * A disguised link (p2p/ws.js) is a WebSocket inside HTTPS to a webhost's website, so that
 * whoever watches the connection sees a visit to a website. The first message of any HTTPS
 * connection, the TLS ClientHello, travels in the clear and is different for every TLS
 * library. The hello Node.js sends is not a browser's, and cannot be made into one by
 * setting options: it lacks extensions Chrome sends and has one Chrome never sends
 * (p2p/tls-hello.js reads them). A watcher that compares hellos can tell such a link from a
 * person's browser however the rest of it looks.
 *
 * The desktop app is built on Chromium, which carries Chrome's network code. So there the
 * link is opened by that code instead:
 *
 *   this process                     a hidden page of the app          the webhost's site
 *   dial(url) ── "open url" ───────► new WebSocket(url)
 *                                         │ CONNECT host:443 (the page's session uses a
 *   ConnectProxy on 127.0.0.1 ◄───────────┘ proxy: this one)
 *        │ connects to the address this process chose ─────────────────► Apache, port 443
 *        └ passes bytes both ways: TLS and WebSocket are Chromium's, end to end
 *
 * What leaves the computer is byte for byte what Chrome of the same version sends: its
 * hello, its WebSocket request, its record sizes. The TCP connection is still made here,
 * to the address the caller's lookup gives, because Umbra's links must go to exactly the
 * address that was routed around the VPN (vpn/outside.js) and over IPv4. The proxy serves
 * nothing but links this process has just asked for, on the loopback interface only.
 *
 * The proxy also reads the hello that went out (it passes in the clear), so the app can
 * show what its links look like from outside, as measured.
 *
 * This file has no browser in it. The app hands it a channel to the page (attach); tests
 * hand it one to a page in an ordinary Chrome (scripts/linktest.js). Without a page, a dial
 * returns null and p2p/ws.js uses Node's TLS as before.
 */
const net = require('net');
const { EventEmitter } = require('events');
const dnsCache = require('./dns-cache');
const { helloCollector, describe } = require('./tls-hello');

// Between this process and the page, every message is bytes: op (1), link id (4), payload.
const OP = Object.freeze({ OPEN: 1, SEND: 2, CLOSE: 3, HELLO: 4, OPENED: 5, MESSAGE: 6, CLOSED: 7, FLUSHED: 8 });
const OPEN_MS = 20_000; // a link that isn't open by then has failed
const READY_MS = 10_000; // how long dials wait for the page before Node's TLS is used instead
const MAX_MESSAGE = 33 * 1024 * 1024; // one P2P frame per message, as in p2p/ws.js
const MAX_HEADER = 8 * 1024;
const MAX_TUNNELS = 256;
const CONNECT_MS = 10_000; // for the TCP connection to the webhost
const MODES = ['prefer', 'require', 'off'];

function frame(op, id, payload) {
  const n = payload ? payload.length : 0;
  const b = Buffer.allocUnsafe(5 + n);
  b[0] = op;
  b.writeUInt32BE(id >>> 0, 1);
  if (n) payload.copy(b, 5);
  return b;
}

/**
 * An HTTP CONNECT proxy for the page's session, on 127.0.0.1. It tunnels only to a host and
 * port for which a link is being opened right now (expect), to the address that link's own
 * lookup gives. Anything else is refused.
 */
class ConnectProxy {
  /** @param {{onHello?: (d: ReturnType<typeof describe>, host: string) => void}} [o] */
  constructor({ onHello = () => {} } = {}) {
    this.onHello = onHello;
    /** @type {Map<string, {lookup: any, onUpstream: (addr: string) => void, served: number}[]>} */
    this.wanted = new Map();
    this.tunnels = new Set();
    this.refused = 0;
    this.server = net.createServer((s) => this._conn(s));
    this.server.on('error', () => {});
  }

  /** @returns {Promise<number>} the port it listens on */
  listen() {
    return new Promise((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(0, '127.0.0.1', () => {
        this.server.off('error', reject);
        const a = this.server.address();
        resolve(a && typeof a === 'object' ? a.port : 0);
      });
    });
  }

  /**
   * A link to host:port is about to be opened: let the page's connection for it through,
   * to the address `lookup` gives. Returns a function that withdraws this again.
   */
  expect(host, port, lookup, onUpstream) {
    const key = `${String(host).toLowerCase()}:${port}`;
    const want = { lookup, onUpstream, served: 0 };
    const list = this.wanted.get(key) || [];
    list.push(want);
    this.wanted.set(key, list);
    return () => {
      const l = this.wanted.get(key);
      if (!l) return;
      const i = l.indexOf(want);
      if (i >= 0) l.splice(i, 1);
      if (!l.length) this.wanted.delete(key);
    };
  }

  _conn(client) {
    let head = Buffer.alloc(0);
    let up = null;
    const refuse = (status) => {
      this.refused++;
      client.end(`HTTP/1.1 ${status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`);
    };
    const end = () => {
      this.tunnels.delete(client);
      client.destroy();
      if (up) up.destroy();
    };
    client.setNoDelay(true);
    client.setTimeout(30_000, () => (up ? null : end())); // (only until the tunnel is up)
    client.on('error', end);
    client.on('close', end);
    const onHead = (d) => {
      head = head.length ? Buffer.concat([head, d]) : d;
      const i = head.indexOf('\r\n\r\n');
      if (i < 0) {
        if (head.length > MAX_HEADER) refuse('431 Request Header Fields Too Large');
        return;
      }
      client.off('data', onHead);
      const line = head.subarray(0, head.indexOf('\r\n')).toString('latin1');
      const rest = head.subarray(i + 4);
      const m = /^CONNECT ([A-Za-z0-9.-]{1,253}):(\d{1,5}) HTTP\/1\.[01]$/.exec(line);
      if (!m) return refuse('405 Method Not Allowed');
      const host = m[1].toLowerCase();
      const port = +m[2];
      // the link waiting longest for its connection (a second connection for one link is the
      // browser trying again)
      const list = this.wanted.get(`${host}:${port}`) || [];
      const want = list.reduce((a, b) => (a && a.served <= b.served ? a : b), list[0]);
      // (not a link this process is opening: this proxy is nobody's way to anywhere else)
      if (!want || this.tunnels.size >= MAX_TUNNELS) return refuse('403 Forbidden');
      want.served++;
      this.tunnels.add(client);
      let connected = false;
      up = net.connect({ host, port, lookup: want.lookup || dnsCache.lookup, family: 4 });
      up.setNoDelay(true);
      up.setTimeout(CONNECT_MS, () => up.destroy(new Error('timeout')));
      up.on('error', () => {
        if (!connected && !client.destroyed) refuse('502 Bad Gateway');
        else end();
      });
      up.on('close', end);
      up.once('connect', () => {
        connected = true;
        up.setTimeout(0);
        client.setTimeout(0);
        want.onUpstream(String(up.remoteAddress || ''));
        client.write('HTTP/1.1 200 Connection established\r\n\r\n');
        // what the page sends first is its TLS hello, in the clear: read it as it passes
        const col = helloCollector();
        const watch = (chunk) => {
          if (!col.feed(chunk)) return;
          client.off('data', watch);
          const h = col.result();
          if (h) this.onHello(describe(h), host);
        };
        client.on('data', watch);
        if (rest.length) {
          watch(rest);
          up.write(rest);
        }
        client.pipe(up);
        up.pipe(client);
      });
    };
    client.on('data', onHead);
  }

  close() {
    for (const c of this.tunnels) c.destroy();
    this.tunnels.clear();
    this.server.close();
  }
}

/**
 * One link, with the parts of net.Socket that Peer uses (as WsSocket in p2p/ws.js): write,
 * destroy, the connect, data, error and close events, remoteAddress, writableLength.
 */
class BrowserSocket extends EventEmitter {
  /** @param {BrowserLinks} hub */
  constructor(hub, id, host) {
    super();
    this.hub = hub;
    this.id = id;
    this.client = true;
    this.remoteAddress = host;
    this.state = 'opening';
    this.closed = false;
    /** @type {Buffer[]} */
    this.queue = [];
    this.written = 0;
    this.flushed = 0;
    this.release = () => {};
    /** @type {any} */
    this.timer = null;
    this.url = '';
    this.asked = false;
  }
  setNoDelay() {}
  /** (A page cannot send WebSocket pings. Shaped links keep themselves alive with chaff; p2p/node.js.) */
  setPing() {}
  /** Bytes handed over that have not left for the network yet. */
  get writableLength() {
    return Math.max(0, this.written - this.flushed);
  }
  write(payload) {
    if (this.closed) return false;
    const b = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
    if (b.length > MAX_MESSAGE) {
      this._fail('message too large');
      return false;
    }
    this.written += b.length;
    if (this.state === 'open') this.hub._toPage(OP.SEND, this.id, b);
    else this.queue.push(b);
    return true;
  }
  _opened() {
    if (this.closed || this.state === 'open') return;
    this.state = 'open';
    clearTimeout(this.timer);
    this.release();
    // (what was written before the link was up goes first, then listeners hear of the
    // connection: the order WsSocket keeps)
    for (const b of this.queue) this.hub._toPage(OP.SEND, this.id, b);
    this.queue = [];
    this.emit('connect');
  }
  _fail(why) {
    if (this.closed) return;
    if (this.listenerCount('error')) this.emit('error', new Error(why));
    this.destroy();
  }
  _closed() {
    if (this.closed) return;
    this.closed = true;
    clearTimeout(this.timer);
    this.release();
    this.queue = [];
    this.hub.socks.delete(this.id);
    this.emit('close');
  }
  destroy() {
    if (this.closed) return;
    this.hub._toPage(OP.CLOSE, this.id, null);
    this._closed();
  }
}

class BrowserLinks extends EventEmitter {
  /**
   * @param {{mode?: string, log?: (text: string) => void, now?: () => number}} [o]
   *   mode: 'prefer' (use the browser when its page is there, Node's TLS otherwise),
   *         'require' (never Node's TLS: without the page, disguised links are not opened),
   *         'off'
   */
  constructor({ mode = 'prefer', log = () => {}, now = Date.now } = {}) {
    super();
    this.mode = MODES.includes(mode) ? mode : 'prefer';
    this.log = log;
    this.now = now;
    this.proxy = new ConnectProxy({ onHello: (d, host) => this._hello(d, host) });
    this.port = 0;
    /** @type {((bytes: Buffer) => void) | null} */
    this.send = null;
    this.ready = false; // the page has said it is there
    this.since = now(); // when waiting for the page began
    this.broken = null; // why there is no page and none is expected
    this.browser = null; // what the page says it is
    /** @type {Map<number, BrowserSocket>} */
    this.socks = new Map();
    this.nextId = 1;
    this.hello = null; // the last hello that went out
    this.stats = { dialled: 0, opened: 0, viaNode: 0, refused: 0 };
    this._said = null;
  }

  /** Start the local proxy. Resolves with its port, for the page's session. */
  async start() {
    this.port = await this.proxy.listen();
    this.since = this.now();
    return this.port;
  }

  /** There is a page (not yet heard from): `send` delivers bytes to it; what it sends goes to receive(). */
  attach(send) {
    this.send = send;
    this.ready = false;
    this.broken = null;
    this.since = this.now();
  }

  /** The page is gone (it may come back: attach again). Its links are gone with it. */
  detach(why = 'the link page stopped') {
    this.send = null;
    this.ready = false;
    this.since = this.now();
    for (const s of [...this.socks.values()]) s._fail(why);
  }

  /** There will be no page: say why. Dials use Node's TLS from now on (or, with 'require', fail). */
  fail(why) {
    this.detach(why);
    this.broken = String(why || 'unavailable');
    this._say(`Disguised links can't use the browser's network code (${this.broken})`);
  }

  _say(text) {
    if (this._said === text) return;
    this._said = text;
    this.log(text);
  }

  _toPage(op, id, payload) {
    if (!this.send) return;
    try {
      this.send(frame(op, id, payload));
    } catch (e) {
      this.detach(`the link page cannot be reached (${e.message})`);
    }
  }

  /** Bytes from the page. */
  receive(data) {
    const b = Buffer.isBuffer(data)
      ? data
      : data instanceof ArrayBuffer
        ? Buffer.from(data)
        : Buffer.from(data.buffer, data.byteOffset, data.byteLength);
    if (b.length < 5) return;
    const op = b[0];
    const id = b.readUInt32BE(1);
    const payload = b.subarray(5);
    if (op === OP.HELLO) {
      let info = {};
      try {
        info = JSON.parse(payload.toString('utf8'));
      } catch (_) {
        /* an older page */
      }
      const m = /(?:Chrome|Chromium)\/(\d+)/.exec(String(info.ua || ''));
      this.browser = m ? `Chrome ${m[1]}` : 'a browser';
      if (!this.send) return;
      this.ready = true;
      this._said = null;
      // links asked for while the page was loading
      for (const s of this.socks.values()) if (s.state === 'opening' && s.url) this._open(s);
      this.emit('ready');
      return;
    }
    const s = this.socks.get(id);
    if (!s) return;
    if (op === OP.OPENED) {
      this.stats.opened++;
      s._opened();
    } else if (op === OP.MESSAGE) {
      if (s.state === 'open') s.emit('data', payload);
    } else if (op === OP.FLUSHED) {
      if (payload.length >= 8) s.flushed = Math.min(s.written, payload.readDoubleBE(0));
    } else if (op === OP.CLOSED) {
      if (s.state === 'open') s._closed();
      else s._fail('could not connect');
    }
  }

  _open(s) {
    if (s.asked) return;
    s.asked = true;
    this._toPage(OP.OPEN, s.id, Buffer.from(s.url, 'utf8'));
  }

  _hello(d, host) {
    this.hello = { ...d, host, at: this.now() };
    if (!d.chromium) this._say(`The hello of a disguised link did not look like Chrome's (${d.looksLike}, ${d.ja4})`);
    this.emit('hello', this.hello);
  }

  /**
   * Open a disguised link to a wss:// address. Returns a socket at once (as p2p/ws.js
   * connectWs does), or null when this link should use Node's TLS instead.
   * lookup: how the name becomes an address (the caller's choice of address is kept).
   */
  dial(urlStr, lookup = dnsCache.lookup) {
    if (this.mode === 'off') return null;
    let u;
    try {
      u = new URL(urlStr);
    } catch (_) {
      return null;
    }
    if (u.protocol !== 'wss:') return null;
    const waiting = !this.ready && !this.broken && this.now() - this.since < READY_MS;
    if (!this.ready && !waiting) {
      if (this.mode === 'prefer') {
        this.stats.viaNode++;
        this._say(
          `Disguised links are using Node's TLS, which does not look like a browser's (${this.broken || 'the link page did not start'})`,
        );
        return null;
      }
      // 'require': no link rather than one that shows what it is
      const dead = new BrowserSocket(this, 0, u.hostname);
      this.stats.refused++;
      setImmediate(() => dead._fail(`no browser link (${this.broken || 'the link page did not start'})`));
      return dead;
    }
    const id = this.nextId++;
    if (this.nextId > 0xffffffff) this.nextId = 1;
    const s = new BrowserSocket(this, id, u.hostname);
    s.url = u.href;
    this.socks.set(id, s);
    this.stats.dialled++;
    s.release = this.proxy.expect(u.hostname, +u.port || 443, lookup, (addr) => {
      s.remoteAddress = addr || s.remoteAddress;
    });
    s.timer = setTimeout(() => s._fail('timeout'), OPEN_MS);
    s.timer.unref?.();
    if (this.ready) this._open(s);
    return s;
  }

  /** For the app's leak check: how disguised links are being made, and what the last one looked like. */
  status() {
    const h = this.hello;
    return {
      mode: this.mode,
      using: this.mode === 'off' ? 'node' : this.ready ? 'browser' : this.broken ? 'node' : 'starting',
      browser: this.browser,
      reason: this.ready ? null : this.broken,
      links: this.socks.size,
      ...this.stats,
      hello: h
        ? {
            looksLike: h.looksLike,
            chromium: h.chromium,
            ja4: h.ja4,
            alpn: h.alpn,
            postQuantum: h.postQuantum,
            host: h.host,
            at: h.at,
          }
        : null,
    };
  }

  stop() {
    this.detach('shutting down');
    this.proxy.close();
  }
}

module.exports = { BrowserLinks, BrowserSocket, ConnectProxy, OP, frame, READY_MS, OPEN_MS, MODES };
