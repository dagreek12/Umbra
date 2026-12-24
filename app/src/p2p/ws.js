'use strict';
/**
 * Minimal WebSocket (RFC 6455) transport, so Umbra links can travel inside ordinary
 * HTTPS connections to a website served by Apache2.
 *
 *   browser-like client  --TLS 443-->  Apache2 (real website + certificate)
 *                                          |  only GET <secret path> with Upgrade: websocket
 *                                          v  mod_proxy_wstunnel
 *                                      127.0.0.1:7443  Umbra node (this server)
 *
 * To an observer it is a normal HTTPS visit to a normal site. The Umbra handshake
 * (ML-KEM + ML-DSA) and AES-GCM framing run inside the WebSocket, inside TLS.
 *
 * WsSocket mimics the parts of net.Socket that Peer uses (write, destroy, data/
 * error/close/connect events, remoteAddress), so the rest of the P2P code doesn't care.
 */
const { random } = require('../core/rand');
const http = require('http');
const https = require('https');
const nodeCrypto = require('crypto');
const { EventEmitter } = require('events');

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
// one P2P frame per message: up to its 32 MB limit (p2p/node.js MAX_FRAME), plus its length,
// AEAD tag and shaping padding (under 16 KB)
const MAX_MESSAGE = 33 * 1024 * 1024;
const UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const NOT_FOUND =
  '<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head>\n<title>404 Not Found</title>\n</head><body>\n<h1>Not Found</h1>\n<p>The requested URL was not found on this server.</p>\n</body></html>\n';
const accept = (key) =>
  nodeCrypto
    .createHash('sha1')
    .update(key + GUID)
    .digest('base64');
const isLoopback = (a) => /^(127\.|::1$|::ffff:127\.)/.test(String(a || ''));

/*
 * TLS for the client side, set up the way current browsers order things (AEAD suites
 * only, ECDHE only) and with the post-quantum hybrid key exchange X25519MLKEM768 first
 * where the TLS library has it (OpenSSL 3.5+; browsers offer it too), so the outer
 * HTTPS layer is quantum-safe as well and the hello looks like a browser's in its
 * choices. A Node TLS hello can't match a browser's byte for byte (extensions differ).
 */
const tlsLib = require('tls');
const TLS_CIPHERS = [
  'TLS_AES_128_GCM_SHA256',
  'TLS_AES_256_GCM_SHA384',
  'TLS_CHACHA20_POLY1305_SHA256',
  'ECDHE-ECDSA-AES128-GCM-SHA256',
  'ECDHE-RSA-AES128-GCM-SHA256',
  'ECDHE-ECDSA-AES256-GCM-SHA384',
  'ECDHE-RSA-AES256-GCM-SHA384',
  'ECDHE-ECDSA-CHACHA20-POLY1305',
  'ECDHE-RSA-CHACHA20-POLY1305',
].join(':');
const TLS_SIGALGS =
  'ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512';
const TLS_OPTS = (() => {
  const base = { minVersion: 'TLSv1.2', ciphers: TLS_CIPHERS, ALPNProtocols: ['http/1.1'] };
  for (const extra of [
    { sigalgs: TLS_SIGALGS, ecdhCurve: 'X25519MLKEM768:X25519:P-256:P-384' },
    { sigalgs: TLS_SIGALGS, ecdhCurve: 'X25519:P-256:P-384' },
    {},
  ]) {
    try {
      tlsLib.createSecureContext({ ...base, ...extra });
      return { ...base, ...extra };
    } catch (_) {
      /* this TLS library lacks something: try less */
    }
  }
  return {};
})();
const postQuantumTls = () => /MLKEM/.test(TLS_OPTS.ecdhCurve || '');

/** XOR with the 4-byte WebSocket mask, 4 bytes at a time (RFC 6455 masking). */
function maskInto(out, src, mask) {
  const len = src.length;
  const m = mask.readUInt32LE(0);
  const words = len >>> 2;
  let i = 0;
  for (let w = 0; w < words; w++, i += 4) out.writeUInt32LE((src.readUInt32LE(i) ^ m) >>> 0, i);
  for (; i < len; i++) out[i] = src[i] ^ mask[i & 3];
  return out;
}

class WsSocket extends EventEmitter {
  constructor({ client, remoteAddress }) {
    super();
    this.client = client;
    this.remoteAddress = remoteAddress;
    this.sock = null;
    this.queue = [];
    this.chunks = [];
    this.have = 0; // received bytes not yet parsed (joined once per message)
    this.frag = null;
    this.closed = false;
    this.pingMs = client ? 25_000 : 0;
  }

  /** Keepalive pings (client side): ms on average, randomised; 0 = none (shaped links send chaff instead). */
  setPing(ms) {
    this.pingMs = ms;
    clearTimeout(this.ping);
    if (ms && this.sock) this._pingLater();
  }
  _pingLater() {
    this.ping = setTimeout(
      () => {
        this._send(0x9, Buffer.alloc(0));
        this._pingLater();
      },
      this.pingMs * (0.6 + random() * 0.8),
    );
    this.ping.unref?.();
  }

  _attach(sock, head) {
    this.sock = sock;
    sock.setNoDelay && sock.setNoDelay(true);
    sock.on('data', (d) => this._data(d));
    sock.on('error', (e) => this.emit('error', e));
    sock.on('close', () => this._closed());
    // The other side has stopped sending without a WebSocket close (a browser tab that went
    // away, a proxy that shut the connection): the link is over. A socket taken over from an
    // HTTP server stays half open otherwise, until something is written to it.
    sock.on('end', () => this.destroy());
    // flush what was queued before the upgrade FIRST: data already received in `head`
    // may trigger replies, which must not overtake earlier messages
    for (const q of this.queue) sock.write(q);
    this.queue = [];
    // (listeners hear of the connection before any data that came with it: a link sends its
    // first message when it is connected, and that must not come after an answer to it)
    this.emit('connect');
    if (head && head.length) this._data(head);
    if (this.client && this.pingMs) this._pingLater(); // keep proxies from idling us out
  }

  setNoDelay() {}

  /** Bytes waiting to go out (as a TCP socket says): what is queued before the link is up and what the socket holds. */
  get writableLength() {
    return (this.sock ? this.sock.writableLength : 0) + this.queue.reduce((t, b) => t + b.length, 0);
  }

  write(payload) {
    this._send(0x2, Buffer.isBuffer(payload) ? payload : Buffer.from(payload));
    return true;
  }

  _send(opcode, payload) {
    if (this.closed) return;
    const len = payload.length;
    const maskBit = this.client ? 0x80 : 0;
    const hdr = Buffer.allocUnsafe(len < 126 ? 2 : len < 65536 ? 4 : 10);
    hdr[0] = 0x80 | opcode;
    if (len < 126) hdr[1] = maskBit | len;
    else if (len < 65536) {
      hdr[1] = maskBit | 126;
      hdr.writeUInt16BE(len, 2);
    } else {
      hdr[1] = maskBit | 127;
      hdr.writeBigUInt64BE(BigInt(len), 2);
    }
    let frame;
    if (this.client) {
      // clients mask every byte (RFC 6455); done 4 bytes at a time
      const mask = nodeCrypto.randomBytes(4);
      frame = Buffer.allocUnsafe(hdr.length + 4 + len);
      hdr.copy(frame, 0);
      mask.copy(frame, hdr.length);
      maskInto(frame.subarray(hdr.length + 4), payload, mask);
    } else frame = len < 16384 ? Buffer.concat([hdr, payload], hdr.length + len) : null;
    if (!this.sock) {
      this.queue.push(frame || Buffer.concat([hdr, payload]));
      return;
    }
    if (frame) this.sock.write(frame);
    else {
      this.sock.cork();
      this.sock.write(hdr);
      this.sock.write(payload);
      process.nextTick(() => this.sock && this.sock.uncork());
    }
  }

  _data(d) {
    this.chunks.push(d);
    this.have += d.length;
    for (;;) {
      if (this.have < 2) return;
      if (this.chunks[0].length < 14 && this.chunks.length > 1) this.chunks = [Buffer.concat(this.chunks, this.have)]; // header in one piece
      const h = this.chunks[0];
      const b0 = h[0],
        b1 = h[1];
      const fin = (b0 & 0x80) !== 0,
        opcode = b0 & 0x0f,
        masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f,
        off = 2;
      if (len === 126) {
        if (h.length < 4) return;
        len = h.readUInt16BE(2);
        off = 4;
      } else if (len === 127) {
        if (h.length < 10) return;
        const big = h.readBigUInt64BE(2);
        if (big > BigInt(MAX_MESSAGE)) return this._fail('frame too large');
        len = Number(big);
        off = 10;
      }
      if (len > MAX_MESSAGE) return this._fail('frame too large');
      if (masked === this.client)
        return this._fail(this.client ? 'server frames must not be masked' : 'client frames must be masked');
      const need = off + (masked ? 4 : 0) + len;
      if (this.have < need) return;
      const all = this.chunks.length === 1 ? this.chunks[0] : Buffer.concat(this.chunks, this.have);
      let payload = all.subarray(off + (masked ? 4 : 0), need);
      if (masked) payload = maskInto(Buffer.allocUnsafe(len), payload, all.subarray(off, off + 4));
      const rest = all.subarray(need);
      this.chunks = rest.length ? [rest] : [];
      this.have = rest.length;
      if (opcode === 0x8) {
        this._send(0x8, Buffer.alloc(0));
        return this.destroy();
      }
      if (opcode === 0x9) {
        this._send(0xa, payload);
        continue;
      }
      if (opcode === 0xa) continue;
      if (opcode === 0x0) {
        if (!this.frag) return this._fail('unexpected continuation');
        this.frag.push(payload);
        if (this.frag.reduce((t, p) => t + p.length, 0) > MAX_MESSAGE) return this._fail('message too large');
        if (fin) {
          const msg = Buffer.concat(this.frag);
          this.frag = null;
          this.emit('data', msg);
        }
        continue;
      }
      if (opcode === 0x1 || opcode === 0x2) {
        if (fin) this.emit('data', payload);
        else this.frag = [payload];
        continue;
      }
      return this._fail('unknown opcode');
    }
  }

  _fail(why) {
    this.emit('error', new Error(why));
    this.destroy();
  }
  _closed() {
    if (this.closed) return;
    this.closed = true;
    clearTimeout(this.ping);
    this.chunks = [];
    this.have = 0;
    this.emit('close');
  }
  destroy() {
    if (this.sock) {
      try {
        this.sock.destroy();
      } catch (_) {
        /* gone */
      }
    }
    this._closed();
  }
}

/**
 * Accept WebSocket upgrades on `path` only. Every other request gets an
 * Apache-style 404, so probing the port reveals nothing. When the connection
 * comes from Apache on this machine, the visitor's address is taken from
 * X-Forwarded-For.
 */
function createWsServer({ host = '127.0.0.1', port = 7443, path = '/', onSocket }) {
  const server = http.createServer((req, res) => {
    res.writeHead(404, { 'Content-Type': 'text/html; charset=iso-8859-1', Server: 'Apache' });
    res.end(NOT_FOUND);
  });
  server.on('upgrade', (req, socket, head) => {
    const deny = () => {
      socket.end(
        'HTTP/1.1 404 Not Found\r\nContent-Type: text/html; charset=iso-8859-1\r\nContent-Length: ' +
          NOT_FOUND.length +
          '\r\n\r\n' +
          NOT_FOUND,
      );
    };
    const url = (req.url || '').split('?')[0];
    if (url !== path && !url.startsWith(path.endsWith('/') ? path : path + '/')) return deny();
    if (
      String(req.headers.upgrade).toLowerCase() !== 'websocket' ||
      req.headers['sec-websocket-version'] !== '13' ||
      !req.headers['sec-websocket-key']
    )
      return deny();
    socket.write(
      [
        'HTTP/1.1 101 Switching Protocols',
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Accept: ${accept(req.headers['sec-websocket-key'])}`,
        '',
        '',
      ].join('\r\n'),
    );
    let remote = socket.remoteAddress;
    const xff = req.headers['x-forwarded-for'];
    if (xff && isLoopback(remote)) remote = String(xff).split(',')[0].trim();
    const ws = new WsSocket({ client: false, remoteAddress: remote });
    ws._attach(socket, head);
    onSocket(ws);
  });
  server.listen(port, host);
  return server;
}

/**
 * The desktop app opens disguised links with Chromium's own network code, so that their
 * TLS hello is a browser's (p2p/browser-link.js). It hands that in here; without it (the
 * command-line wallet, servers) links use Node's TLS below, as set up as a browser's as
 * Node allows.
 * @type {{dial: (url: string, lookup?: any) => any, status: () => any} | null}
 */
let browserLinks = null;
const setBrowserLinks = (links) => {
  browserLinks = links || null;
};
let nodeDials = 0; // wss links opened with Node's TLS
/** How disguised links are made here, for the leak check: { using: 'browser' | 'node' | 'starting', ... }. */
function linkLook() {
  if (browserLinks) return { ...browserLinks.status(), viaNodeTls: nodeDials };
  return {
    mode: 'node',
    using: 'node',
    browser: null,
    reason: 'not the desktop app',
    hello: null,
    viaNodeTls: nodeDials,
  };
}

/**
 * Dial ws:// or wss:// with the headers a browser would send. Returns a socket immediately
 * (a WsSocket, or the browser's: the same to its user).
 * lookup: how the name is turned into an address (default: the remembering lookup).
 */
function connectWs(urlStr, lookup = dnsCache.lookup) {
  if (browserLinks) {
    const viaBrowser = browserLinks.dial(urlStr, lookup);
    if (viaBrowser) return viaBrowser;
  }
  return connectWsNode(urlStr, lookup);
}

/** The same with Node's own TLS and this file's WebSocket. */
function connectWsNode(urlStr, lookup = dnsCache.lookup) {
  const u = new URL(urlStr);
  const tls = u.protocol === 'wss:';
  if (tls) nodeDials++;
  const key = nodeCrypto.randomBytes(16).toString('base64');
  const ws = new WsSocket({ client: true, remoteAddress: u.hostname });
  const req = (tls ? https : http).request({
    host: u.hostname,
    port: u.port || (tls ? 443 : 80),
    path: u.pathname + u.search,
    method: 'GET',
    servername: u.hostname,
    lookup,
    rejectUnauthorized: process.env.UMBRA_INSECURE_TLS !== '1',
    ...(tls ? TLS_OPTS : {}),
    headers: {
      Host: u.host,
      Connection: 'Upgrade',
      Upgrade: 'websocket',
      'Sec-WebSocket-Version': '13',
      'Sec-WebSocket-Key': key,
      'User-Agent': UA,
      Origin: `${tls ? 'https' : 'http'}://${u.host}`,
      'Accept-Language': 'en-US,en;q=0.9',
      'Cache-Control': 'no-cache',
      Pragma: 'no-cache',
    },
  });
  req.on('upgrade', (res, socket, head) => {
    if (res.headers['sec-websocket-accept'] !== accept(key)) {
      socket.destroy();
      return ws._fail('bad websocket handshake');
    }
    ws.remoteAddress = socket.remoteAddress || u.hostname;
    ws._attach(socket, head);
  });
  req.on('response', (res) => {
    res.resume();
    ws._fail(`server answered HTTP ${res.statusCode}`);
  });
  req.on('error', (e) => ws._fail(e.message));
  req.setTimeout(15_000, () => req.destroy(new Error('timeout')));
  req.end();
  return ws;
}

const dnsCache = require('./dns-cache');
const isWsUrl = (s) =>
  typeof s === 'string' && s.length <= 200 && /^wss?:\/\/[A-Za-z0-9.\-]+(:\d{1,5})?(\/[A-Za-z0-9._~\/\-]*)?$/.test(s);

module.exports = {
  createWsServer,
  connectWs,
  connectWsNode,
  setBrowserLinks,
  linkLook,
  isWsUrl,
  WsSocket,
  postQuantumTls,
  maskInto,
};
