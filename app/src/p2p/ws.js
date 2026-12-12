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
const http = require('http');
const https = require('https');
const nodeCrypto = require('crypto');
const { EventEmitter } = require('events');

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const MAX_MESSAGE = 20 * 1024 * 1024;
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const NOT_FOUND = '<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head>\n<title>404 Not Found</title>\n</head><body>\n<h1>Not Found</h1>\n<p>The requested URL was not found on this server.</p>\n</body></html>\n';
const accept = (key) => nodeCrypto.createHash('sha1').update(key + GUID).digest('base64');
const isLoopback = (a) => /^(127\.|::1$|::ffff:127\.)/.test(String(a || ''));

class WsSocket extends EventEmitter {
  constructor({ client, remoteAddress }) {
    super();
    this.client = client;
    this.remoteAddress = remoteAddress;
    this.sock = null;
    this.queue = [];
    this.buf = Buffer.alloc(0);
    this.frag = null;
    this.closed = false;
  }

  _attach(sock, head) {
    this.sock = sock;
    sock.setNoDelay && sock.setNoDelay(true);
    sock.on('data', (d) => this._data(d));
    sock.on('error', (e) => this.emit('error', e));
    sock.on('close', () => this._closed());
    // flush what was queued before the upgrade FIRST: data already received in `head`
    // may trigger replies, which must not overtake earlier messages
    for (const q of this.queue) sock.write(q);
    this.queue = [];
    if (head && head.length) this._data(head);
    if (this.client) this.ping = setInterval(() => this._send(0x9, Buffer.alloc(0)), 25_000); // keep proxies from idling us out
    this.emit('connect');
  }

  setNoDelay() {}

  write(payload) { this._send(0x2, Buffer.from(payload)); return true; }

  _send(opcode, payload) {
    if (this.closed) return;
    const len = payload.length;
    const hdr = [0x80 | opcode];
    const maskBit = this.client ? 0x80 : 0;
    let ext;
    if (len < 126) hdr.push(maskBit | len);
    else if (len < 65536) { hdr.push(maskBit | 126); ext = Buffer.alloc(2); ext.writeUInt16BE(len); }
    else { hdr.push(maskBit | 127); ext = Buffer.alloc(8); ext.writeBigUInt64BE(BigInt(len)); }
    const parts = [Buffer.from(hdr)];
    if (ext) parts.push(ext);
    if (this.client) {
      const mask = nodeCrypto.randomBytes(4);
      const masked = Buffer.allocUnsafe(len);
      for (let i = 0; i < len; i++) masked[i] = payload[i] ^ mask[i & 3];
      parts.push(mask, masked);
    } else parts.push(payload);
    const frame = Buffer.concat(parts);
    if (this.sock) this.sock.write(frame); else this.queue.push(frame);
  }

  _data(d) {
    this.buf = this.buf.length ? Buffer.concat([this.buf, d]) : d;
    for (;;) {
      if (this.buf.length < 2) return;
      const b0 = this.buf[0], b1 = this.buf[1];
      const fin = (b0 & 0x80) !== 0, opcode = b0 & 0x0f, masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f, off = 2;
      if (len === 126) { if (this.buf.length < 4) return; len = this.buf.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (this.buf.length < 10) return; const big = this.buf.readBigUInt64BE(2); if (big > BigInt(MAX_MESSAGE)) return this._fail('frame too large'); len = Number(big); off = 10; }
      if (len > MAX_MESSAGE) return this._fail('frame too large');
      if (masked === this.client) return this._fail(this.client ? 'server frames must not be masked' : 'client frames must be masked');
      const need = off + (masked ? 4 : 0) + len;
      if (this.buf.length < need) return;
      let payload = this.buf.subarray(off + (masked ? 4 : 0), need);
      if (masked) {
        const mask = this.buf.subarray(off, off + 4);
        const out = Buffer.allocUnsafe(len);
        for (let i = 0; i < len; i++) out[i] = payload[i] ^ mask[i & 3];
        payload = out;
      } else payload = Buffer.from(payload);
      this.buf = this.buf.subarray(need);
      if (opcode === 0x8) { this._send(0x8, Buffer.alloc(0)); return this.destroy(); }
      if (opcode === 0x9) { this._send(0xA, payload); continue; }
      if (opcode === 0xA) continue;
      if (opcode === 0x0) {
        if (!this.frag) return this._fail('unexpected continuation');
        this.frag.push(payload);
        if (this.frag.reduce((t, p) => t + p.length, 0) > MAX_MESSAGE) return this._fail('message too large');
        if (fin) { const msg = Buffer.concat(this.frag); this.frag = null; this.emit('data', msg); }
        continue;
      }
      if (opcode === 0x1 || opcode === 0x2) {
        if (fin) this.emit('data', payload); else this.frag = [payload];
        continue;
      }
      return this._fail('unknown opcode');
    }
  }

  _fail(why) { this.emit('error', new Error(why)); this.destroy(); }
  _closed() { if (this.closed) return; this.closed = true; clearInterval(this.ping); this.emit('close'); }
  destroy() {
    if (this.sock) { try { this.sock.destroy(); } catch (_) { /* gone */ } }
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
    const deny = () => { socket.end('HTTP/1.1 404 Not Found\r\nContent-Type: text/html; charset=iso-8859-1\r\nContent-Length: ' + NOT_FOUND.length + '\r\n\r\n' + NOT_FOUND); };
    const url = (req.url || '').split('?')[0];
    if (url !== path && !url.startsWith(path.endsWith('/') ? path : path + '/')) return deny();
    if (String(req.headers.upgrade).toLowerCase() !== 'websocket' || req.headers['sec-websocket-version'] !== '13' || !req.headers['sec-websocket-key']) return deny();
    socket.write(['HTTP/1.1 101 Switching Protocols', 'Upgrade: websocket', 'Connection: Upgrade', `Sec-WebSocket-Accept: ${accept(req.headers['sec-websocket-key'])}`, '', ''].join('\r\n'));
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

/** Dial ws:// or wss:// with the headers a browser would send. Returns a WsSocket immediately. */
function connectWs(urlStr) {
  const u = new URL(urlStr);
  const tls = u.protocol === 'wss:';
  const key = nodeCrypto.randomBytes(16).toString('base64');
  const ws = new WsSocket({ client: true, remoteAddress: u.hostname });
  const req = (tls ? https : http).request({
    host: u.hostname, port: u.port || (tls ? 443 : 80), path: u.pathname + u.search, method: 'GET', servername: u.hostname, lookup: dnsCache.lookup,
    rejectUnauthorized: process.env.UMBRA_INSECURE_TLS !== '1',
    headers: {
      Host: u.host, Connection: 'Upgrade', Upgrade: 'websocket', 'Sec-WebSocket-Version': '13', 'Sec-WebSocket-Key': key,
      'User-Agent': UA, Origin: `${tls ? 'https' : 'http'}://${u.host}`, 'Accept-Language': 'en-US,en;q=0.9', 'Cache-Control': 'no-cache', Pragma: 'no-cache',
    },
  });
  req.on('upgrade', (res, socket, head) => {
    if (res.headers['sec-websocket-accept'] !== accept(key)) { socket.destroy(); return ws._fail('bad websocket handshake'); }
    ws.remoteAddress = socket.remoteAddress || u.hostname;
    ws._attach(socket, head);
  });
  req.on('response', (res) => { res.resume(); ws._fail(`server answered HTTP ${res.statusCode}`); });
  req.on('error', (e) => ws._fail(e.message));
  req.setTimeout(15_000, () => req.destroy(new Error('timeout')));
  req.end();
  return ws;
}

const dnsCache = require('./dns-cache');
const isWsUrl = (s) => typeof s === 'string' && s.length <= 200 && /^wss?:\/\/[A-Za-z0-9.\-]+(:\d{1,5})?(\/[A-Za-z0-9._~\/\-]*)?$/.test(s);

module.exports = { createWsServer, connectWs, isWsUrl, WsSocket };
