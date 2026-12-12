'use strict';
/**
 * Umbra peer-to-peer transport.
 *
 * Every connection is a TCP stream protected by a post-quantum handshake:
 *   1. Both sides send HELLO (chain id, genesis hash, node ML-DSA key, a fresh
 *      ephemeral ML-KEM-768 key, random nonce).
 *   2. Each side encapsulates a secret to the other's ephemeral ML-KEM key and
 *      signs the handshake transcript + its ciphertext with its ML-DSA node key.
 *   3. Both secrets + the transcript hash go through HKDF to make two AES-256-GCM
 *      keys (one per direction). Ephemeral KEM keys give forward secrecy: a node
 *      key stolen later cannot decrypt recorded traffic.
 * After that every frame is AES-256-GCM with a per-direction counter nonce, so
 * replayed, reordered or altered frames are rejected.
 *
 * On top: flood gossip with a seen-cache, peer exchange, and direct messages.
 */
const net = require('net');
const nodeCrypto = require('crypto');
const { EventEmitter } = require('events');
const C = require('../core/crypto');
const { canonical } = require('../core/chain');
const { createWsServer, connectWs, isWsUrl } = require('./ws');

const PROTOCOL = 1;
// Abilities a node announces in its handshake. Peers without them get the old behaviour.
const CAPS = ['txrelay2', 'light']; // txrelay2: announce-then-fetch tx relay with binary batches; light: wallet, wants no tx traffic
const floodsTo = (x) => !x.caps || !(x.caps.has('txrelay2') || x.caps.has('light')); // who still gets transaction floods
const BIN_VPN = 1; // binary frame kinds (first plaintext byte); anything else is JSON
const BIN_TXS = 2;
const MAX_FRAME = 32 * 1024 * 1024; // one full block (16 MB of transactions) plus its commit, for catch-up
const HANDSHAKE_MS = 10_000;
const RATE_WINDOW_MS = 10_000;
const RATE_MAX = 60_000; // messages per peer per window: room for a gateway passing on several thousand wallet tx/s
const BINARY_RATE_MAX = 200_000; // tunnelled VPN packets get their own, larger budget
const SEEN_MAX = 50_000;

const dnsCache = require('./dns-cache');
const REGION_RE = /^[A-Z]{2}$/; // ISO 3166 country code
const cleanHost = (h) => String(h || '').replace(/^::ffff:/, '');

class Peer extends EventEmitter {
  constructor(node, socket, initiator, dialAddr) {
    super();
    this.node = node;
    this.socket = socket;
    this.caps = new Set();
    this.initiator = initiator;
    this.dialAddr = dialAddr || null;
    this.buf = Buffer.alloc(0);
    this.bytesIn = 0; this.bytesOut = 0; this.tunnelIn = 0; this.tunnelOut = 0;
    this.ready = false;
    this.closed = false;
    this.sendCtr = 0n;
    this.recvCtr = 0n;
    this.rate = { start: Date.now(), n: 0, bin: 0 };
    this.remoteHost = cleanHost(socket.remoteAddress) || (dialAddr ? dialAddr.split(/:(?=\d+$)/)[0] : '');
    socket.on('connect', () => { this.remoteHost = cleanHost(socket.remoteAddress) || this.remoteHost; });
    this.eph = C.provider().kem.keygen();
    this.nonce = nodeCrypto.randomBytes(32).toString('hex');
    this.timer = setTimeout(() => this.close('handshake timeout'), HANDSHAKE_MS);
    if (socket.setNoDelay) socket.setNoDelay(true);
    socket.on('data', (d) => this._data(d));
    socket.on('error', () => this.close('socket error'));
    socket.on('close', () => this.close('closed'));
    this.myHello = node._hello(this.eph.publicKey, this.nonce);
    this._writeRaw(Buffer.from(JSON.stringify(this.myHello)));
  }

  _writeRaw(payload) {
    if (this.closed) return;
    this.bytesOut += payload.length + 4;
    const len = Buffer.alloc(4); len.writeUInt32BE(payload.length, 0);
    this.socket.write(Buffer.concat([len, payload]));
  }

  _data(d) {
    this.bytesIn += d.length;
    this.buf = Buffer.concat([this.buf, d]);
    while (this.buf.length >= 4) {
      const len = this.buf.readUInt32BE(0);
      if (len > MAX_FRAME) return this.close('frame too large');
      if (this.buf.length < 4 + len) return;
      const frame = this.buf.subarray(4, 4 + len);
      this.buf = this.buf.subarray(4 + len);
      try { this._frame(frame); } catch (e) { return this.close('bad frame: ' + e.message); }
    }
  }

  _frame(frame) {
    if (!this.peerHello) return this._onHello(JSON.parse(frame.toString()));
    if (!this.recvKey) return this._onKex(JSON.parse(frame.toString()));
    // encrypted
    const now = Date.now();
    if (now - this.rate.start > RATE_WINDOW_MS) this.rate = { start: now, n: 0, bin: 0 };
    if (this.rate.n > RATE_MAX) throw new Error('rate limit');
    const iv = Buffer.alloc(12); iv.writeBigUInt64BE(this.recvCtr++, 4);
    const d = nodeCrypto.createDecipheriv('aes-256-gcm', this.recvKey, iv);
    d.setAuthTag(frame.subarray(frame.length - 16));
    const pt = Buffer.concat([d.update(frame.subarray(0, frame.length - 16)), d.final()]);
    if (pt[0] === BIN_VPN) { // binary channel (VPN packets): no JSON
      if (++this.rate.bin > BINARY_RATE_MAX) throw new Error('binary rate limit');
      this.tunnelIn += frame.length + 4;
      return this.node.emit('binary', this, pt.subarray(1));
    }
    if (pt[0] === BIN_TXS) { // a batch of transactions, binary encoded
      if (!this.caps.has('txrelay2')) throw new Error('unexpected binary frame');
      this.rate.n++;
      return this.node.emit('txbatch', this, pt.subarray(1));
    }
    this.rate.n++;
    const msg = JSON.parse(pt.toString());
    if (!msg || typeof msg.t !== 'string') throw new Error('bad message');
    this.node._onMessage(this, msg);
  }

  _onHello(h) {
    const node = this.node;
    if (h.v !== PROTOCOL) throw new Error('protocol version mismatch');
    if (h.chainId !== node.chainId || h.genesis !== node.genesisHash) throw new Error('different chain');
    const dsaPub = C.fromHex(h.dsaPub);
    if (C.addressFromPub(dsaPub) !== h.nodeId) throw new Error('node id mismatch');
    if (h.nodeId === node.id) throw new Error('connected to self');
    this.peerHello = h;
    this.id = h.nodeId;
    this.listenPort = Number.isInteger(h.port) && h.port > 0 && h.port < 65536 ? h.port : null;
    this.url = isWsUrl(h.url) ? h.url : null; // disguised (HTTPS/WebSocket) entrance, if it has one
    this.region = typeof h.region === 'string' && REGION_RE.test(h.region) ? h.region : null; // self-declared country, optional
    this.caps = new Set(Array.isArray(h.caps) ? h.caps.filter((x) => typeof x === 'string' && CAPS.includes(x)) : []);
    this.height = h.height || 0;
    // wallet binding (optional): proves which on-chain address runs this node
    this.wallet = null;
    if (h.wallet && h.walletPub && h.walletSig && C.addressFromPub(C.fromHex(h.walletPub)) === h.wallet &&
        C.provider().dsa.verify(C.fromHex(h.walletPub), C.hash('umbra-node-wallet:' + h.nodeId), C.fromHex(h.walletSig))) {
      this.wallet = h.wallet;
    }
    const { cipherText, sharedSecret } = C.provider().kem.encapsulate(C.fromHex(h.kemPub));
    this.ssOut = sharedSecret;
    this.transcript = C.hash(canonical(this.initiator ? { i: this.myHello, r: h } : { i: h, r: this.myHello }));
    const role = this.initiator ? 'I' : 'R';
    const ctHex = C.toHex(cipherText);
    const sig = C.provider().dsa.sign(node.identity.secretKey, C.hash(C.toHex(this.transcript) + ':' + role + ':' + ctHex));
    this._writeRaw(Buffer.from(JSON.stringify({ ct: ctHex, sig: C.toHex(sig) })));
  }

  _onKex(k) {
    const role = this.initiator ? 'R' : 'I';
    const ok = C.provider().dsa.verify(C.fromHex(this.peerHello.dsaPub), C.hash(C.toHex(this.transcript) + ':' + role + ':' + k.ct), C.fromHex(k.sig));
    if (!ok) throw new Error('handshake signature invalid');
    const ssIn = C.provider().kem.decapsulate(C.fromHex(k.ct), this.eph.secretKey);
    const ssIR = this.initiator ? this.ssOut : ssIn;
    const ssRI = this.initiator ? ssIn : this.ssOut;
    const okm = C.provider().hkdf(new Uint8Array([...ssIR, ...ssRI]), this.transcript, 'umbra-p2p-v1', 64);
    const kIR = Buffer.from(okm.slice(0, 32)), kRI = Buffer.from(okm.slice(32, 64));
    this.sendKey = this.initiator ? kIR : kRI;
    this.recvKey = this.initiator ? kRI : kIR;
    this.eph = null; this.ssOut = null; // forget ephemeral secrets
    clearTimeout(this.timer);
    this.ready = true;
    this.node._onReady(this);
  }

  /** Raw bytes on the encrypted link (used for VPN packets). */
  /** Send a binary-encoded transaction batch (only to peers with the txrelay2 ability). */
  sendTxBatch(buf) {
    if (!this.ready || this.closed) return;
    const iv = Buffer.alloc(12); iv.writeBigUInt64BE(this.sendCtr++, 4);
    const c = nodeCrypto.createCipheriv('aes-256-gcm', this.sendKey, iv);
    this._writeRaw(Buffer.concat([c.update(Buffer.from([BIN_TXS])), c.update(buf), c.final(), c.getAuthTag()]));
  }

  sendBinary(buf) {
    if (!this.ready || this.closed) return;
    const iv = Buffer.alloc(12); iv.writeBigUInt64BE(this.sendCtr++, 4);
    const c = nodeCrypto.createCipheriv('aes-256-gcm', this.sendKey, iv);
    const ct = Buffer.concat([c.update(Buffer.from([1])), c.update(buf), c.final(), c.getAuthTag()]);
    this.tunnelOut += ct.length + 4;
    this._writeRaw(ct);
  }

  send(t, d) {
    if (!this.ready || this.closed) return;
    const iv = Buffer.alloc(12); iv.writeBigUInt64BE(this.sendCtr++, 4);
    const c = nodeCrypto.createCipheriv('aes-256-gcm', this.sendKey, iv);
    const ct = Buffer.concat([c.update(Buffer.from(JSON.stringify({ t, d }))), c.final(), c.getAuthTag()]);
    this._writeRaw(ct);
  }

  close(reason) {
    if (this.closed) return;
    this.closed = true;
    clearTimeout(this.timer);
    this.socket.destroy();
    this.node._onClose(this, reason);
  }
}

class P2PNode extends EventEmitter {
  /**
   * identity : node ML-DSA keypair {address, publicKey, secretKey}
   * wallet   : optional wallet keypair, to prove which on-chain address this node is
   */
  /**
   * ws        : optional {host, port, path} - also accept WebSocket links (behind Apache2)
   * publicUrl : optional "wss://site/secret-path" - the disguised entrance others should use
   * seeds     : "host:port" or "wss://..." entries
   */
  constructor({ chainId, genesisHash, identity, wallet = null, port = 7447, host = '0.0.0.0', seeds = [], maxPeers = 24, getHeight = () => 0, listen = true, ws = null, publicUrl = null, region = null, caps = ['txrelay2'] }) {
    super();
    Object.assign(this, { chainId, genesisHash, identity, wallet, port, host, seeds, maxPeers, getHeight, listenEnabled: listen, ws, publicUrl: isWsUrl(publicUrl) ? publicUrl : null, region: typeof region === 'string' && REGION_RE.test(region) ? region : null });
    this.id = identity.address;
    this.peers = new Map(); // nodeId -> Peer
    this.noFlood = new Set(); // gossip kinds relayed by announcement instead (set by the engine)
    this.caps = caps.filter((x) => CAPS.includes(x));
    this.closedIn = 0; this.closedOut = 0; // bytes on links that have since closed
    this.pending = new Set();
    this.book = new Set(seeds); // "host:port"
    this.seen = new Map();
    this.timer = null;
  }

  _hello(kemPub, nonce) {
    const h = {
      v: PROTOCOL, chainId: this.chainId, genesis: this.genesisHash, nodeId: this.id, dsaPub: C.toHex(this.identity.publicKey),
      kemPub: C.toHex(kemPub), nonce, port: this.listenEnabled ? this.port : 0, height: this.getHeight(), agent: 'umbra/0.4',
    };
    if (this.publicUrl) h.url = this.publicUrl;
    if (this.region) h.region = this.region;
    h.caps = this.caps;
    if (this.wallet) {
      h.wallet = this.wallet.address;
      h.walletPub = C.toHex(this.wallet.publicKey);
      h.walletSig = C.toHex(C.provider().dsa.sign(this.wallet.secretKey, C.hash('umbra-node-wallet:' + this.id)));
    }
    return h;
  }

  async start() {
    if (this.listenEnabled) {
      this.server = net.createServer((s) => {
        if (this.peers.size + this.pending.size >= this.maxPeers * 2) return s.destroy();
        this._track(new Peer(this, s, false));
      });
      await new Promise((res, rej) => { this.server.once('error', rej); this.server.listen(this.port, this.host, res); });
      this.port = this.server.address().port;
    }
    if (this.ws) {
      this.wsServer = createWsServer({ ...this.ws, onSocket: (sock) => {
        if (this.peers.size + this.pending.size >= this.maxPeers * 2) return sock.destroy();
        this._track(new Peer(this, sock, false));
      } });
      await new Promise((res, rej) => { this.wsServer.once('error', rej); this.wsServer.once('listening', res); });
    }
    this.timer = setInterval(() => this._maintain(), 5000);
    this._maintain();
  }

  stop() {
    clearInterval(this.timer);
    if (this.server) this.server.close();
    if (this.wsServer) this.wsServer.close();
    for (const p of [...this.peers.values(), ...this.pending]) p.close('shutdown');
  }

  _track(p) { this.pending.add(p); }

  dial(addr) {
    for (const p of [...this.peers.values(), ...this.pending]) if (p.dialAddr === addr) return;
    if (isWsUrl(addr)) { this._track(new Peer(this, connectWs(addr), true, addr)); return; }
    const [host, portStr] = addr.split(/:(?=\d+$)/);
    const port = +portStr;
    if (!host || !port) return;
    const s = net.connect({ host, port, lookup: dnsCache.lookup });
    s.once('error', () => {});
    this._track(new Peer(this, s, true, addr));
  }

  _maintain() {
    if (this.peers.size >= this.maxPeers) return;
    const live = [...this.peers.values(), ...this.pending];
    const connected = new Set(live.flatMap((p) => [p.dialAddr, p.url, p.listenPort && `${p.remoteHost}:${p.listenPort}`]).filter(Boolean));
    const candidates = [...this.book].filter((a) => !connected.has(a) && a !== `127.0.0.1:${this.port}` && a !== this.publicUrl);
    candidates.sort(() => Math.random() - 0.5).slice(0, Math.max(1, this.maxPeers - this.peers.size)).forEach((a) => this.dial(a));
    if (this.peers.size) this.sendRandom('getpeers', {});
  }

  _onReady(p) {
    this.pending.delete(p);
    if (this.peers.has(p.id)) return p.close('duplicate');
    if (this.peers.size >= this.maxPeers) return p.close('full');
    this.peers.set(p.id, p);
    if (p.url) this.book.add(p.url);
    else if (p.listenPort) this.book.add(`${p.remoteHost}:${p.listenPort}`);
    this.emit('peer', p);
  }

  _onClose(p, reason) {
    this.pending.delete(p);
    if (p.id && this.peers.get(p.id) === p) { this.peers.delete(p.id); this.closedIn += p.bytesIn; this.closedOut += p.bytesOut; this.emit('peer-gone', p, reason); }
  }

  _onMessage(p, msg) {
    if (msg.t === 'getpeers') {
      const list = [...this.peers.values()].filter((x) => x !== p && (x.url || x.listenPort)).map((x) => x.url || `${x.remoteHost}:${x.listenPort}`).slice(0, 30);
      return p.send('peers', list);
    }
    if (msg.t === 'peers') {
      if (Array.isArray(msg.d)) for (const a of msg.d.slice(0, 30)) if (typeof a === 'string' && (isWsUrl(a) || /^[\w.\-:[\]]+:\d+$/.test(a)) && this.book.size < 2000) this.book.add(a);
      return;
    }
    if (msg.t === 'gossip') {
      const d = msg.d || {};
      const id = C.hashHex(canonical(d));
      if (this._seen(id)) return;
      if (!this.noFlood.has(d.kind)) this._relay(d, p);
      else this._relay(d, p, floodsTo); // old peers still get floods; light wallets get none
      return this.emit('gossip', d.kind, d.body, p);
    }
    this.emit('direct', msg.t, msg.d, p);
  }

  _seen(id) {
    if (this.seen.has(id)) return true;
    this.seen.set(id, Date.now());
    if (this.seen.size > SEEN_MAX) for (const k of [...this.seen.keys()].slice(0, SEEN_MAX / 5)) this.seen.delete(k);
    return false;
  }

  _relay(d, except, only = null) { for (const p of this.peers.values()) if (p !== except && (!only || only(p))) p.send('gossip', d); }

  /** Flood a message to the whole network (deduplicated by content). */
  gossip(kind, body) {
    const d = { kind, body };
    this._seen(C.hashHex(canonical(d)));
    this._relay(d, null, this.noFlood.has(kind) ? floodsTo : null);
  }

  sendTo(id, t, d) { const p = this.peers.get(id); if (p) p.send(t, d); return !!p; }
  sendRandom(t, d) { const list = [...this.peers.values()]; if (list.length) list[(Math.random() * list.length) | 0].send(t, d); }
  /** Bytes received and sent on all peer links since start. */
  byteTotals() {
    let i = this.closedIn; let o = this.closedOut;
    for (const p of this.peers.values()) { i += p.bytesIn; o += p.bytesOut; }
    return { bytesIn: i, bytesOut: o };
  }

  peerList() {
    return [...this.peers.values()].map((p) => ({ id: p.id, host: p.remoteHost, port: p.listenPort, url: p.url, height: p.height, wallet: p.wallet, region: p.region, bytesIn: p.bytesIn, bytesOut: p.bytesOut, inbound: !p.initiator, disguised: !!(p.dialAddr && isWsUrl(p.dialAddr)) || p.socket.constructor.name === 'WsSocket' }));
  }
}

module.exports = { CAPS, P2PNode, PROTOCOL };
