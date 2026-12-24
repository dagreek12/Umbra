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
const { random } = require('../core/rand');
const net = require('net');
const nodeCrypto = require('crypto');
const { EventEmitter } = require('events');
const C = require('../core/crypto');
const { canonical } = require('../core/chain');
const { createWsServer, connectWs, isWsUrl } = require('./ws');
const { sample } = require('../core/sample');

const PROTOCOL = 1;
// Abilities a node announces in its handshake. Peers without them get the old behaviour.
//   txrelay2: announce-then-fetch tx relay with binary batches
//   light:    a wallet: wants headers only (no transactions, no consensus votes)
//   blocks2:  takes catch-up blocks as binary parts (any block size; see core/engine.js)
//   shape1:   understands padded and chaff frames (see "Link shaping" below)
// txin2: this node takes binary transaction frames from any peer, wallets included
// absent1: proves missing state; notes1: serves the records of private payments to light wallets (both 0.6.0)
// tip1: answers 'gettip', the newest block with what a light wallet needs to check it without the headers before it (0.6.2)
// mix1: passes private payments on as cells when it is a registered webhost, and says which webhosts it is linked to do (1.7.0, network/route.js)
const CAPS = ['txrelay2', 'light', 'blocks2', 'shape1', 'txin2', 'absent1', 'notes1', 'tip1', 'lightcp1', 'mix1'];
/** What a full node announces unless told otherwise. */
const DEFAULT_CAPS = Object.freeze(['txrelay2', 'blocks2', 'shape1', 'txin2', 'absent1', 'notes1', 'tip1', 'lightcp1']);
// Links beyond maxPeers that node.extra may let in (the engine: between webhosts that pass cells
// on to each other, so that a cell's next webhost can be reached when both are full).
const EXTRA_LINKS = 8;
// Two links to one node that came up within this long of each other were opened at the same
// moment, one from each side (P2PNode._onReady).
const TWIN_LINK_MS = 10_000;
const floodsTo = (x) => !x.caps || !(x.caps.has('txrelay2') || x.caps.has('light')); // who still gets transaction floods
const BIN_VPN = 1; // binary frame kinds (first plaintext byte); anything else is JSON
const BIN_TXS = 2;
const BIN_BLOCK = 3;
// a cell of the private route (network/route.js). A kind of its own, counted on its own
// (cellIn, cellOut): with the tunnels' bytes, or with the link's, a webhost's public traffic
// report (network/traffic.js) would show how many cells it took and passed on each minute.
const BIN_CELL = 4;
/*
 * Link shaping, on disguised links (WebSocket inside HTTPS, e.g. behind Apache2).
 * An observer of such a link sees only TLS records: their sizes and timing. Without
 * shaping, sizes give away what is inside (a WireGuard handshake is always 148 bytes, a
 * keepalive 32, a vote ~7 KB) and timing gives away which links carry a VPN. So on these
 * links, when both ends support it:
 *   - every frame is padded to a size class (1 KB steps to 4 KB, 4 KB steps to 16 KB,
 *     then 16 KB steps): [0xFE][u32 length][frame][zero padding], all inside AES-GCM
 *   - chaff frames ([0xFD][padding], thrown away on arrival) go out at random
 *     (exponential) intervals whenever the link has been quiet, so idle links, links with
 *     cover tunnels and links carrying a VPN share the same baseline
 * Real traffic above that baseline still shows as volume; padding and chaff remove the
 * shapes, not the amount.
 */
const SHAPED = 0xfe;
const CHAFF = 0xfd;
/** The first plaintext byte of a frame, as a buffer ready for the cipher (made once, not for every frame). */
const KIND_BYTE = Object.fromEntries([BIN_VPN, BIN_TXS, BIN_BLOCK, BIN_CELL, CHAFF].map((k) => [k, Buffer.from([k])]));
const padTo = (n) =>
  n <= 1024
    ? 1024
    : n <= 4096
      ? Math.ceil(n / 1024) * 1024
      : n <= 16384
        ? Math.ceil(n / 4096) * 4096
        : Math.ceil(n / 16384) * 16384;
const CHAFF_SIZES = [1024, 1024, 1024, 2048, 2048, 4096];
const ZEROS = Buffer.alloc(16384);
const zeros = (n) => (n <= ZEROS.length ? ZEROS.subarray(0, n) : Buffer.alloc(n));
const MAX_FRAME = 32 * 1024 * 1024; // older peers may still send a whole block as one JSON frame
const MAX_HELLO_FRAME = 64 * 1024; // before the handshake: hello and key exchange are ~15 KB
const MAX_INFLIGHT = 384 * 1024 * 1024; // all peers' half-received large frames together
// Who is let in (1.4.8). A connection from this same machine (a wallet on the server, say) always
// is: a full node used to turn even those away. A node that serves the API (openInbound) lets in
// every node that connects to it, however many; one that doesn't keeps to maxPeers as before. What
// stays limited on an open node is how many connections are in the middle of their (post-quantum,
// so costly) handshake at once, so that no one can flood it with them.
const MAX_HANDSHAKES = 64;
const isLoopback = (a) => /^(127\.|::1$|::ffff:127\.)/.test(String(a || ''));
const BIG_FRAME = 1024 * 1024;
const HANDSHAKE_MS = 10_000;
const RATE_WINDOW_MS = 10_000;
const RATE_MAX = 60_000; // messages per peer per window: room for a gateway passing on several thousand wallet tx/s
const BINARY_RATE_MAX = 200_000; // tunnelled VPN packets get their own, larger budget
const SEEN_MAX = 50_000;
// dedup key for a gossip message: SHA-256 of its exact bytes (hardware SHA on most CPUs);
// hashing canonical JSON with SHA3 cost ~20 µs per transaction
const gidOf =
  typeof nodeCrypto.hash === 'function'
    ? (buf) => nodeCrypto.hash('sha256', buf, 'base64')
    : (buf) => nodeCrypto.createHash('sha256').update(buf).digest('base64');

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
    this.chunks = [];
    this.have = 0;
    this.need = -1;
    this.big = 0; // receive buffer (see _data)
    this.bytesIn = 0;
    this.bytesOut = 0;
    this.tunnelIn = 0;
    this.tunnelOut = 0;
    // cells of the private route on this link: left out of what a node publishes about its
    // traffic (network/traffic.js), so that the report of a minute does not show a cell pass
    this.cellIn = 0;
    this.cellOut = 0;
    this.shaped = false;
    this.coverOut = 0;
    this.coverIn = 0;
    this.lastReal = 0;
    this.chaffTimer = null; // link shaping
    this.ready = false;
    this.closed = false;
    this.sendCtr = 0n;
    this.recvCtr = 0n;
    this.sendIv = Buffer.alloc(12); // the counters are written into these for each frame
    this.recvIv = Buffer.alloc(12);
    this.rate = { start: Date.now(), n: 0, bin: 0 };
    this.remoteHost = cleanHost(socket.remoteAddress) || (dialAddr ? dialAddr.split(/:(?=\d+$)/)[0] : '');
    this.eph = C.provider().kem.keygen();
    this.nonce = nodeCrypto.randomBytes(32).toString('hex');
    this.myHello = null;
    this.timer = setTimeout(() => this.close('handshake timeout'), HANDSHAKE_MS);
    if (socket.setNoDelay) socket.setNoDelay(true);
    socket.on('data', (d) => this._data(d));
    // (with the system's reason: ECONNRESET is the other side or a firewall cutting the link,
    // ETIMEDOUT or EHOSTUNREACH a host that cannot be reached, ECONNREFUSED nothing listening)
    socket.on('error', (e) => this.close(`socket error${e && e.code ? ': ' + e.code : ''}`));
    socket.on('close', () => this.close('closed'));
    // a link this node opened says hello once it is connected, when it is known where to
    if (initiator) socket.once('connect', () => this._begin());
    else this._begin();
  }

  /**
   * Send the first message of the link. It says which node this is and which wallet runs
   * it, in the clear, so it is the node's last chance to keep quiet: with node.allow set
   * (the engines: not on a link that would leave through the VPN) the link is asked about
   * first, by the address it is really connected to, and closed unsaid if the answer is no.
   */
  _begin() {
    if (this.closed || this.myHello) return;
    this.remoteHost = cleanHost(this.socket.remoteAddress) || this.remoteHost;
    if (this.node.allow && !this.node.allow(this)) {
      this.close('not allowed');
      return;
    }
    this.myHello = this.node._hello(this.eph.publicKey, this.nonce);
    this._writeRaw(Buffer.from(JSON.stringify(this.myHello)));
  }

  _writeRaw(payload) {
    this._writeFrame([payload]);
  }

  /** One length-prefixed frame from several pieces, without copying big pieces together. */
  _writeFrame(parts) {
    if (this.closed) return;
    let n = 0;
    for (const b of parts) n += b.length;
    this.bytesOut += n + 4;
    this.node.netOut += n + 4; // (all links together: network/bandwidth.js)
    const len = Buffer.allocUnsafe(4);
    len.writeUInt32BE(n, 0);
    if (n >= 64 * 1024 && typeof this.socket.cork === 'function') {
      this.socket.cork();
      this.socket.write(len);
      for (const b of parts) this.socket.write(b);
      process.nextTick(() => this.socket.uncork());
    } else {
      this.socket.write(Buffer.concat([len, ...parts], n + 4));
    }
  }

  /**
   * Incoming bytes. Pieces are only collected until a whole frame is there, then joined
   * once: joining on every TCP read made a 30 MB frame cost gigabytes of copying.
   */
  _data(d) {
    this.bytesIn += d.length;
    this.node.netIn += d.length;
    if (this.closed) return;
    this.chunks.push(d);
    this.have += d.length;
    for (;;) {
      if (this.need < 0) {
        if (this.have < 4) return;
        if (this.chunks[0].length < 4) this.chunks = [Buffer.concat(this.chunks, this.have)];
        const len = this.chunks[0].readUInt32BE(0);
        const cap = this.recvKey ? MAX_FRAME : MAX_HELLO_FRAME;
        if (len > cap) return this.close('frame too large');
        if (len >= BIG_FRAME) {
          if (this.node.inflight + len > MAX_INFLIGHT) return this.close('busy: too much half-received data');
          this.big = len;
          this.node.inflight += len;
        }
        this.need = len;
      }
      if (this.have < 4 + this.need) return;
      const all = this.chunks.length === 1 ? this.chunks[0] : Buffer.concat(this.chunks, this.have);
      const frame = all.subarray(4, 4 + this.need);
      const rest = all.subarray(4 + this.need);
      this.chunks = rest.length ? [rest] : [];
      this.have = rest.length;
      this.need = -1;
      if (this.big) {
        this.node.inflight -= this.big;
        this.big = 0;
      }
      try {
        this._frame(frame);
      } catch (e) {
        return this.close('bad frame: ' + e.message);
      }
      if (this.closed) return;
    }
  }

  _frame(frame) {
    if (!this.peerHello) return this._onHello(JSON.parse(frame.toString()));
    if (!this.recvKey) return this._onKex(JSON.parse(frame.toString()));
    // encrypted
    const now = Date.now();
    if (now - this.rate.start > RATE_WINDOW_MS) this.rate = { start: now, n: 0, bin: 0 };
    if (this.rate.n > RATE_MAX) throw new Error('rate limit');
    if (frame.length < 17) throw new Error('short frame');
    const iv = this.recvIv; // (the cipher copies it: one buffer per link, not one per frame)
    iv.writeBigUInt64BE(this.recvCtr++, 4);
    const d = nodeCrypto.createDecipheriv('aes-256-gcm', this.recvKey, iv, { authTagLength: 16 });
    d.setAuthTag(frame.subarray(frame.length - 16));
    const pt = d.update(frame.subarray(0, frame.length - 16));
    d.final(); // throws unless the tag checks out: nothing below runs on unauthenticated bytes
    return this._plain(pt, frame.length);
  }

  _plain(pt, frameLen) {
    if (pt[0] === SHAPED || pt[0] === CHAFF) {
      if (!this.node.caps.includes('shape1')) throw new Error('unexpected shaped frame');
      if (pt[0] === CHAFF) {
        this.coverIn += frameLen + 4;
        this.rate.n++;
        return undefined;
      }
      if (pt.length < 5) throw new Error('short shaped frame');
      const n = pt.readUInt32BE(1);
      if (5 + n > pt.length || n === 0) throw new Error('bad shaped frame');
      this.coverIn += pt.length - 5 - n;
      pt = pt.subarray(5, 5 + n);
    }
    const frame = { length: frameLen };
    if (pt[0] === BIN_VPN) {
      // binary channel (VPN packets): no JSON
      if (++this.rate.bin > BINARY_RATE_MAX) throw new Error('binary rate limit');
      this.tunnelIn += frame.length + 4;
      return this.node.emit('binary', this, pt.subarray(1));
    }
    if (pt[0] === BIN_TXS) {
      // a batch of transactions, binary encoded: from relaying nodes, or from wallets when this
      // node takes them (txin2)
      if (!this.caps.has('txrelay2') && !this.node.caps.includes('txin2')) throw new Error('unexpected binary frame');
      this.rate.n++;
      return this.node.emit('txbatch', this, pt.subarray(1));
    }
    if (pt[0] === BIN_BLOCK) {
      // part of a catch-up block we asked for (the engine checks that)
      if (!this.node.caps.includes('blocks2')) throw new Error('unexpected binary frame');
      this.rate.n++;
      return this.node.emit('blockpart', this, pt.subarray(1));
    }
    if (pt[0] === BIN_CELL) {
      // a cell of the private route: only nodes that said they pass cells on are sent any
      if (!this.node.caps.includes('mix1')) throw new Error('unexpected binary frame');
      this.rate.n++;
      this.cellIn += frame.length + 4;
      return this.node.emit('cell', this, pt.subarray(1));
    }
    this.rate.n++;
    const msg = JSON.parse(pt.toString());
    if (!msg || typeof msg.t !== 'string') throw new Error('bad message');
    this.node._onMessage(this, msg, pt);
  }

  _onHello(h) {
    const node = this.node;
    if (!this.myHello) throw new Error('hello before this side was ready'); // (nothing is answered before _begin)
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
    if (
      h.wallet &&
      h.walletPub &&
      h.walletSig &&
      C.addressFromPub(C.fromHex(h.walletPub)) === h.wallet &&
      C.provider().dsa.verify(C.fromHex(h.walletPub), C.hash('umbra-node-wallet:' + h.nodeId), C.fromHex(h.walletSig))
    ) {
      this.wallet = h.wallet;
    }
    const { cipherText, sharedSecret } = C.provider().kem.encapsulate(C.fromHex(h.kemPub));
    this.ssOut = sharedSecret;
    this.transcript = C.hash(canonical(this.initiator ? { i: this.myHello, r: h } : { i: h, r: this.myHello }));
    const role = this.initiator ? 'I' : 'R';
    const ctHex = C.toHex(cipherText);
    const sig = C.provider().dsa.sign(
      node.identity.secretKey,
      C.hash(C.toHex(this.transcript) + ':' + role + ':' + ctHex),
    );
    this._writeRaw(Buffer.from(JSON.stringify({ ct: ctHex, sig: C.toHex(sig) })));
  }

  _onKex(k) {
    const role = this.initiator ? 'R' : 'I';
    const ok = C.provider().dsa.verify(
      C.fromHex(this.peerHello.dsaPub),
      C.hash(C.toHex(this.transcript) + ':' + role + ':' + k.ct),
      C.fromHex(k.sig),
    );
    if (!ok) throw new Error('handshake signature invalid');
    const ssIn = C.provider().kem.decapsulate(C.fromHex(k.ct), this.eph.secretKey);
    const ssIR = this.initiator ? this.ssOut : ssIn;
    const ssRI = this.initiator ? ssIn : this.ssOut;
    const okm = C.provider().hkdf(new Uint8Array([...ssIR, ...ssRI]), this.transcript, 'umbra-p2p-v1', 64);
    const kIR = Buffer.from(okm.slice(0, 32)),
      kRI = Buffer.from(okm.slice(32, 64));
    this.sendKey = this.initiator ? kIR : kRI;
    this.recvKey = this.initiator ? kRI : kIR;
    this.eph = null;
    this.ssOut = null; // forget ephemeral secrets
    clearTimeout(this.timer);
    this.ready = true;
    this.node._onReady(this);
  }

  /** Encrypt and send one frame: an optional kind byte, then the plaintext (in one or more pieces). */
  _sendEncrypted(kind, ...pts) {
    if (!this.ready || this.closed) return 0;
    let n = kind === null ? 0 : 1;
    for (const pt of pts) n += pt.length;
    const iv = this.sendIv; // (the cipher copies it: one buffer per link, not one per frame)
    iv.writeBigUInt64BE(this.sendCtr++, 4);
    const c = nodeCrypto.createCipheriv('aes-256-gcm', this.sendKey, iv);
    const parts = [];
    let pad = 0;
    if (this.shaped) {
      // [0xFE][u32 n][frame][padding] up to the size class
      const head = Buffer.allocUnsafe(5);
      head[0] = SHAPED;
      head.writeUInt32BE(n, 1);
      parts.push(c.update(head));
      pad = padTo(5 + n) - 5 - n;
      this.lastReal = Date.now();
    }
    if (kind !== null) parts.push(c.update(KIND_BYTE[kind]));
    for (const pt of pts) parts.push(c.update(pt));
    if (pad) {
      parts.push(c.update(zeros(pad)));
      this.coverOut += pad;
    }
    const fin = c.final();
    if (fin.length) parts.push(fin);
    parts.push(c.getAuthTag());
    this._writeFrame(parts);
    return n + 16;
  }

  /** Start link shaping, if this is a disguised link and the peer understands it. */
  _startShaping() {
    const disguised =
      (this.dialAddr && isWsUrl(this.dialAddr)) ||
      (this.socket && this.socket.constructor && this.socket.constructor.name === 'WsSocket');
    this.shaped = !!(disguised && this.node.caps.includes('shape1') && this.caps.has('shape1'));
    if (this.shaped) {
      if (this.socket.setPing) this.socket.setPing(0); // the chaff keeps proxies from idling the link out
      this._chaffLater();
    }
  }

  _chaffLater() {
    if (this.closed || !this.shaped) return;
    const mean = this.node.chaffMs;
    const gap = Math.min(mean * 5, -Math.log(1 - random()) * mean); // exponential: no rhythm to spot
    this.chaffTimer = setTimeout(() => {
      // (quiet: over 85% of the day's bandwidth limit, network/bandwidth.js)
      if (!this.node.quiet && Date.now() - this.lastReal >= mean)
        this._sendChaff(CHAFF_SIZES[(random() * CHAFF_SIZES.length) | 0]);
      this._chaffLater();
    }, gap);
    this.chaffTimer.unref?.();
  }

  _sendChaff(size) {
    if (!this.ready || this.closed) return;
    const iv = this.sendIv;
    iv.writeBigUInt64BE(this.sendCtr++, 4);
    const c = nodeCrypto.createCipheriv('aes-256-gcm', this.sendKey, iv);
    const parts = [c.update(KIND_BYTE[CHAFF]), c.update(zeros(size - 1))];
    const fin = c.final();
    if (fin.length) parts.push(fin);
    parts.push(c.getAuthTag());
    this.coverOut += size + 20;
    this._writeFrame(parts);
  }

  /** Send a binary-encoded transaction batch (only to peers with the txrelay2 ability). */
  sendTxBatch(buf) {
    this._sendEncrypted(BIN_TXS, buf);
  }

  /** One part of a catch-up block (only to peers with the blocks2 ability). */
  sendBlockPart(head, data) {
    this._sendEncrypted(BIN_BLOCK, head, data);
  }

  /** A cell of the private route (only to peers with the mix1 ability). */
  sendCell(buf) {
    const out = this.bytesOut;
    const pad = this.coverOut;
    this._sendEncrypted(BIN_CELL, buf);
    // (all it took on the wire, a shaped link's padding included: none of it is reported)
    this.cellOut += this.bytesOut - out;
    this.coverOut = pad;
  }

  /** Raw bytes on the encrypted link (used for VPN packets). */
  sendBinary(buf) {
    const n = this._sendEncrypted(BIN_VPN, buf);
    this.tunnelOut += n + 4;
  }

  send(t, d) {
    this._sendEncrypted(null, Buffer.from(JSON.stringify({ t, d })));
  }

  /** Bytes queued to this peer and not yet sent. */
  get queued() {
    return (this.socket && this.socket.writableLength) || 0;
  }

  /**
   * May this peer be sent a reply that costs this node work or bandwidth (blocks, headers,
   * proofs, sites, a block's details)? Not while more than 16 MB already wait to go out to
   * it, and no more than 50 a second (a burst of 100): a peer could otherwise ask for 6,000
   * a second, each of which can be megabytes, and fill this node's memory and processor.
   */
  heavyOk() {
    if (this.queued > 16 * 1024 * 1024) return false;
    const now = Date.now();
    const b = this._heavy || (this._heavy = { t: now, n: 100 });
    b.n = Math.min(100, b.n + ((now - b.t) * 50) / 1000);
    b.t = now;
    if (b.n < 1) return false;
    b.n -= 1;
    return true;
  }

  /** An already-serialized message (gossip is serialized once, not once per peer). */
  sendPlain(pt) {
    this._sendEncrypted(null, pt);
  }

  close(reason) {
    if (this.closed) return;
    this.closed = true;
    clearTimeout(this.chaffTimer);
    if (this.big) {
      this.node.inflight -= this.big;
      this.big = 0;
    }
    this.chunks = [];
    this.have = 0;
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
  /**
   * relay : pass other nodes' gossip on (light wallets don't: they are leaves)
   */
  constructor({
    chainId,
    genesisHash,
    identity,
    wallet = null,
    port = 7447,
    host = '0.0.0.0',
    seeds = [],
    maxPeers = 24,
    openInbound = false,
    getHeight = () => 0,
    listen = true,
    ws = null,
    publicUrl = null,
    region = null,
    caps = DEFAULT_CAPS,
    relay = true,
    chaffMs = 400,
  }) {
    super();
    Object.assign(this, {
      chainId,
      genesisHash,
      identity,
      wallet,
      port,
      host,
      seeds,
      maxPeers,
      openInbound: !!openInbound,
      getHeight,
      listenEnabled: listen,
      ws,
      publicUrl: isWsUrl(publicUrl) ? publicUrl : null,
      region: typeof region === 'string' && REGION_RE.test(region) ? region : null,
    });
    this.id = identity.address;
    this.peers = new Map(); // nodeId -> Peer
    this.noFlood = new Set(); // gossip kinds relayed by announcement instead (set by the engine)
    // What light wallets get of each gossip kind: null = nothing, a function = a slimmer
    // copy (e.g. block headers without their transaction lists). Set by the engine.
    this.lightViews = new Map();
    this.relayFilter = null; // (kind, body) -> false to not pass a message on, or (peer) -> bool to pass it to some peers only (set by the engine)
    this.relayEnabled = relay;
    this.chaffMs = chaffMs; // mean gap between chaff frames on disguised links (lower = more cover)
    this.netIn = 0; // bytes on all links since the start (network/bandwidth.js)
    this.netOut = 0;
    this.quiet = false; // no chaff for now (near the day's bandwidth limit)
    this.inflight = 0; // bytes of large frames half-received from all peers
    this.caps = caps.filter((x) => CAPS.includes(x));
    this.closedIn = 0;
    this.closedOut = 0; // bytes on links that have since closed
    this.pending = new Set();
    this.gate = null; // see dial()
    this.gating = new Set();
    this.allow = null; // see Peer._begin()
    this.extra = null; // (peer) -> true: this link may be one of EXTRA_LINKS beyond maxPeers
    this.book = new Set(seeds); // "host:port"
    this.seen = new Map();
    this.timer = null;
  }

  _hello(kemPub, nonce) {
    const h = {
      v: PROTOCOL,
      chainId: this.chainId,
      genesis: this.genesisHash,
      nodeId: this.id,
      dsaPub: C.toHex(this.identity.publicKey),
      kemPub: C.toHex(kemPub),
      nonce,
      port: this.listenEnabled ? this.port : 0,
      height: this.getHeight(),
      agent: 'umbra/0.4',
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
        const local = isLoopback(s.remoteAddress);
        if (
          !local &&
          (this.openInbound
            ? this.pending.size >= MAX_HANDSHAKES
            : this.peers.size + this.pending.size >= this.maxPeers * 2)
        )
          return s.destroy();
        const p = new Peer(this, s, false);
        p.local = local;
        this._track(p);
      });
      await new Promise((res, rej) => {
        this.server.once('error', rej);
        this.server.listen(this.port, this.host, res);
      });
      this.port = this.server.address().port;
    }
    if (this.ws) {
      this.wsServer = createWsServer({
        ...this.ws,
        onSocket: (sock) => {
          // (these all come through Apache, from 127.0.0.1: none counts as local)
          if (
            this.openInbound
              ? this.pending.size >= MAX_HANDSHAKES
              : this.peers.size + this.pending.size >= this.maxPeers * 2
          )
            return sock.destroy();
          this._track(new Peer(this, sock, false));
        },
      });
      await new Promise((res, rej) => {
        this.wsServer.once('error', rej);
        this.wsServer.once('listening', res);
      });
    }
    this.timer = setInterval(() => this._maintain(), 5000);
    this._maintain();
  }

  stop() {
    clearInterval(this.timer);
    this.timer = null;
    if (this.server) this.server.close();
    if (this.wsServer) this.wsServer.close();
    for (const p of [...this.peers.values(), ...this.pending]) p.close('shutdown');
  }

  _track(p) {
    this.pending.add(p);
  }

  /**
   * Open a link to addr ("host:port" or a ws(s):// entrance). With a gate set (node.gate =
   * async (addr) => false | true | "the IPv4 address to use"), the link is only opened once
   * the gate has said yes, and to exactly the address it named: the engines use it to route
   * an address around the VPN before anything is sent to it.
   */
  dial(addr) {
    if (!this.gate) return this._dial(addr);
    if (this.gating.has(addr) || this._linked(addr)) return;
    this.gating.add(addr);
    Promise.resolve()
      .then(() => this.gate(addr))
      .catch(() => false)
      .then((ok) => {
        this.gating.delete(addr);
        if (ok && this.timer) this._dial(addr, typeof ok === 'string' ? ok : null);
      });
  }
  _linked(addr) {
    for (const p of [...this.peers.values(), ...this.pending]) if (p.dialAddr === addr) return true;
    return false;
  }
  _dial(addr, ip = null) {
    if (this._linked(addr)) return;
    const lookup = ip ? dnsCache.fixed(ip) : dnsCache.lookup;
    let peer;
    if (isWsUrl(addr)) peer = new Peer(this, connectWs(addr, lookup), true, addr);
    else {
      const [host, portStr] = addr.split(/:(?=\d+$)/);
      const port = +portStr;
      if (!host || !port) return;
      const s = net.connect({ host, port, lookup });
      s.once('error', () => {});
      peer = new Peer(this, s, true, addr);
    }
    peer.dialIp = ip; // the address the gate named, known before the link is connected (vpn/outside.js)
    this._track(peer);
  }

  _maintain() {
    if (this.peers.size >= this.maxPeers) return;
    const live = [...this.peers.values(), ...this.pending];
    const connected = new Set(
      live.flatMap((p) => [p.dialAddr, p.url, p.listenPort && `${p.remoteHost}:${p.listenPort}`]).filter(Boolean),
    );
    const candidates = [...this.book].filter(
      (a) => !connected.has(a) && a !== `127.0.0.1:${this.port}` && a !== this.publicUrl,
    );
    // (a few at random, each as likely as the next: no sorting of the whole address book)
    for (const a of sample(candidates, Math.max(1, this.maxPeers - this.peers.size))) this.dial(a);
    if (this.peers.size) this.sendRandom('getpeers', {});
  }

  _onReady(p) {
    this.pending.delete(p);
    const have = this.peers.get(p.id);
    if (have) {
      // Two nodes that dial each other at the same moment get two links. Were each to keep
      // the one that came up first on its own side, the two could each close a link (not the
      // same one), dial again in step, and never stay linked. So of two links that came up
      // within seconds of each other, both keep the one the node with the lower ID opened.
      // A link that has been up for longer is not given up for a new one.
      const byLower = (x) => (x.initiator ? this.id < x.id : x.id < this.id);
      if (byLower(have) || !byLower(p) || Date.now() - (have.readyAt || 0) > TWIN_LINK_MS) return p.close('duplicate');
      have.close('duplicate'); // (the other node closes the same one)
    }
    p.readyAt = Date.now();
    if (
      this.peers.size >= this.maxPeers &&
      !(!p.initiator && (p.local || this.openInbound)) &&
      !(this.extra && this.peers.size < this.maxPeers + EXTRA_LINKS && this.extra(p))
    )
      return p.close('full');
    this.peers.set(p.id, p);
    p._startShaping();
    if (p.url) this.book.add(p.url);
    else if (p.listenPort) this.book.add(`${p.remoteHost}:${p.listenPort}`);
    this.emit('peer', p);
  }

  _onClose(p, reason) {
    this.pending.delete(p);
    if (p.id && this.peers.get(p.id) === p) {
      this.peers.delete(p.id);
      this.closedIn += p.bytesIn;
      this.closedOut += p.bytesOut;
      this.emit('peer-gone', p, reason);
    }
  }

  _onMessage(p, msg, pt) {
    if (msg.t === 'getpeers') {
      const list = [...this.peers.values()]
        .filter((x) => x !== p && (x.url || x.listenPort))
        .map((x) => x.url || `${x.remoteHost}:${x.listenPort}`)
        .slice(0, 30);
      return p.send('peers', list);
    }
    if (msg.t === 'peers') {
      if (Array.isArray(msg.d))
        for (const a of msg.d.slice(0, 30))
          if (typeof a === 'string' && (isWsUrl(a) || /^[\w.\-:[\]]+:\d+$/.test(a)) && this.book.size < 2000)
            this.book.add(a);
      return;
    }
    if (msg.t === 'gossip') {
      const d = msg.d && typeof msg.d === 'object' ? msg.d : {};
      if (this._seen(gidOf(pt || Buffer.from(JSON.stringify(msg))))) return;
      const rf = this.relayFilter ? this.relayFilter(d.kind, d.body) : true;
      if (this.relayEnabled && rf !== false) {
        // the same bytes go on to the other peers: serialized once, deduplicated the same way everywhere
        const flood = this.noFlood.has(d.kind) ? floodsTo : null;
        const some = typeof rf === 'function' ? rf : null;
        this._relayPlain(
          pt || Buffer.from(JSON.stringify({ t: 'gossip', d })),
          d,
          p,
          flood && some ? (x) => flood(x) && some(x) : flood || some,
        );
      }
      return this.emit('gossip', d.kind, d.body, p);
    }
    this.emit('direct', msg.t, msg.d, p);
  }

  _seen(id) {
    if (this.seen.has(id)) return true;
    this.seen.set(id, 1);
    if (this.seen.size > SEEN_MAX) this.seen.delete(this.seen.keys().next().value); // oldest first, O(1)
    return false;
  }

  /**
   * Pass a serialized gossip message to peers. Light wallets get the slimmer view of it
   * (or nothing) as the engine defined; that copy is made once, not per wallet.
   */
  _relayPlain(pt, d, except, only = null) {
    let lightPt; // undefined = not made yet, null = light wallets get nothing
    for (const p of this.peers.values()) {
      if (p === except || (only && !only(p))) continue;
      if (p.caps && p.caps.has('light') && this.lightViews.has(d.kind)) {
        if (lightPt === undefined) {
          const view = this.lightViews.get(d.kind);
          lightPt = view ? Buffer.from(JSON.stringify({ t: 'gossip', d: { kind: d.kind, body: view(d.body) } })) : null;
        }
        if (lightPt) p.sendPlain(lightPt);
        continue;
      }
      p.sendPlain(pt);
    }
  }

  /**
   * Flood a message to the whole network (deduplicated by its exact bytes). only(peer): an
   * extra filter for who gets it from this node.
   */
  gossip(kind, body, only = null) {
    const d = { kind, body };
    const pt = Buffer.from(JSON.stringify({ t: 'gossip', d }));
    this._seen(gidOf(pt));
    const flood = this.noFlood.has(kind) ? floodsTo : null;
    this._relayPlain(pt, d, null, only && flood ? (p) => flood(p) && only(p) : only || flood);
  }

  sendTo(id, t, d) {
    const p = this.peers.get(id);
    if (p) p.send(t, d);
    return !!p;
  }
  sendRandom(t, d) {
    const list = [...this.peers.values()];
    if (list.length) list[(random() * list.length) | 0].send(t, d);
  }
  /** Bytes received and sent on all peer links since start. */
  byteTotals() {
    let i = this.closedIn;
    let o = this.closedOut;
    for (const p of this.peers.values()) {
      i += p.bytesIn;
      o += p.bytesOut;
    }
    return { bytesIn: i, bytesOut: o };
  }

  /** Cover bytes (padding and chaff) sent and received on all live links since they opened. */
  coverTotals() {
    let i = 0;
    let o = 0;
    for (const p of this.peers.values()) {
      i += p.coverIn;
      o += p.coverOut;
    }
    return { coverIn: i, coverOut: o };
  }

  peerList() {
    return [...this.peers.values()].map((p) => ({
      id: p.id,
      host: p.remoteHost,
      port: p.listenPort,
      url: p.url,
      height: p.height,
      wallet: p.wallet,
      region: p.region,
      bytesIn: p.bytesIn,
      bytesOut: p.bytesOut,
      inbound: !p.initiator,
      disguised: !!(p.dialAddr && isWsUrl(p.dialAddr)) || p.socket.constructor.name === 'WsSocket',
      shaped: p.shaped,
      coverOut: p.coverOut,
    }));
  }
}

module.exports = { CAPS, DEFAULT_CAPS, P2PNode, PROTOCOL, Peer }; // Peer: for tools/fuzz.js
