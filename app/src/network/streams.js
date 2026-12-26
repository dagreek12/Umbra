'use strict';
/**
 * A route of its own for one browser profile or one program (1.14.0): connections through two
 * webhosts, apart from the VPN's tunnel and from each other's.
 *
 * It is a two-hop tunnel as the VPN opens it (net-mesh.js, "Two hops"): the first webhost knows
 * this computer and nothing of what is inside, the second one what is asked for and not by whom.
 * What differs is the inside. No WireGuard and no network interface: the wallet asks the second
 * webhost for connections by name and port, and that webhost opens them. So it needs no
 * administrator, works beside the VPN or without it, and every route can end at another webhost.
 *
 *   Pipe      packets both ways between the wallet and the second webhost. Outside they are
 *             WireGuard's in size and form, as the first webhost and the line see them. Inside:
 *             AES-256-GCM with a key for each way out of the tunnel's own ML-KEM exchange, a
 *             counter as the nonce, never used twice (a packet that is sent again is sealed anew
 *             with the next number), and older numbers are refused. The tunnel may drop packets
 *             (a full link, --rate-limit): what is missing is sent again
 *   Mux       many connections in one pipe. Each has 256 KB under way at most each way, so that
 *             one that nobody reads does not hold up the others
 *   Exit      the second webhost's side: whom it connects to. Never itself, its own networks,
 *             or a mail server's port 25
 *
 * The second webhost looks the names up and sees them, as the VPN's webhost sees the addresses.
 */
const net = require('net');
const os = require('os');
const dns = require('dns');
const nodeCrypto = require('crypto');
const { Duplex } = require('stream');

const CAP = 'stream1';
const FULL = 1452;
const HEAD = 16;
const TAG = 16;
const INNER = FULL - HEAD - TAG; // of a packet's inside
const FIX = 11; // kind u8, ack u32, seq u32, length u16
const ROOM = INNER - FIX;
const WINDOW = 768; // packets under way
const ACK_MS = 15;
const RESEND_MS = 800;
const GAP_MS = 60;
const LOW = 256 * 1024; // the queue has room again
const TRIES = 25; // without an answer: some 30 seconds
const KIND = { DATA: 1, ACK: 2, NACK: 3 };

/** One way's worth of keys: { send, recv }. */
class Pipe {
  /**
   * send(packet): into the tunnel; room(): whether it can take one now; onData(bytes): what the
   * other side wrote, in order; onDead(): it does not answer any more
   */
  constructor({ sendKey, recvKey, send, room = () => true, onData, onDead = () => {}, onDrain = () => {} }) {
    Object.assign(this, { sendKey, recvKey, send, room, onData, onDead, onDrain });
    this.to = nodeCrypto.randomBytes(4);
    this.ctr = 0n;
    this.seen = -1n;
    this.next = 1; // the number of the next part to send
    this.sent = new Map(); // number -> part, not acknowledged yet
    this.queue = [];
    this.queued = 0;
    this.full = false;
    this.want = 1; // the number that is expected
    this.ahead = new Map(); // parts after a gap
    this.fresh = 0; // parts that came and are not acknowledged yet
    this.tries = 0;
    this.gapTimer = null;
    this.closed = false;
    this.ackTimer = this.sendTimer = this.lossTimer = null;
  }
  /** WireGuard's own beginning, with nothing in it. */
  hello(size, type) {
    const b = nodeCrypto.randomBytes(size);
    b.writeUInt32LE(type, 0);
    this.send(b);
  }
  close() {
    this.closed = true;
    for (const t of [this.ackTimer, this.sendTimer, this.lossTimer, this.gapTimer]) clearTimeout(t);
    this.sent.clear();
    this.queue = [];
    this.sendKey.fill(0);
    this.recvKey.fill(0);
  }
  _packet(kind, seq, part) {
    const len = part ? part.length : 0;
    const inner = Buffer.alloc(Math.min(INNER, Math.ceil((FIX + len) / 16) * 16));
    inner[0] = kind;
    inner.writeUInt32BE(this.want - 1, 1);
    inner.writeUInt32BE(seq, 5);
    inner.writeUInt16BE(len, 9);
    if (part) part.copy(inner, FIX);
    const head = Buffer.alloc(HEAD);
    head.writeUInt32LE(4, 0);
    this.to.copy(head, 4);
    head.writeBigUInt64LE(this.ctr, 8);
    const iv = Buffer.alloc(12);
    iv.writeBigUInt64LE(this.ctr++, 4);
    const c = nodeCrypto.createCipheriv('aes-256-gcm', this.sendKey, iv);
    c.setAAD(head);
    const ct = Buffer.concat([c.update(inner), c.final()]);
    this.fresh = 0;
    clearTimeout(this.ackTimer);
    this.ackTimer = null;
    this.send(Buffer.concat([head, ct, c.getAuthTag()]));
  }
  write(buf) {
    if (this.closed) return;
    for (let i = 0; i < buf.length; i += ROOM) this.queue.push(buf.subarray(i, i + ROOM));
    this.queued += buf.length;
    if (this.queued >= LOW) this.full = true;
    this._pump();
  }
  _pump() {
    if (this.closed) return;
    while (this.queue.length && this.sent.size < WINDOW && this.room()) {
      const part = this.queue.shift();
      this.queued -= part.length;
      const seq = this.next++;
      this.sent.set(seq, part);
      this._packet(KIND.DATA, seq, part);
    }
    if (this.queue.length && this.sent.size < WINDOW && !this.sendTimer)
      this.sendTimer = setTimeout(() => {
        this.sendTimer = null;
        this._pump();
      }, 5);
    if (this.sent.size && !this.lossTimer) this._watch();
    if (this.full && this.queued < LOW) {
      this.full = false;
      this.onDrain();
    }
  }
  _watch() {
    clearTimeout(this.lossTimer);
    this.lossTimer = setTimeout(
      () => {
        this.lossTimer = null;
        if (this.closed || !this.sent.size) return;
        if (++this.tries > TRIES) return this.onDead();
        this._again();
        this._watch();
      },
      RESEND_MS * (this.tries > 3 ? 2 : 1),
    );
    this.lossTimer.unref?.();
  }
  /** Send again what is not acknowledged, from the first on: some of it, the rest when that has come through. */
  _again() {
    let n = 0;
    for (const [seq, part] of this.sent) {
      if (++n > 64 || !this.room()) break;
      this._packet(KIND.DATA, seq, part);
    }
  }
  _missing() {
    this.gapTimer = null;
    if (this.closed || !this.ahead.size) return;
    this.gapTimer = setTimeout(() => this._missing(), GAP_MS); // (asked again until it is there)
    this.gapTimer.unref?.();
    const top = Math.max(...this.ahead.keys());
    const list = [];
    for (let k = this.want; k < top && list.length < 300; k++) if (!this.ahead.has(k)) list.push(k);
    const b = Buffer.alloc(4 * list.length);
    list.forEach((k, n) => b.writeUInt32BE(k, 4 * n));
    this._packet(KIND.NACK, 0, b);
  }
  got(pkt) {
    if (this.closed || pkt.length < HEAD + FIX + TAG || pkt.readUInt32LE(0) !== 4) return;
    const ctr = pkt.readBigUInt64LE(8);
    if (ctr <= this.seen) return;
    let inner;
    try {
      const iv = Buffer.alloc(12);
      iv.writeBigUInt64LE(ctr, 4);
      const d = nodeCrypto.createDecipheriv('aes-256-gcm', this.recvKey, iv, { authTagLength: TAG });
      d.setAAD(pkt.subarray(0, HEAD));
      d.setAuthTag(pkt.subarray(pkt.length - TAG));
      inner = Buffer.concat([d.update(pkt.subarray(HEAD, pkt.length - TAG)), d.final()]);
    } catch (_) {
      return; // not from the other side
    }
    this.seen = ctr;
    const kind = inner[0];
    const ack = inner.readUInt32BE(1);
    const seq = inner.readUInt32BE(5);
    const len = inner.readUInt16BE(9);
    if (len > inner.length - FIX) return;
    let moved = false;
    for (const k of this.sent.keys()) {
      if (k > ack) break;
      this.sent.delete(k);
      moved = true;
    }
    if (moved) {
      this.tries = 0;
      clearTimeout(this.lossTimer);
      this.lossTimer = null;
      if (this.sent.size) this._watch();
    }
    if (kind === KIND.NACK)
      for (let i = 0; i + 4 <= len; i += 4) {
        const part = this.sent.get(inner.readUInt32BE(FIX + i));
        if (part && this.room()) this._packet(KIND.DATA, inner.readUInt32BE(FIX + i), part);
      }
    if (kind === KIND.DATA) {
      if (seq > this.want + 4 * WINDOW) return;
      if (seq >= this.want) this.ahead.set(seq, inner.subarray(FIX, FIX + len));
      this.fresh++;
      for (let part; (part = this.ahead.get(this.want)); ) {
        this.ahead.delete(this.want++);
        this.onData(part);
        if (this.closed) return;
      }
      // (packets keep their order in the tunnel: a gap is a loss, and what is missing is asked for)
      if (this.ahead.size && !this.gapTimer) this._missing();
      else if (this.fresh >= 2) this._packet(KIND.ACK, 0);
      if (this.fresh && !this.ackTimer) {
        this.ackTimer = setTimeout(() => {
          this.ackTimer = null;
          if (!this.closed && this.fresh) this._packet(KIND.ACK, 0);
        }, ACK_MS);
        this.ackTimer.unref?.();
      }
    }
    this._pump();
  }
}

/* ---------------- many connections in one pipe ---------------- */
const OP = { OPEN: 1, OK: 2, NO: 3, DATA: 4, END: 5, RESET: 6, MORE: 7 };
const CREDIT = 256 * 1024;
const CONNS = 256;
const HELD_MAX = 8 << 20; // received and not read yet, all connections of a route together
const OPENS_PER_MIN = 600; // asked of one webhost through one route
const OPHEAD = 7; // op u8, id u32, length u16
const CHUNK = 16 * 1024;

class Conn extends Duplex {
  constructor(mux, id) {
    super({ allowHalfOpen: true });
    Object.assign(this, { mux, id, credit: CREDIT, taken: 0, opened: false, over: false });
    this.held = null; // a write that waits for credit
    this.on('error', () => {});
  }
  _read() {}
  /** What the reader has taken makes room for more. */
  _took(n) {
    this.taken += n;
    if (this.taken < CREDIT / 4 || this.over) return;
    const b = Buffer.alloc(4);
    b.writeUInt32BE(this.taken);
    this.taken = 0;
    this.mux._say(OP.MORE, this.id, b);
  }
  read(n) {
    const b = super.read(n);
    if (b) this._took(b.length);
    return b;
  }
  _write(chunk, _enc, cb) {
    this.held = { chunk, cb };
    this._push();
  }
  _push() {
    while (this.held && !this.over && this.credit > 0 && this.mux.room()) {
      const { chunk, cb } = this.held;
      const n = Math.min(chunk.length, this.credit, CHUNK);
      this.credit -= n;
      this.mux._say(OP.DATA, this.id, chunk.subarray(0, n));
      if (n < chunk.length) this.held.chunk = chunk.subarray(n);
      else {
        this.held = null;
        cb();
      }
    }
  }
  _final(cb) {
    if (!this.over) this.mux._say(OP.END, this.id);
    cb();
  }
  _destroy(err, cb) {
    // (both ways ended in order: the other side may still be reading, and needs no word)
    if (!this.over && !(this.writableFinished && this.readableEnded)) this.mux._say(OP.RESET, this.id);
    this.over = true;
    this.mux.conns.delete(this.id);
    this.held = null;
    cb(err);
  }
}

class Mux {
  /** write(bytes): into the pipe; onOpen(conn, host, port): the other side asks for a connection (the exit). */
  constructor({ write, onOpen = null, room = () => true }) {
    this.write = write;
    this.room = room;
    this.opens = [0, 0]; // [minute, how many]
    this.onOpen = onOpen;
    this.conns = new Map();
    this.last = 0;
    this.buf = Buffer.alloc(0);
    this.dead = false;
  }
  _say(op, id, data = Buffer.alloc(0)) {
    if (this.dead) return;
    const h = Buffer.alloc(OPHEAD);
    h[0] = op;
    h.writeUInt32BE(id, 1);
    h.writeUInt16BE(data.length, 5);
    this.write(Buffer.concat([h, data]));
  }
  /** There is room in the pipe again. */
  drained() {
    for (const c of [...this.conns.values()]) c._push();
  }
  _held() {
    let n = 0;
    for (const c of this.conns.values()) n += c.readableLength;
    return n;
  }
  /** The wallet: a connection to host:port. Resolves when it is open. */
  connect(host, port) {
    return new Promise((resolve, reject) => {
      if (this.dead || this.conns.size >= CONNS) {
        reject(new Error('this route is full'));
        return;
      }
      const c = new Conn(this, ++this.last);
      this.conns.set(c.id, c);
      c.answer = (e) => {
        c.answer = null;
        if (e) {
          c.over = true;
          c.destroy();
          reject(e);
        } else {
          c.opened = true;
          resolve(c);
        }
      };
      const b = Buffer.alloc(2 + host.length);
      b.writeUInt16BE(port);
      b.write(host, 2, 'latin1');
      this._say(OP.OPEN, c.id, b);
    });
  }
  got(d) {
    this.buf = this.buf.length ? Buffer.concat([this.buf, d]) : d;
    while (!this.dead && this.buf.length >= OPHEAD) {
      const len = this.buf.readUInt16BE(5);
      if (this.buf.length < OPHEAD + len) return;
      const op = this.buf[0];
      const id = this.buf.readUInt32BE(1);
      const data = Buffer.from(this.buf.subarray(OPHEAD, OPHEAD + len));
      this.buf = this.buf.subarray(OPHEAD + len);
      this._op(op, id, data);
    }
  }
  _op(op, id, data) {
    if (op === OP.OPEN) {
      if (!this.onOpen || this.conns.has(id) || id <= this.last || data.length < 3 || data.length > 255) return;
      this.last = id;
      const minute = Math.floor(Date.now() / 60_000);
      if (this.opens[0] !== minute) this.opens = [minute, 0];
      if (this.conns.size >= CONNS || ++this.opens[1] > OPENS_PER_MIN)
        return void this._say(OP.NO, id, Buffer.from([1]));
      const c = new Conn(this, id);
      this.conns.set(id, c);
      return void this.onOpen(c, data.toString('latin1', 2), data.readUInt16BE(0));
    }
    const c = this.conns.get(id);
    if (!c) return;
    if (op === OP.OK) c.answer?.(null);
    else if (op === OP.NO) c.answer?.(Object.assign(new Error('refused'), { reply: data[0] || 1 }));
    else if (op === OP.DATA) {
      // (more than it was given room for: not a wallet or webhost that keeps to this)
      if (c.readableLength + data.length > 2 * CREDIT || this._held() > HELD_MAX) return void c.destroy();
      // (a reader that is waiting gets it at once, without read())
      const before = c.readableLength;
      c.push(data);
      const gone = before + data.length - c.readableLength;
      if (gone > 0) c._took(gone);
    } else if (op === OP.END) c.push(null);
    else if (op === OP.RESET) {
      c.over = true;
      if (c.answer) c.answer(new Error('refused'));
      else c.destroy();
    } else if (op === OP.MORE && data.length === 4) {
      c.credit = Math.min(CREDIT, c.credit + data.readUInt32BE());
      c._push();
    }
  }
  close() {
    this.dead = true;
    for (const c of [...this.conns.values()]) {
      c.over = true;
      if (c.answer) c.answer(new Error('the route ended'));
      else c.destroy();
    }
    this.conns.clear();
  }
}

/* ---------------- the second webhost: whom it connects to ---------------- */
const NOT = new net.BlockList();
for (const [a, n] of [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 3],
])
  NOT.addSubnet(a, n, 'ipv4');
const PORTS_NOT = new Set([0, 25]);
const HOST = /^[A-Za-z0-9._-]{1,253}$/;
const CONNECT_MS = 20_000;
const OPEN_MAX = 8192;

/** Whether this address may be connected to for someone else. own: this server's addresses. */
const allowed = (
  ip,
  own = Object.values(os.networkInterfaces())
    .flat()
    .map((x) => x && x.address),
) => net.isIPv4(ip) && !NOT.check(ip, 'ipv4') && !own.includes(ip);

class Exit {
  /** @param {{ lookup?: (n: string) => Promise<string>, may?: (ip: string) => boolean, never?: () => string[] }} [o] */
  constructor({
    lookup = (n) =>
      new Promise((resolve, reject) => {
        dns.lookup(n, { family: 4 }, (e, ip) => (e ? reject(e) : resolve(ip)));
      }),
    may = (ip) => allowed(ip),
    never = () => [],
  } = {}) {
    Object.assign(this, { lookup, may, never });
    this.stats = { opened: 0, refused: 0 };
    this.now = 0; // open, for everyone together
  }
  async open(c, host, port) {
    const no = (code) => {
      this.stats.refused++;
      c.mux._say(OP.NO, c.id, Buffer.from([code]));
      c.over = true;
      c.destroy();
    };
    if (!HOST.test(host) || PORTS_NOT.has(port)) return no(2);
    if (this.now >= OPEN_MAX) return no(1);
    let ip = host;
    if (!net.isIPv4(host))
      try {
        ip = await this.lookup(host);
      } catch (_) {
        return no(4);
      }
    // (the address itself is looked at and connected to: a name could say another one the next time)
    if (c.over) return;
    if (!this.may(ip) || this.never().includes(ip)) return no(2);
    this.now++;
    const s = net.connect({ host: ip, port, family: 4, allowHalfOpen: true });
    s.setNoDelay(true);
    let open = false;
    const t = setTimeout(() => s.destroy(new Error('no answer')), CONNECT_MS);
    s.once('connect', () => {
      clearTimeout(t);
      if (c.over) return void s.destroy();
      open = true;
      this.stats.opened++;
      c.mux._say(OP.OK, c.id);
      s.pipe(c);
      c.pipe(s);
    });
    s.on('error', () => {
      clearTimeout(t);
      if (!open && !c.over) no(5);
    });
    // (an end is passed on by the pipes, after all that came before it; a break at once)
    s.once('close', () => this.now--);
    s.once('close', (broke) => broke && open && !c.over && c.destroy());
    c.once('close', () => (c.readableEnded ? s.end() : s.destroy()));
  }
}

module.exports = { Pipe, Mux, Exit, allowed, CAP, FULL };
