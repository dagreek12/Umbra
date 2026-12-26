'use strict';
/**
 * Private lookups: a light wallet asks for its balances without the node that answers
 * learning where the question comes from.
 *
 *   wallet ----> webhost A ----> webhost B
 *          sees the internet     opens the question and answers it,
 *          address, and only a   and sees that it came from A
 *          sealed box
 *
 * Until 1.12.0 a wallet asked the nodes it is linked to (light/lookups.js: each address at one
 * node, among others that are not its own). Such a node sees an internet address and a few
 * Umbra addresses, one of which belongs to it. Asked this way, no node sees both.
 *
 * This is the arrangement of Oblivious HTTP (RFC 9458), with the same steps: the question is
 * sealed to B's public key in one message (as HPKE does it, RFC 9180, with ML-KEM-768 for the
 * key exchange), and the answer is sealed with a key both have from that exchange and a
 * random value B adds, so that a question sent to B twice never gets two answers under one
 * key. B's key is the one it registered on the chain, which the wallet has checked.
 *
 *   question  u16 n | n key-exchange bytes, zeros to 1,088 | tag | 4,096 bytes, sealed
 *   answer    16 random bytes | tag | the packed answer, padded to a multiple of 4 KB, sealed
 *
 * Every question is the same size. An answer's size says how much was asked for, in steps.
 *
 * What it does not hide: A and B together know everything, so they are never at one host, but
 * two webhosts of one owner at two hosts look like two. B sees which addresses someone asks
 * about, with the decoys they always had. A sees that this wallet asks, and when. An answer is
 * proved like any other: B can refuse to answer, not lie.
 *
 * Since 1.13.0 the same two steps carry the names this computer looks up while its VPN is on
 * (vpn/dns.js): a question of the same size that holds one DNS question instead of Umbra
 * addresses, which B looks up and answers. B's key is its key of the last twelve hours where
 * the wallet knows it (network/fresh-keys.js), else the one on the chain.
 *
 * "privateLookups" in network.json: "prefer" (the default: straight at a node, as before, when
 * there is no pair of webhosts or they do not answer), "require" (never straight), "off".
 */
const zlib = require('zlib');
const nodeCrypto = require('crypto');
const C = require('../core/crypto');
const { hostOf } = require('../p2p/dns-cache');
const { sample } = require('../core/sample');

const CAP = 'ask1';
const CAP_DNS = 'dns1'; // answers names too, and passes on as many questions as a web page needs (1.13.0)
const MODES = Object.freeze(['off', 'prefer', 'require']);
const LABEL = 'umbra/ask/v1';
const KEM_ROOM = 1088;
const HEAD = 2 + KEM_ROOM;
const TAG = 16;
const ROOM = 4096;
const QUESTION = HEAD + TAG + ROOM;
const STEP = 4096;
const MAX_ANSWER = 512 * 1024; // packed
const MAX_PLAIN = 4 * 1024 * 1024;
const MAX_KEYS = 64;
// Frames share the kind that cells use (p2p/node.js, sendCell); the first byte says what follows.
// (1 and 2 are cells, network/route.js. A release that knows none of these takes no notice.)
const ASK = 3; // [3][4-byte number][20-byte address of B][question]: a wallet to A
const HOP = 4; // [4][4-byte number][question]: A to B
const ANSWER = 5; // [5][number][answer, or nothing: refused]: back, both ways
const TIMEOUT_MS = 8000;
const DIAL_MS = 6000;
const REST_MS = 10 * 60_000; // a webhost that answered wrongly, or three times not at all, is left alone this long
const SETTLE_MS = 8000;
const MISSES = 3;
const MAX_OPEN = 512; // questions a webhost has on their way for others
const BUCKETS = { ask: { size: 200, perSec: 15 }, hop: { size: 1000, perSec: 150 } };
const MAX_DNS = 2048; // bytes of a DNS question

const sha256 = (...p) => {
  const h = nodeCrypto.createHash('sha256');
  for (const x of p) h.update(x);
  return h.digest();
};
const aad = (part, chainId) => Buffer.from(`${LABEL}/${part}/${chainId}`);
function seal(key, iv, a, plain) {
  const c = nodeCrypto.createCipheriv('aes-256-gcm', key, iv);
  c.setAAD(a);
  const ct = Buffer.concat([c.update(plain), c.final()]);
  return Buffer.concat([c.getAuthTag(), ct]);
}
function unseal(key, iv, a, box) {
  const d = nodeCrypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: TAG });
  d.setAAD(a);
  d.setAuthTag(box.subarray(0, TAG));
  return Buffer.concat([d.update(box.subarray(TAG)), d.final()]);
}
function keysOf(secret, head, kemPub, chainId) {
  const okm = Buffer.from(C.provider().hkdf(secret, sha256(head, kemPub), `${LABEL}/${chainId}`, 32 + 12 + 32));
  return { key: okm.subarray(0, 32), iv: okm.subarray(32, 44), export: okm.subarray(44, 76) };
}
/** Key and nonce of the answer: from the exchange, the question it answers, and B's random value. */
function answerKeys(secret, question, salt, chainId) {
  const okm = Buffer.from(
    C.provider().hkdf(secret, sha256(sha256(question), salt), `${LABEL}/answer/${chainId}`, 32 + 12),
  );
  return { key: okm.subarray(0, 32), iv: okm.subarray(32, 44) };
}

/** Seal a DNS question: the same, and open() gives the DNS answer's bytes. */
function sealDns(kemPub, chainId, query) {
  if (!Buffer.isBuffer(query) || !query.length || query.length > MAX_DNS) throw new Error('not a DNS question');
  const q = sealText(kemPub, chainId, { v: 2, dns: query.toString('base64') });
  return {
    box: q.box,
    open: (answer) => {
      const a = q.open(answer);
      if (!a || typeof a.dns !== 'string') throw new Error('that name could not be looked up');
      return Buffer.from(a.dns, 'base64');
    },
  };
}
/** Seal a list of keys for the webhost with this public key: { box, open(answer) -> the answer's object }. */
function sealQuestion(kemPub, chainId, keys) {
  if (!Array.isArray(keys) || !keys.length || keys.length > MAX_KEYS) throw new Error('1 to 64 keys at a time');
  return sealText(kemPub, chainId, { v: 1, keys });
}
function sealText(kemPub, chainId, what) {
  const text = Buffer.from(JSON.stringify(what));
  if (text.length > ROOM - 4) throw new Error('this question does not fit');
  const e = C.provider().kem.encapsulate(kemPub);
  const ct = Buffer.from(e.cipherText);
  if (!ct.length || ct.length > KEM_ROOM) throw new Error('unexpected key-exchange size');
  const head = Buffer.alloc(HEAD);
  head.writeUInt16BE(ct.length, 0);
  ct.copy(head, 2);
  const k = keysOf(e.sharedSecret, head, kemPub, chainId);
  const plain = Buffer.alloc(ROOM);
  plain.writeUInt32BE(text.length, 0);
  text.copy(plain, 4);
  const box = Buffer.concat([head, seal(k.key, k.iv, aad('question', chainId), plain)]);
  const open = (answer) => {
    if (!Buffer.isBuffer(answer) || answer.length < 16 + TAG + STEP || (answer.length - 16 - TAG) % STEP)
      throw new Error('not an answer');
    const a = answerKeys(k.export, box, answer.subarray(0, 16), chainId);
    const p = unseal(a.key, a.iv, aad('answer', chainId), answer.subarray(16));
    const n = p.readUInt32BE(0);
    if (n < 1 || n > p.length - 4) throw new Error('not an answer');
    return JSON.parse(zlib.inflateRawSync(p.subarray(4, 4 + n), { maxOutputLength: MAX_PLAIN }).toString('utf8'));
  };
  return { box, open };
}

/** Open a question made for this key: { keys, or dns: a DNS question; answer(object) -> the sealed answer }. Throws unless it is whole. */
function openQuestion(box, { kemSecret, kemPub, chainId }) {
  if (!Buffer.isBuffer(box) || box.length !== QUESTION) throw new Error('not a question');
  const head = box.subarray(0, HEAD);
  const n = head.readUInt16BE(0);
  if (n < 1 || n > KEM_ROOM) throw new Error('not a question');
  for (let i = 2 + n; i < HEAD; i++) if (head[i] !== 0) throw new Error('not a question');
  const secret = C.provider().kem.decapsulate(new Uint8Array(head.subarray(2, 2 + n)), kemSecret);
  const k = keysOf(secret, head, kemPub, chainId);
  const plain = unseal(k.key, k.iv, aad('question', chainId), box.subarray(HEAD));
  const len = plain.readUInt32BE(0);
  if (len < 2 || len > ROOM - 4) throw new Error('not a question');
  const q = JSON.parse(plain.subarray(4, 4 + len).toString('utf8'));
  const dns = !!q && q.v === 2 && typeof q.dns === 'string' && q.dns.length <= 2 * MAX_DNS;
  if (!dns) {
    if (!q || q.v !== 1 || !Array.isArray(q.keys) || !q.keys.length || q.keys.length > MAX_KEYS)
      throw new Error('not a question');
    if (!q.keys.every((x) => typeof x === 'string' && x.length < 300)) throw new Error('not a question');
  }
  return {
    ...(dns ? { dns: Buffer.from(q.dns, 'base64') } : { keys: [...new Set(q.keys)] }),
    answer: (obj) => {
      const packed = zlib.deflateRawSync(Buffer.from(JSON.stringify(obj)));
      if (packed.length > MAX_ANSWER) throw new Error('this answer is too large');
      const p = Buffer.alloc(Math.ceil((packed.length + 4) / STEP) * STEP);
      p.writeUInt32BE(packed.length, 0);
      packed.copy(p, 4);
      const salt = nodeCrypto.randomBytes(16);
      const a = answerKeys(k.export, box, salt, chainId);
      return Buffer.concat([salt, seal(a.key, a.iv, aad('answer', chainId), p)]);
    },
  };
}

class Asker {
  /**
   * p2p, wallet, chainId; route: the private route (it knows which webhosts take part)
   * getWebhosts(): verified webhosts; answer(keys): what this node answers (full nodes)
   * lookup(DNS question): resolves to the DNS answer (webhosts that look names up)
   * fresh: the webhosts' short-lived keys (network/fresh-keys.js), if this node keeps them
   * sameHost: A and B may be at one host (test networks on one machine)
   */
  constructor({
    p2p,
    wallet,
    chainId,
    route,
    getWebhosts,
    answer = null,
    lookup = null,
    fresh = null,
    mode = 'prefer',
    sameHost = false,
  }) {
    Object.assign(this, { p2p, wallet, chainId, route, getWebhosts, answer, lookup, fresh, sameHost });
    this.mode = MODES.includes(mode) ? mode : 'prefer';
    this.startedAt = Date.now();
    this.open = new Map(); // number -> { peer, back, open, resolve, reject, timer }: this wallet's own questions
    this.passing = new Map(); // number -> { from, back, to, timer }: others' questions on their way through here
    this.waiting = []; // questions for a webhost whose link is still coming up
    this.next = nodeCrypto.randomInt(2 ** 31);
    this.buckets = new WeakMap();
    this.resting = new Map(); // webhost -> until when it is not asked
    this.missed = new Map(); // pair -> questions in a row that came to nothing
    this.entryMissed = new Map(); // the same for the webhost asked through, whichever it was for
    this.stats = { asked: 0, answered: 0, failed: 0, passed: 0, served: 0, refused: 0, names: 0 };
    this._onCell = (peer, buf) => this._take(peer, buf);
    this._onPeer = (p) => this._linked(p);
    this._onGone = (p) => this._gone(p);
    p2p.asks = true; // (links take answers from now on: p2p/node.js)
    p2p.on('cell', this._onCell);
    p2p.on('peer', this._onPeer);
    p2p.on('peer-wallet', this._onPeer);
    p2p.on('peer-gone', this._onGone);
  }
  stop() {
    this.p2p.off('cell', this._onCell);
    this.p2p.off('peer', this._onPeer);
    this.p2p.off('peer-wallet', this._onPeer);
    this.p2p.off('peer-gone', this._onGone);
    for (const o of this.open.values()) {
      clearTimeout(o.timer);
      o.reject(new Error('stopped'));
    }
    for (const x of this.passing.values()) clearTimeout(x.timer);
    this.open.clear();
    this.passing.clear();
    this.waiting = [];
  }
  setMode(mode) {
    if (!MODES.includes(mode)) throw new Error('private lookups are "prefer", "require" or "off"');
    this.mode = mode;
    return mode;
  }

  /* ---------------------------------------------------------------- asking */

  _rests(a, now = Date.now()) {
    const until = this.resting.get(a);
    if (until === undefined) return false;
    if (until > now) return true;
    this.resting.delete(a);
    return false;
  }
  /** Webhosts this wallet could ask through: those it is linked to. */
  _entries(cap = CAP) {
    const wh = this.getWebhosts();
    return [...this.p2p.peers.values()].filter(
      (p) => p.ready && p.caps && p.caps.has(cap) && p.wallet && wh.has(p.wallet) && !this._rests(p.wallet),
    );
  }
  /** Webhosts that could answer, each with an entry at another host: [{ id: its address }]. */
  pairs() {
    if (this.mode === 'off') return [];
    const wh = this.getWebhosts();
    const entries = this._entries().map((p) => [p.wallet, hostOf(wh.get(p.wallet).endpoint)]);
    return this.route
      .answering()
      .filter((a) => {
        const w = wh.get(a);
        if (!w || !w.kemPub || a === this.wallet.address || this._rests(a)) return false;
        const host = hostOf(w.endpoint);
        return entries.some(([e, h]) => e !== a && (this.sameHost || h !== host));
      })
      .map((id) => ({ id }));
  }
  /** Whether it may still turn out that there are pairs: a wallet that has just opened waits a little for that. */
  settling(known = false) {
    if (this.mode === 'off' || Date.now() - this.startedAt > SETTLE_MS) return false;
    // (which nodes are webhosts, and which of them take part, comes with the first answers;
    // known: the wallet has the first)
    if (known && !this.route.learning()) return false;
    const peers = [...this.p2p.peers.values()];
    return !peers.length || peers.some((p) => p.caps && p.caps.has(CAP));
  }

  /**
   * Ask webhost `to` about these keys, through a webhost this wallet is linked to. Resolves to
   * the answer, or rejects. entryFor(peers): which of the entries to use.
   */
  ask(to, keys, entryFor = (l) => sample(l, 1)[0]) {
    return this._ask(to, (pub) => sealQuestion(pub, this.chainId, sample(keys, keys.length)), entryFor);
  }

  /**
   * Look a name up through two webhosts, the second none of `not` (the ones that carry this
   * computer's traffic). Null when there are no two; else resolves to the DNS answer's bytes.
   */
  askDns(query, { not = [], timeoutMs = TIMEOUT_MS } = {}) {
    const wh = this.getWebhosts();
    const entries = this._entries(CAP_DNS).map((p) => [p.wallet, hostOf(wh.get(p.wallet).endpoint)]);
    const hosts = new Set(not.filter((a) => wh.has(a)).map((a) => hostOf(wh.get(a).endpoint)));
    const all = this.route.resolving().filter((a) => {
      const w = wh.get(a);
      if (!w || !w.kemPub || a === this.wallet.address || not.includes(a) || this._rests(a)) return false;
      const host = hostOf(w.endpoint);
      if (!this.sameHost && hosts.has(host)) return false;
      return entries.some(([e, h]) => e !== a && (this.sameHost || h !== host));
    });
    if (!all.length) return null;
    return this._ask(
      sample(all, 1)[0],
      (pub) => sealDns(pub, this.chainId, query),
      (l) => sample(l, 1)[0],
      CAP_DNS,
      timeoutMs,
    );
  }

  _ask(to, seal_, entryFor, cap = CAP, timeoutMs = TIMEOUT_MS) {
    const wh = this.getWebhosts();
    const b = wh.get(to);
    if (!b || !b.kemPub) return Promise.reject(new Error('no such webhost'));
    const host = hostOf(b.endpoint);
    const entries = this._entries(cap).filter(
      (p) => p.wallet !== to && (this.sameHost || hostOf(wh.get(p.wallet).endpoint) !== host),
    );
    const via = entries.length ? entryFor(entries) : null;
    if (!via) return Promise.reject(new Error('no webhost to ask through'));
    let q;
    try {
      q = seal_(this.fresh ? this.fresh.pubFor(to, b.kemPub) : C.fromHex(b.kemPub));
    } catch (e) {
      return Promise.reject(e);
    }
    const id = this._number();
    this.stats.asked++;
    return new Promise((resolve, reject) => {
      const fail = (why) => {
        if (!this.open.delete(id)) return;
        clearTimeout(o.timer);
        this.stats.failed++;
        // (which of the two let it drop cannot be told: the pair is what gets a mark)
        const pair = `${via.wallet}|${to}`;
        const m = (this.missed.get(pair) || 0) + 1;
        if (m >= MISSES) {
          this.missed.delete(pair);
          this.rest(to);
        } else this.missed.set(pair, m);
        const e = (this.entryMissed.get(via.wallet) || 0) + 1;
        this.entryMissed.set(via.wallet, e);
        if (e >= 2 * MISSES) {
          this.entryMissed.delete(via.wallet);
          this.rest(via.wallet); // (one that drops them all: ask through another)
        }
        reject(new Error(why));
      };
      const o = { peer: via, resolve, reject, fail, unseal: q.open, to, pair: `${via.wallet}|${to}` };
      o.timer = setTimeout(() => fail('no answer'), timeoutMs);
      o.timer.unref?.();
      this.open.set(id, o);
      via.sendCell(Buffer.concat([this._head(ASK, id), Buffer.from(to.slice(4), 'hex'), q.box]));
    });
  }
  /** Leave a webhost alone for a while. */
  rest(a) {
    this.resting.set(a, Date.now() + REST_MS);
    if (this.resting.size > 4096) this.resting.delete(this.resting.keys().next().value);
  }

  _number() {
    do this.next = (this.next + 1) >>> 0;
    while (this.open.has(this.next) || this.passing.has(this.next));
    return this.next;
  }
  _head(kind, id) {
    const h = Buffer.alloc(5);
    h[0] = kind;
    h.writeUInt32BE(id, 1);
    return h;
  }
  _back(peer, id, body) {
    if (peer && !peer.closed) peer.sendCell(Buffer.concat([this._head(ANSWER, id), body || Buffer.alloc(0)]));
  }

  /* ------------------------------------------------- passing on and answering */

  _spend(peer, kind) {
    const lim = BUCKETS[kind];
    const now = Date.now();
    let m = this.buckets.get(peer);
    if (!m) this.buckets.set(peer, (m = {}));
    const b = m[kind] || (m[kind] = { n: lim.size, t: now });
    b.n = Math.min(lim.size, b.n + ((now - b.t) / 1000) * lim.perSec);
    b.t = now;
    if (b.n < 1) return false;
    b.n--;
    return true;
  }

  _take(peer, buf) {
    if (buf.length < 5 || buf[0] < ASK || buf[0] > ANSWER) return;
    const id = buf.readUInt32BE(1);
    if (buf[0] === ANSWER) return this._answered(peer, id, buf.subarray(5));
    const refuse = () => {
      this.stats.refused++;
      this._back(peer, id);
    };
    if (!this.answer || !this.route.relaying()) return refuse();
    if (buf[0] === ASK) {
      if (buf.length !== 25 + QUESTION || !this._spend(peer, 'ask')) return refuse();
      const to = 'umb1' + buf.subarray(5, 25).toString('hex');
      // (only to registered webhosts: this node sends nothing anywhere else for anyone)
      if (to === this.wallet.address || !this.getWebhosts().has(to) || this.passing.size >= MAX_OPEN) return refuse();
      return this._pass(peer, id, to, Buffer.from(buf.subarray(25)));
    }
    // a question for this node: only from another webhost
    if (!peer.wallet || !this.getWebhosts().has(peer.wallet)) return;
    if (buf.length !== 5 + QUESTION || !this._spend(peer, 'hop')) return refuse();
    try {
      const own = (k) => openQuestion(buf.subarray(5), { ...k, chainId: this.chainId });
      const q = this.fresh
        ? this.fresh.openWith(own)
        : own({ kemSecret: this.wallet.kemSecretKey, kemPub: this.wallet.kemPublicKey });
      if (q.dns) {
        if (!this.lookup) return refuse();
        // (what could not be looked up is said inside the sealed answer: the webhost before
        // this one is not told that the question was a name, let alone that there is none)
        return void this.lookup(q.dns)
          .then(
            (a) => ({ dns: Buffer.from(a).toString('base64') }),
            () => ({ no: 1 }),
          )
          .then((a) => {
            this._back(peer, id, q.answer(a));
            this.stats.names++;
          })
          .catch(refuse);
      }
      this._back(peer, id, q.answer(this.answer(q.keys)));
      this.stats.served++;
    } catch (_) {
      refuse();
    }
  }

  _pass(from, back, to, box) {
    const id = this._number();
    const x = { from, back, to, peer: null, timer: null };
    x.timer = setTimeout(() => this._done(id), TIMEOUT_MS);
    x.timer.unref?.();
    this.passing.set(id, x);
    const p = [...this.p2p.peers.values()].find((q) => q.wallet === to && q.ready);
    if (p) return this._hop(id, x, p, box);
    const w = this.getWebhosts().get(to);
    if (this.waiting.length >= 64) return this._done(id);
    this.waiting.push({ id, to, box, until: Date.now() + DIAL_MS });
    this.p2p.book.add(w.endpoint);
    this.p2p.dial(w.endpoint);
  }
  _hop(id, x, p, box) {
    if (!p.caps || !p.caps.has(CAP)) return this._done(id);
    x.peer = p;
    this.stats.passed++;
    p.sendCell(Buffer.concat([this._head(HOP, id), box]));
  }
  /** A question that was passed on is over: the answer, or nothing, goes back to who asked. */
  _done(id, body = null) {
    const x = this.passing.get(id);
    if (!x) return;
    this.passing.delete(id);
    clearTimeout(x.timer);
    this._back(x.from, x.back, body);
  }
  _linked(p) {
    if (!this.waiting.length || !p.wallet) return;
    const now = Date.now();
    const keep = [];
    for (const w of this.waiting) {
      const x = this.passing.get(w.id);
      if (!x || w.until < now) continue;
      if (w.to === p.wallet && p.ready) this._hop(w.id, x, p, w.box);
      else keep.push(w);
    }
    this.waiting = keep;
  }
  _gone(p) {
    for (const o of [...this.open.values()]) if (o.peer === p) o.fail('the webhost it was asked through is gone');
    for (const [id, x] of [...this.passing]) {
      if (x.peer === p) this._done(id);
      else if (x.from === p) {
        clearTimeout(x.timer);
        this.passing.delete(id);
      }
    }
  }

  _answered(peer, id, body) {
    const o = this.open.get(id);
    if (o && o.peer === peer) {
      if (!body.length) return o.fail('refused');
      let a;
      try {
        a = o.unseal(body);
      } catch (_) {
        return o.fail('an answer that does not open');
      }
      this.open.delete(id);
      clearTimeout(o.timer);
      this.missed.delete(o.pair);
      this.entryMissed.delete(peer.wallet);
      this.stats.answered++;
      return o.resolve(a);
    }
    const x = this.passing.get(id);
    if (x && x.peer === peer)
      this._done(id, body.length > 16 + TAG + MAX_ANSWER + STEP || (body.length && body.length < 64) ? null : body);
  }

  status() {
    const n = this.pairs().length;
    return { mode: this.mode, ready: n > 0, webhosts: n, ...this.stats };
  }
}

module.exports = {
  Asker,
  sealQuestion,
  sealDns,
  openQuestion,
  CAP,
  CAP_DNS,
  MODES,
  QUESTION,
  ASK,
  HOP,
  ANSWER,
  STEP,
  MAX_ANSWER,
};
