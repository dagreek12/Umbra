'use strict';
/**
 * Checks transaction signatures on worker threads, one per spare CPU core.
 *
 * Signature checking is the main per-transaction cost of a node. Gossiped
 * transactions are checked here in parallel first; a valid result is recorded in
 * the chain's signature cache, so the normal (synchronous) check that follows is
 * free. Nothing about validity changes: the chain still runs every rule itself.
 * If workers can't start, everything falls back to checking on the main thread.
 */
const os = require('os');
const path = require('path');

const MAX_QUEUE = 100_000; // waiting jobs hold references to the transactions' strings, not copies
const BATCH = 64;
/** Answer when the queue is full: the caller drops the transaction (never checks it inline). */
const BUSY = Object.freeze({ ok: null, busy: true });

class VerifyPool {
  constructor(threads) {
    this.size = threads;
    this.workers = [];
    this.queue = []; // jobs not sent yet start at qHead (taking from the front by splice was O(queue))
    this.qHead = 0;
    this.waiting = new Map();
    this.results = new Map(); // answers that came back ahead of earlier jobs
    this.nextId = 1;
    this.nextOut = 1; // answers are handed out in submission order (see _release)
    this.failed = false;
    let Worker;
    try {
      ({ Worker } = require('worker_threads'));
    } catch (_) {
      this.failed = true;
      return;
    }
    for (let i = 0; i < threads; i++) {
      try {
        const w = new Worker(path.join(__dirname, 'verify-worker.js'));
        w.busy = true; // until it says ready
        w.on('message', (m) => this._done(w, m));
        w.on('error', () => this._lost(w));
        w.on('exit', () => this._lost(w));
        w.unref();
        this.workers.push(w);
      } catch (_) {
        /* fewer workers */
      }
    }
    if (!this.workers.length) this.failed = true;
  }

  static defaultThreads() {
    return Math.max(1, Math.min(8, (os.availableParallelism ? os.availableParallelism() : os.cpus().length) - 1));
  }

  get usable() {
    return !this.failed && this.workers.length > 0;
  }

  /** Resolves true/false; resolves null if the pool is overloaded or gone (caller checks inline). */
  verify(pub, msg, sig) {
    // (a view into a larger buffer goes as a copy of its own bytes: a message carries the whole buffer behind a view)
    const whole = (b) => (b && b.buffer && b.byteLength !== b.buffer.byteLength ? new Uint8Array(b) : b);
    return this._enqueue({ pub: whole(pub), msg: whole(msg), sig: whole(sig) }).then((r) => (r ? r.ok : null));
  }

  /**
   * Check a gossiped transaction from its strings (chain.txSigJob; decoding happens on the
   * worker). Resolves { ok, pubHex }, or null if the pool is overloaded or gone.
   */
  check(job) {
    const { sigBytes: _bytes, ...j } = job; // workers decode the text themselves; no need to copy bytes over
    // The chain's own key comes as bytes that may be a view into a megabyte of other keys, and
    // a message to a worker carries the whole buffer behind a view: it goes as a one-byte text.
    if (j.kenc === 'raw') {
      j.key = Buffer.from(j.key.buffer, j.key.byteOffset, j.key.length).toString('latin1');
      j.kenc = 'bin';
    }
    return this._enqueue(j);
  }

  _enqueue(job) {
    if (!this.usable) return Promise.resolve(null); // no workers: the caller checks inline
    // Overloaded: refuse rather than check on the main thread. Checking inline made an
    // overloaded node slower still, and let a sender's later transactions overtake earlier
    // ones that were still queued.
    if (this.queue.length - this.qHead >= MAX_QUEUE) return Promise.resolve(BUSY);
    return new Promise((resolve) => {
      const id = this.nextId++;
      this.waiting.set(id, resolve);
      job.id = id;
      this.queue.push(job);
      // under load the workers are busy and jobs collect into full batches; when idle, a
      // short delay still lets a burst arriving in one read go out as one message
      if (!this.pumpSoon) {
        this.pumpSoon = true;
        setImmediate(() => {
          this.pumpSoon = false;
          this._pump();
        });
      }
    });
  }

  _pump() {
    for (const w of this.workers) {
      if (this.qHead >= this.queue.length) return;
      if (w.busy) continue;
      const end = Math.min(this.qHead + BATCH, this.queue.length);
      const batch = this.queue.slice(this.qHead, end);
      this.qHead = end;
      if (this.qHead >= this.queue.length) {
        this.queue = [];
        this.qHead = 0;
      } else if (this.qHead > 4096 && this.qHead * 2 > this.queue.length) {
        this.queue = this.queue.slice(this.qHead); // each job is moved at most once per halving
        this.qHead = 0;
      }
      w.busy = batch;
      w.postMessage(batch);
    }
  }

  _done(w, m) {
    if (m === 'ready') {
      w.busy = false;
      return this._pump();
    }
    if (Array.isArray(m)) for (const x of m) this.results.set(x.id, { ok: !!x.ok, pubHex: x.pubHex });
    w.busy = false;
    this._release();
    this._pump();
  }

  /**
   * Hand answers out in the order the jobs came in. Workers finish batches in any order;
   * a sender's transactions must still reach the chain in nonce order.
   */
  _release() {
    while (this.results.has(this.nextOut)) {
      const v = this.results.get(this.nextOut);
      this.results.delete(this.nextOut);
      const r = this.waiting.get(this.nextOut);
      this.waiting.delete(this.nextOut);
      this.nextOut++;
      if (r) r(v);
    }
  }

  _lost(w) {
    const i = this.workers.indexOf(w);
    if (i < 0) return;
    this.workers.splice(i, 1);
    if (Array.isArray(w.busy)) for (const { id } of w.busy) this.results.set(id, null); // checked inline instead
    if (!this.workers.length) {
      this.failed = true;
      for (let i = this.qHead; i < this.queue.length; i++) this.results.set(this.queue[i].id, null);
      this.queue = [];
      this.qHead = 0;
    }
    this._release();
    this._pump();
  }

  close() {
    for (const w of this.workers.splice(0)) w.terminate().catch(() => {});
    this.failed = true;
  }
}

module.exports = { VerifyPool, BUSY };

/*
 * Signature checks on OpenSSL's own threads (libuv's thread pool), used when the crypto
 * provider is native (Node 24+). Nothing is copied between threads and no JavaScript runs
 * off the main thread: the main thread decodes the inputs (about 2 µs), OpenSSL verifies
 * on the pool, and a callback hands back the answer. Per check that is about a sixth of
 * the main-thread time a worker job took, and the pool threads spend all their time in
 * ML-DSA itself.
 *
 * The pool has one thread per check that may run at once (scripts/node.js sizes it before
 * anything uses it). A backlog of up to BACKLOG checks per thread is handed to it, so the
 * threads keep verifying while the main thread builds a block; file I/O, which shares the
 * pool, waits behind at most that backlog (a few milliseconds). Answers come back in
 * submission order and a full queue refuses new work, as with the workers.
 */
const C = require('./crypto');
const { bin, HEX_RE } = require('./sig-check');

const KEY_CACHE = 16_384; // senders' key objects (an ML-DSA-65 key object holds about 9 KB)
const BACKLOG = 16; // checks handed to the pool per thread

class NativeVerifier {
  constructor(threads) {
    const pool = +process.env.UV_THREADPOOL_SIZE || 4;
    this.threads = Math.max(1, Math.min(threads, pool));
    this.size = this.threads * BACKLOG; // checks handed to the pool at once
    this.native = true;
    this.queue = [];
    this.qHead = 0;
    this.running = 0;
    this.waiting = new Map();
    this.results = new Map();
    this.nextId = 1;
    this.nextOut = 1;
    this.keys = new Map(); // sender address -> key object, least recently used first
    this.closed = false;
  }

  /**
   * Threads that check at once by default: every core but one, which the main thread keeps,
   * and at least two (on a 2-core server, checking on both measured 35% faster than on one).
   */
  static defaultThreads() {
    return Math.max(2, Math.min(64, (os.availableParallelism ? os.availableParallelism() : os.cpus().length) - 1));
  }

  get usable() {
    return !this.closed;
  }

  /** Same contract as VerifyPool.check: { ok, pubHex }, BUSY when overloaded, null when closed. */
  check(job) {
    return this._enqueue({ job });
  }

  verify(pub, msg, sig) {
    return this._enqueue({ pub, msg, sig }).then((r) => (r ? r.ok : null));
  }

  _enqueue(e) {
    if (this.closed) return Promise.resolve(null);
    if (this.queue.length - this.qHead >= MAX_QUEUE) return Promise.resolve(BUSY);
    return new Promise((resolve) => {
      e.id = this.nextId++;
      this.waiting.set(e.id, resolve);
      this.queue.push(e);
      this._pump();
    });
  }

  _pump() {
    while (this.running < this.size && this.qHead < this.queue.length) {
      const e = this.queue[this.qHead];
      this.queue[this.qHead++] = undefined;
      if (this.qHead >= this.queue.length) {
        this.queue = [];
        this.qHead = 0;
      } else if (this.qHead > 4096 && this.qHead * 2 > this.queue.length) {
        this.queue = this.queue.slice(this.qHead);
        this.qHead = 0;
      }
      this._start(e);
    }
  }

  _start(e) {
    const P = C.provider();
    let input = null;
    try {
      input = e.job ? this._inputs(e.job, P) : { key: P.dsa.importPublic(e.pub), msg: e.msg, sig: e.sig };
    } catch (_) {
      input = null;
    }
    if (!input || !input.key) return this._answer(e.id, { ok: false });
    this.running++;
    try {
      P.dsa.verifyAsync(input.key, input.msg, input.sig, (err, ok) => {
        this.running--;
        this._answer(e.id, { ok: !err && ok === true, pubHex: input.pubHex });
        this._pump();
      });
    } catch (_) {
      this.running--;
      this._answer(e.id, { ok: false });
    }
  }

  /** The key object, message and signature for a job from chain.txSigJob, or null if malformed. */
  _inputs(j, P) {
    if (typeof j.msg !== 'string' || j.msg.length !== 64 || !HEX_RE.test(j.msg)) return null;
    let key;
    let pubHex;
    if (j.own) {
      // a key the transaction carries (or one still being checked): it must hash to the sender
      const pub = bin(j.key, j.kenc === 'b64');
      if (C.addressFromPub(pub) !== j.from) return null;
      pubHex = j.kenc === 'b64' ? Buffer.from(pub.buffer, pub.byteOffset, pub.length).toString('hex') : j.key;
      key = this._key(j.from, () => pub, P);
    } else {
      // the chain's stored key for this address, checked when it was stored
      key = this._key(j.from, () => (j.kenc === 'raw' ? j.key : bin(j.key, false, true)), P);
    }
    // the signature: its bytes as received when the tx came in binary, else decoded from its text
    return { key, msg: Buffer.from(j.msg, 'hex'), sig: j.sigBytes || bin(j.sig, j.v2), pubHex };
  }

  /**
   * The key object for a sender. Cached by address: an address is a hash of its key, so it
   * has exactly one, and every key cached here was checked against its address first.
   */
  _key(addr, pubOf, P) {
    let k = this.keys.get(addr);
    if (k) {
      this.keys.delete(addr);
      this.keys.set(addr, k);
      return k;
    }
    k = P.dsa.importPublic(pubOf());
    if (!k) return null;
    this.keys.set(addr, k);
    if (this.keys.size > KEY_CACHE) this.keys.delete(this.keys.keys().next().value);
    return k;
  }

  _answer(id, r) {
    this.results.set(id, r);
    this._release();
  }

  /** Hand answers out in the order the jobs came in (a sender's transactions stay in nonce order). */
  _release() {
    while (this.results.has(this.nextOut)) {
      const v = this.results.get(this.nextOut);
      this.results.delete(this.nextOut);
      const r = this.waiting.get(this.nextOut);
      this.waiting.delete(this.nextOut);
      this.nextOut++;
      if (r) r(v);
    }
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    for (let i = this.qHead; i < this.queue.length; i++) if (this.queue[i]) this.results.set(this.queue[i].id, null);
    this.queue = [];
    this.qHead = 0;
    this._release();
  }
}

/**
 * The best signature checker for this process: OpenSSL's thread pool with the native
 * provider, worker threads otherwise. threads: checks at once (undefined = default; 0 = none,
 * the chain checks inline).
 */
function createVerifier(threads) {
  let native = false;
  try {
    native = !!C.provider().asyncVerify;
  } catch (_) {
    native = false;
  }
  const n = threads ?? (native ? NativeVerifier.defaultThreads() : VerifyPool.defaultThreads());
  if (!(n > 0)) return null;
  return native ? new NativeVerifier(n) : new VerifyPool(n);
}

module.exports.NativeVerifier = NativeVerifier;
module.exports.createVerifier = createVerifier;
