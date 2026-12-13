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
    return this._enqueue({ pub, msg, sig }).then((r) => (r ? r.ok : null));
  }

  /**
   * Check a gossiped transaction from its strings (chain.txSigJob; decoding happens on the
   * worker). Resolves { ok, pubHex }, or null if the pool is overloaded or gone.
   */
  check(job) {
    return this._enqueue({ ...job });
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
