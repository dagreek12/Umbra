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

const MAX_QUEUE = 20_000;
const BATCH = 32;

class VerifyPool {
  constructor(threads) {
    this.size = threads;
    this.workers = [];
    this.queue = [];
    this.waiting = new Map();
    this.nextId = 1;
    this.failed = false;
    let Worker;
    try { ({ Worker } = require('worker_threads')); } catch (_) { this.failed = true; return; }
    for (let i = 0; i < threads; i++) {
      try {
        const w = new Worker(path.join(__dirname, 'verify-worker.js'));
        w.busy = true; // until it says ready
        w.on('message', (m) => this._done(w, m));
        w.on('error', () => this._lost(w));
        w.on('exit', () => this._lost(w));
        w.unref();
        this.workers.push(w);
      } catch (_) { /* fewer workers */ }
    }
    if (!this.workers.length) this.failed = true;
  }

  static defaultThreads() { return Math.max(1, Math.min(8, (os.availableParallelism ? os.availableParallelism() : os.cpus().length) - 1)); }

  get usable() { return !this.failed && this.workers.length > 0; }

  /** Resolves true/false; resolves null if the pool is overloaded or gone (caller checks inline). */
  verify(pub, msg, sig) {
    if (!this.usable || this.queue.length >= MAX_QUEUE) return Promise.resolve(null);
    return new Promise((resolve) => {
      const id = this.nextId++;
      this.waiting.set(id, resolve);
      this.queue.push({ id, pub, msg, sig });
      this._pump();
    });
  }

  _pump() {
    for (const w of this.workers) {
      if (!this.queue.length) return;
      if (w.busy) continue;
      const batch = this.queue.splice(0, BATCH);
      w.busy = batch;
      w.postMessage(batch);
    }
  }

  _done(w, m) {
    if (m === 'ready') { w.busy = false; return this._pump(); }
    if (Array.isArray(m)) for (const { id, ok } of m) { const r = this.waiting.get(id); this.waiting.delete(id); if (r) r(!!ok); }
    w.busy = false;
    this._pump();
  }

  _lost(w) {
    const i = this.workers.indexOf(w);
    if (i < 0) return;
    this.workers.splice(i, 1);
    if (Array.isArray(w.busy)) for (const { id } of w.busy) { const r = this.waiting.get(id); this.waiting.delete(id); if (r) r(null); }
    if (!this.workers.length) {
      this.failed = true;
      for (const { id } of this.queue.splice(0)) { const r = this.waiting.get(id); this.waiting.delete(id); if (r) r(null); }
    }
  }

  close() { for (const w of this.workers.splice(0)) w.terminate().catch(() => {}); this.failed = true; }
}

module.exports = { VerifyPool };
