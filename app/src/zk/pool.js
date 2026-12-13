// @ts-check
'use strict';
/**
 * Private-payment proofs on worker threads.
 *
 * Checking a proof takes about 0.2 s and making one about 1 s: too long for the thread
 * that runs the network and consensus. Gossiped private payments are checked here first;
 * a good result is recorded with the chain (core/shielded.js markProof), so the chain's own
 * check that follows is free. Nothing about validity changes: without workers, or when
 * they are busy, the chain checks the proof itself.
 *
 * Workers start with the first job (most nodes never see a private payment) and are few:
 * each job holds 1 to 5 MB (a ring per note spent, and a proof).
 */
const os = require('os');
const path = require('path');

const MAX_WAITING = 48; // proofs to check that may wait; more are refused (the sender's wallet resends)

class ZkPool {
  /**
   * threads: workers to use (default: 2, or 1 on a machine with one or two cores); seg and
   * ringBits name the statement (core/shielded.js).
   * @param {{ threads?: number, seg?: number, ringBits?: number }} [o]
   */
  constructor({ threads, seg, ringBits } = {}) {
    const cores = os.availableParallelism ? os.availableParallelism() : os.cpus().length;
    this.size = Math.max(1, Math.min(8, threads ?? (cores > 2 ? 2 : 1)));
    this.seg = seg;
    this.ringBits = ringBits;
    this.workers = [];
    this.jobs = new Map(); // worker -> the job it has ('starting' until it reports ready)
    this.queue = [];
    this.waiting = new Map(); // job id -> { resolve, reject }
    this.nextId = 1;
    this.failed = false;
    this.started = false;
  }

  _start() {
    this.started = true;
    let Worker;
    try {
      ({ Worker } = require('worker_threads'));
    } catch (_) {
      this.failed = true;
      return;
    }
    for (let i = 0; i < this.size; i++) {
      try {
        const w = new Worker(path.join(__dirname, 'worker.js'));
        this.jobs.set(w, 'starting');
        w.on('message', (m) => this._done(w, m));
        w.on('error', () => this._lost(w));
        w.on('exit', () => this._lost(w));
        this.workers.push(w);
      } catch (_) {
        /* fewer workers */
      }
    }
    if (!this.workers.length) this.failed = true;
  }

  get usable() {
    return !this.failed;
  }
  /** Proofs waiting to be checked. */
  get backlog() {
    return this.queue.length;
  }

  /** Check a proof: resolves true or false, or null when there are no workers or they are too busy. */
  verify(args) {
    if (this.queue.length >= MAX_WAITING) return Promise.resolve(null);
    return this._run('verify', args).then(
      (m) => (m ? m.ok === true : null),
      () => null,
    );
  }

  /** Make a proof: resolves the proof bytes, or null when there are no workers (the caller proves inline). */
  prove(args) {
    return this._run('prove', args, true).then((m) =>
      m ? Buffer.from(m.proof.buffer, m.proof.byteOffset, m.proof.length) : null,
    );
  }

  _run(op, args, first = false) {
    if (!this.started) this._start();
    if (this.failed) return Promise.resolve(null);
    return new Promise((resolve, reject) => {
      // the statement follows the number of notes the payment can spend
      const nIn = (args.nf || args.inputs || []).length || 2;
      const job = { id: this.nextId++, op, seg: this.seg, ringBits: this.ringBits, nIn, args };
      this.waiting.set(job.id, { resolve, reject });
      if (first)
        this.queue.unshift(job); // the wallet's own proof goes ahead of proofs to check
      else this.queue.push(job);
      this._hold();
      this._pump();
    });
  }

  _pump() {
    for (const w of this.workers) {
      if (!this.queue.length) return;
      if (this.jobs.get(w)) continue;
      const job = this.queue.shift();
      this.jobs.set(w, job);
      w.postMessage(job);
    }
  }

  _done(w, m) {
    const job = this.jobs.get(w);
    this.jobs.set(w, null);
    if (m === 'ready') return this._pump();
    const r = job && this.waiting.get(job.id);
    if (r) {
      this.waiting.delete(job.id);
      if (m && m.error) r.reject(new Error(m.error));
      else r.resolve(m);
    }
    this._pump();
    this._hold();
  }

  /** Workers keep the process alive only while someone is waiting for an answer. */
  _hold() {
    for (const w of this.workers) {
      if (this.waiting.size) w.ref();
      else w.unref();
    }
  }

  _lost(w) {
    const i = this.workers.indexOf(w);
    if (i < 0) return;
    this.workers.splice(i, 1);
    const settle = (job) => {
      const r = job && job.id && this.waiting.get(job.id);
      if (r) {
        this.waiting.delete(job.id);
        r.resolve(null); // done inline by the caller
      }
    };
    settle(this.jobs.get(w));
    this.jobs.delete(w);
    if (!this.workers.length) {
      this.failed = true;
      for (const job of this.queue.splice(0)) settle(job);
    }
    this._pump();
    this._hold();
  }

  close() {
    this.failed = true;
    for (const w of this.workers.splice(0)) w.terminate().catch(() => {});
    for (const r of this.waiting.values()) r.resolve(null);
    this.waiting.clear();
    this.queue = [];
  }
}

module.exports = { ZkPool };
