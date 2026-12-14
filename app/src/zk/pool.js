// @ts-check
'use strict';
/**
 * Private-payment proofs on worker threads.
 *
 * Checking a proof takes about 0.08 s (0.26 s for the largest payment) and making one 0.3
 * to 1 s: too long for the thread that runs the network and consensus. Proofs are checked here; a good result is
 * recorded with the chain (core/shielded.js markProof), so the chain's own check that
 * follows is free. Nothing about validity changes: without workers, or when they are
 * busy, the chain checks the proof itself.
 *
 * Three kinds of work, in this order: a proof the wallet is making; proofs of a block
 * that is waiting to be checked (urgent: a proposal has a few seconds); proofs of payments
 * that have just arrived (those are refused when too many wait, and the sender's wallet
 * sends again). A proof is checked once: a second request for the same payment gets the
 * first one's answer, and moves it forward if it is now urgent.
 *
 * Workers start with the first job (most nodes never see a private payment). Each holds
 * 3 to 11 MB while it works.
 */
const os = require('os');
const path = require('path');

const MAX_WAITING = 96; // arriving proofs that may wait unless the node says otherwise; more are refused

class ZkPool {
  /**
   * threads: workers to use (default: half the cores, at least 1, at most 8); seg and
   * ringBits name the statement (core/shielded.js); waiting: how many arriving proofs may
   * wait for a worker; waitingUnits: how much work they may add up to, in the units each
   * check names (a node sets it to the room of the private payments it is willing to hold:
   * proofs differ in size and checking time by up to 12 times, so a count alone either turns
   * small ones away or lets too many large ones wait).
   * @param {{ threads?: number, seg?: number, ringBits?: number, waiting?: number, waitingUnits?: number }} [o]
   */
  constructor({ threads, seg, ringBits, waiting, waitingUnits } = {}) {
    const cores = os.availableParallelism ? os.availableParallelism() : os.cpus().length;
    this.size = Math.max(1, Math.min(8, Math.floor(threads ?? cores / 2)));
    this.maxWaiting = Number.isInteger(waiting) && waiting > 0 ? waiting : MAX_WAITING;
    this.maxUnits = Number.isInteger(waitingUnits) && waitingUnits > 0 ? waitingUnits : 0; // 0: no limit by work
    this.queueUnits = 0; // the work of the arriving proofs in the queue
    this.seg = seg;
    this.ringBits = ringBits;
    this.workers = [];
    this.jobs = new Map(); // worker -> the job it has ('starting' until it reports ready)
    this.urgent = []; // jobs that go first
    this.queue = []; // arriving proofs
    this.waiting = new Map(); // job id -> { resolve, reject }
    this.byKey = new Map(); // payment -> { job, promise } while its proof is being checked
    this.nextId = 1;
    this.failed = false;
    this.started = false;
    this.checked = 0; // proofs checked so far (for metrics)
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
    return this.queue.length + this.urgent.length;
  }
  /** Whether a payment's proof is being checked or waiting to be. */
  has(key) {
    return this.byKey.has(key);
  }

  /**
   * Check a proof: resolves true or false, or null when there are no workers or they are
   * too busy. key: the payment's ID, so the same proof is never checked twice at once (for
   * a key that is already here, `args` is not looked at and may be left out). urgent: go
   * ahead of arriving proofs, and never be refused for a full queue. units: the work of this
   * check (see waitingUnits), 1 if not said.
   * @param {object | null} args
   * @param {{ key?: string, urgent?: boolean, units?: number }} [o]
   */
  verify(args, { key, urgent = false, units = 1 } = {}) {
    const held = key === undefined ? undefined : this.byKey.get(key);
    if (held) {
      if (urgent && !held.job.urgent) {
        held.job.urgent = true;
        const i = this.queue.indexOf(held.job); // (not there if a worker has it already)
        if (i >= 0) {
          this.queue.splice(i, 1);
          this.queueUnits -= held.job.units || 0;
          this.urgent.push(held.job);
        }
      }
      return held.promise;
    }
    const full = this.queue.length >= this.maxWaiting || (this.maxUnits > 0 && this.queueUnits + units > this.maxUnits);
    if (!args || (!urgent && full)) return Promise.resolve(null);
    const run = this._run('verify', args, urgent);
    if (!run) return Promise.resolve(null);
    if (!urgent) {
      run.job.units = units;
      this.queueUnits += units;
    }
    const forget = () => {
      if (key !== undefined) this.byKey.delete(key);
    };
    const promise = run.promise.then(
      (m) => {
        forget();
        if (m) this.checked++;
        return m ? m.ok === true : null;
      },
      () => {
        forget();
        return null;
      },
    );
    if (key !== undefined) this.byKey.set(key, { job: run.job, promise });
    return promise;
  }

  /** Make a proof: resolves the proof bytes, or null when there are no workers (the caller proves inline). */
  prove(args) {
    const run = this._run('prove', args, true, true);
    if (!run) return Promise.resolve(null);
    return run.promise.then((m) => (m ? Buffer.from(m.proof.buffer, m.proof.byteOffset, m.proof.length) : null));
  }

  /** Queue a job: { job, promise }, or null when there are no workers. */
  _run(op, args, urgent = false, first = false) {
    if (!this.started) this._start();
    if (this.failed) return null;
    // the statement follows the number of notes the payment can spend
    // (a payment may spend no note at all: the lists' length says how many, also when it is 0)
    const list = args.nf || args.inputs;
    const nIn = Number.isInteger(args.nIn) ? args.nIn : list ? list.length : 2;
    const form = args.form === 2 ? 2 : 1;
    const job = { id: this.nextId++, op, seg: this.seg, ringBits: this.ringBits, nIn, form, args, urgent };
    const promise = new Promise((resolve, reject) => {
      this.waiting.set(job.id, { resolve, reject });
    });
    if (first)
      this.urgent.unshift(job); // the wallet's own proof goes ahead of proofs to check
    else (urgent ? this.urgent : this.queue).push(job);
    this._hold();
    this._pump();
    return { job, promise };
  }

  _pump() {
    for (const w of this.workers) {
      if (!this.urgent.length && !this.queue.length) return;
      if (this.jobs.get(w)) continue;
      const job = this.urgent.length ? this.urgent.shift() : this.queue.shift();
      if (job.units && !job.urgent) this.queueUnits -= job.units;
      this.jobs.set(w, job);
      w.postMessage({
        id: job.id,
        op: job.op,
        seg: job.seg,
        ringBits: job.ringBits,
        nIn: job.nIn,
        form: job.form,
        args: job.args,
      });
      job.args = null; // the worker has its own copy now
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
      for (const job of this.urgent.splice(0)) settle(job);
      for (const job of this.queue.splice(0)) settle(job);
      this.queueUnits = 0;
    }
    this._pump();
    this._hold();
  }

  close() {
    this.failed = true;
    for (const w of this.workers.splice(0)) w.terminate().catch(() => {});
    for (const r of this.waiting.values()) r.resolve(null);
    this.waiting.clear();
    this.byKey.clear();
    this.urgent = [];
    this.queue = [];
    this.queueUnits = 0;
  }
}

module.exports = { ZkPool, MAX_WAITING };
