// @ts-check
'use strict';
/**
 * A Map with copy-on-write layers, for the ledger state.
 *
 * Executing a block used to start by copying every account (`new Map(...)` of each state
 * map): fine for thousands of accounts, a real cost per block at millions. A layered map
 * instead starts empty on top of its base:
 *
 *   root  (base = null)  holds the committed state
 *   fork  (base = root)  reads fall through to the root; writes and deletions stay in
 *                        the fork, so the root is untouched until the block commits
 *
 * Forking is O(1); committing a block (mergeIntoBase) is O(changes). Size and, for numeric
 * maps, the sum of all values are kept as running totals, so the supply check needs no
 * walk over every account either.
 *
 * Iteration order is the fork's own entries first, then the base's; nothing that decides
 * consensus depends on Map order (the state tree, validator list and payouts all sort).
 *
 * Only forks of a root are merged. A fork's view of its base is a live view: once a fork
 * is merged, other forks of the same root are out of date and must be thrown away (the
 * chain does exactly that: the pending view and other proposals' results are rebuilt
 * after every commit).
 */
class LayerMap {
  /**
   * base    : the LayerMap this one is layered on (null for a root)
   * onWrite : called with every key that is set or deleted (the state tree's dirty list)
   * sums    : keep a running sum of the (numeric) values
   */
  constructor(base = null, onWrite = null, sums = false, entries = null) {
    this.base = base;
    this.own = new Map();
    this.del = base ? new Set() : null;
    this.onWrite = onWrite;
    this.sums = sums;
    this._size = base ? base.size : 0;
    this.sum = base ? base.sum : 0;
    this.version = base ? base.version : 0; // changes with every write: lets callers cache what they derive
    this.undef = false; // whether this layer was ever given `undefined` as a value (see get)
    if (entries) for (const [k, v] of entries) this._put(k, v);
  }

  /** A new layer on top of this one. */
  fork(onWrite = null) {
    return new LayerMap(this, onWrite, this.sums);
  }

  get size() {
    return this._size;
  }
  get depth() {
    return this.base ? 1 + this.base.depth : 0;
  }

  has(k) {
    if (this.own.has(k)) return true;
    if (!this.base || (this.del.size && this.del.has(k))) return false;
    return this.base.has(k);
  }

  get(k) {
    const v = this.own.get(k);
    if (v !== undefined) return v;
    // (a key set to undefined in this layer hides the base's value; the second look-up is
    // made only in a layer that has ever been given one: reading a key a block did not touch
    // is the commonest thing a block does)
    if (this.undef && this.own.has(k)) return undefined;
    if (!this.base || (this.del.size && this.del.has(k))) return undefined;
    return this.base.get(k);
  }

  _put(k, v) {
    this.version++;
    // one walk down the layers for a key that has a value (only a key holding undefined, or
    // a new one, needs the second look)
    const old = this.get(k);
    const had = old !== undefined || this.has(k);
    if (this.sums) this.sum += (+v || 0) - (+old || 0);
    if (v === undefined) this.undef = true;
    this.own.set(k, v);
    if (this.del) this.del.delete(k);
    if (!had) this._size++;
  }

  /**
   * Add n to a key's number (a missing key counts as 0): what `set(k, (get(k) || 0) + n)`
   * does, with one walk down the layers instead of three. For maps of numbers.
   */
  addTo(k, n) {
    this.version++;
    const old = this.get(k);
    if (old === undefined && !this.has(k)) this._size++;
    if (this.sums) this.sum += n;
    this.own.set(k, (old || 0) + n);
    if (this.del) this.del.delete(k);
    if (this.onWrite) this.onWrite(k);
  }

  set(k, v) {
    this._put(k, v);
    if (this.onWrite) this.onWrite(k);
    return this;
  }

  delete(k) {
    if (this.onWrite) this.onWrite(k);
    if (!this.has(k)) return false;
    this.version++;
    if (this.sums) this.sum -= +this.get(k) || 0;
    this.own.delete(k);
    if (this.base && this.base.has(k)) this.del.add(k);
    this._size--;
    return true;
  }

  clear() {
    for (const k of [...this.keys()]) this.delete(k);
  }

  *keys() {
    for (const k of this.own.keys()) yield k;
    if (this.base) for (const k of this.base.keys()) if (!this.own.has(k) && !this.del.has(k)) yield k;
  }
  *values() {
    for (const k of this.keys()) yield this.get(k);
  }
  *entries() {
    for (const k of this.keys()) yield [k, this.get(k)];
  }
  [Symbol.iterator]() {
    return this.entries();
  }
  forEach(fn, thisArg) {
    for (const [k, v] of this.entries()) fn.call(thisArg, v, k, this);
  }

  /** Apply this fork's changes to its base (a root), which then holds them. */
  mergeIntoBase() {
    const b = this.base;
    if (!b || b.base) throw new Error('only a fork of a root can be merged');
    const hook = b.onWrite;
    b.onWrite = null; // the changes are already accounted for in the fork's state tree
    for (const k of this.del) b.delete(k);
    for (const [k, v] of this.own) b.set(k, v);
    b.onWrite = hook;
    return b;
  }
}

/**
 * The layered map of public keys: address -> key.
 *
 * A key reads as lower-case hex text, as it always has (get, entries), but is kept as its
 * bytes: half the memory, and outside JavaScript's heap, whose size Node limits. (Kept as
 * text, a million accounts' keys were 4 GB of that heap, more than its usual limit.) The
 * signature check takes the bytes as they are (bytes): no text is made for it.
 *
 * In the committed state (the map with no base) the keys lie end to end in slabs of a
 * megabyte, each behind its length, and what the map holds per address is where: a key
 * then costs its own bytes and nothing else. (A buffer per key costs a quarter more, in
 * Node's bookkeeping for each and in the unused ends of its pool blocks.) A layer above
 * it holds the few keys a block adds, as they came.
 *
 * A value that is not lower-case hex (a genesis written by hand may spell a key in capitals,
 * and the state tree's leaves are hashed from the text) is kept as the text it is.
 */
const SLAB = 1 << 20;
const VIEWS = 100_000;
const DISK_VIEWS = 32_768;
class KeyMap extends LayerMap {
  constructor(base = null, onWrite = null, entries = null) {
    super(base, onWrite, false);
    if (!base) {
      this.slabs = []; // the keys of the committed state, end to end: u16 length, then the bytes
      this.fill = SLAB; // how much of the newest slab is used
      this.views = new Map(); // address -> the view last made of its key (see bytes)
      this.oldViews = null; // with a store: the views made before the newest ones
      // With a store (storage/blockstore.js, KeyLogHandle), the committed keys are on disk
      // and the map holds, for each, the number that says where: no slabs.
      this.store = null;
    }
    if (entries) for (const [k, v] of entries) this._put(k, v);
  }
  fork(onWrite = null) {
    return new KeyMap(this, onWrite);
  }
  /**
   * A committed state whose keys are on disk, from the places a snapshot's part of the key
   * log gives ({logged: {count, bytes}, places: [[address, place or text], ...], last}): the
   * log is cut back to that part first (the keys of the blocks after it come again as they
   * are applied).
   */
  static fromLog(store, { logged, places, last }) {
    const m = new KeyMap();
    store.reset(logged.count, logged.bytes, last);
    m.store = store;
    for (const [k, v] of places) {
      if (!m.own.has(k)) m._size++;
      m.own.set(k, v);
    }
    m.version++;
    return m;
  }
  /**
   * Keep the committed keys on disk from now on, in `store`: it is started afresh with the
   * keys this map holds, in their order, and the slabs are let go.
   */
  attach(store) {
    if (this.base) throw new Error('only the committed state keeps its keys on disk');
    store.reset(0, 0);
    const own = new Map();
    for (const [k, v] of this.keptEntries()) {
      const place = store.append(k, v);
      own.set(k, place === null ? v : place);
    }
    store.flush();
    this.own = own;
    this.store = store;
    this.slabs = [];
    this.fill = SLAB;
    this.views = new Map();
    this.oldViews = null;
  }
  /** Where the keys of this committed state end in its store's log: { count, bytes }. */
  position() {
    if (!this.store) throw new Error('these keys are not kept on disk');
    return this.store.position();
  }
  /** What is kept for a value: its bytes, or the text itself where hex would not give it back. */
  static keep(v) {
    if (typeof v === 'string') {
      const b = Buffer.from(v, 'hex');
      return b.length > 0 && b.length * 2 === v.length && v.toLowerCase() === v ? b : v;
    }
    if (Buffer.isBuffer(v)) return v;
    if (v instanceof Uint8Array) return Buffer.from(v.buffer, v.byteOffset, v.length);
    throw new Error('a public key is hex text or bytes');
  }
  /** The key at number `at`: a place on disk (with a store), or a place in the slabs. */
  _view(at) {
    if (this.store) return this.store.read(at);
    const slab = this.slabs[Math.floor(at / SLAB)];
    const o = at % SLAB;
    return slab.subarray(o + 2, o + 2 + slab.readUInt16LE(o));
  }
  /** The value as it is kept (bytes, or text for the odd one), from this layer or the ones below. */
  _kept(k) {
    const v = this.own.get(k);
    if (v !== undefined) return typeof v === 'number' ? this._view(v) : v;
    if (!this.base || (this.del.size && this.del.has(k))) return undefined;
    return this.base._kept(k);
  }
  /** Remember the view handed out for k (the newest VIEWS of them; with a store, two rounds of DISK_VIEWS). */
  _remember(k, b) {
    if (this.views.size >= (this.store ? DISK_VIEWS : VIEWS)) {
      this.oldViews = this.store ? this.views : null;
      this.views = new Map();
    }
    this.views.set(k, b);
  }
  /**
   * The key's bytes (do not change them), or undefined. For a committed key the same view
   * is handed out each time it is asked for, for as long as it is among the last ones asked
   * for (100,000 of them; 32,000 to 65,000 when the keys are on disk, where each is a copy:
   * at most 128 MB, enough for every sender of a full block and of the one after it):
   * a block asks for each sender's key several times, and a signature that was checked
   * against this very object needs no comparing of two thousand bytes to be recognised.
   */
  bytes(k) {
    if (!this.base) {
      let seen = this.views.get(k);
      if (seen === undefined && this.oldViews) {
        seen = this.oldViews.get(k);
        if (seen !== undefined) this._remember(k, seen);
      }
      if (seen !== undefined) return seen;
    }
    const v = this.own.get(k);
    if (v !== undefined) {
      if (typeof v === 'string') return Buffer.from(v, 'hex');
      if (typeof v !== 'number') return v;
      const b = this._view(v);
      this._remember(k, b);
      return b;
    }
    if (!this.base || (this.del.size && this.del.has(k))) return undefined;
    return this.base.bytes(k);
  }
  get(k) {
    const v = this._kept(k);
    return v === undefined || typeof v === 'string' ? v : v.toString('hex');
  }
  _put(k, v) {
    this.version++;
    const had = this.has(k);
    const kept = KeyMap.keep(v);
    /** @type {any} */
    let held = kept; // what the map holds for it: the bytes, the odd text, or (below) where they are
    if (!this.base && this.store) {
      const place = this.store.append(k, kept);
      if (place !== null) held = place;
    } else if (!this.base && typeof kept !== 'string' && kept.length < 0xffff) {
      if (this.fill + 2 + kept.length > SLAB) {
        this.slabs.push(Buffer.allocUnsafeSlow(SLAB));
        this.fill = 0;
      }
      const slab = this.slabs[this.slabs.length - 1];
      slab.writeUInt16LE(kept.length, this.fill);
      kept.copy(slab, this.fill + 2);
      held = (this.slabs.length - 1) * SLAB + this.fill;
      this.fill += 2 + kept.length;
    }
    this.own.set(k, held);
    if (this.del) this.del.delete(k);
    else if (had) {
      // (a key that is replaced: no view of the one before)
      this.views.delete(k);
      if (this.oldViews) this.oldViews.delete(k);
    }
    if (!had) this._size++;
  }
  delete(k) {
    if (!this.base) {
      // (the log has every key the state ever held, in order: a key is never taken away)
      if (this.store) throw new Error('a public key is never removed from a state that keeps its keys on disk');
      this.views.delete(k);
    }
    return super.delete(k);
  }
  /** Merge into the committed map (see LayerMap); keys it adds to a log on disk are written then. */
  mergeIntoBase() {
    const b = super.mergeIntoBase();
    if (b.store) b.store.flush();
    return b;
  }
  addTo() {
    throw new Error('not a map of numbers');
  }
  /**
   * [address, key as kept] for every key, without making text of any: for writing them out
   * and for building the state tree. Keys on disk are read in the order they lie there.
   */
  *keptEntries() {
    if (this.store) {
      const read = this.store.reader();
      for (const [k, v] of this.own) yield [k, typeof v === 'number' ? read(v) : v];
      return;
    }
    for (const k of this.keys()) yield [k, this._kept(k)];
  }
}

module.exports = { LayerMap, KeyMap };
