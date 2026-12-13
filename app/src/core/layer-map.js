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
    if (this.own.size && this.own.has(k)) return undefined; // set to undefined in this layer
    if (!this.base || (this.del.size && this.del.has(k))) return undefined;
    return this.base.get(k);
  }

  _put(k, v) {
    this.version++;
    const had = this.has(k);
    if (this.sums) this.sum += (+v || 0) - (had ? +this.get(k) || 0 : 0);
    this.own.set(k, v);
    if (this.del) this.del.delete(k);
    if (!had) this._size++;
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

module.exports = { LayerMap };
