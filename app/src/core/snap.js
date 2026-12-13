// @ts-check
'use strict';
/**
 * Telling cheaply that a value has not changed since something was computed from it.
 *
 * Transactions remember their ID and their encoding (core/chain.js, core/txcodec.js). Those
 * answers hold only as long as the transaction's fields are what they were, so each lookup
 * checks that first. For a field that is an object (tx.data) the check used to turn it
 * into JSON again and compare the text: fine for a few bytes, but a private payment's data
 * is 200 KB, and it is looked up a dozen times on its way into a block.
 *
 * Instead: remember the value's shape and its leaves, and compare those by identity. A
 * string or a number that is the same object as before has the same content, so nothing is
 * re-read. The comparison is never more forgiving than comparing the JSON would be: any
 * key added, removed or reordered, any leaf replaced (even by an equal-looking value of
 * another kind) counts as a change, and anything that isn't plain data (an object with
 * another prototype, a function) counts as changed every time, so the work is simply redone.
 */
class ArraySnap {
  constructor(items) {
    this.items = items;
  }
}
class ObjectSnap {
  constructor(keys, values) {
    this.keys = keys;
    this.values = values;
  }
}
const OPAQUE = Symbol('not plain data');
const PLAIN = Object.prototype;
const leafOk = (t) => t === 'string' || t === 'number' || t === 'boolean' || t === 'undefined';

/** What to remember of `v` so that unchanged(v, snapshot(v)) can be asked later. */
function snapshot(v) {
  if (v === null) return null;
  const t = typeof v;
  if (t !== 'object') return leafOk(t) ? v : OPAQUE;
  if (Array.isArray(v)) {
    const items = new Array(v.length);
    for (let i = 0; i < v.length; i++) items[i] = snapshot(v[i]);
    return new ArraySnap(items);
  }
  const proto = Object.getPrototypeOf(v);
  if (proto !== PLAIN && proto !== null) return OPAQUE;
  const keys = Object.keys(v);
  const values = new Array(keys.length);
  for (let i = 0; i < keys.length; i++) values[i] = snapshot(v[keys[i]]);
  return new ObjectSnap(keys, values);
}

/** Whether `v` is still what it was when `s` = snapshot(v) was taken. */
function unchanged(v, s) {
  if (s === OPAQUE) return false;
  if (v === null || typeof v !== 'object')
    return !(s instanceof ArraySnap || s instanceof ObjectSnap) && Object.is(v, s);
  if (Array.isArray(v)) {
    if (!(s instanceof ArraySnap)) return false;
    const items = s.items;
    if (items.length !== v.length) return false;
    for (let i = 0; i < items.length; i++) if (!unchanged(v[i], items[i])) return false;
    return true;
  }
  if (!(s instanceof ObjectSnap)) return false;
  const proto = Object.getPrototypeOf(v);
  if (proto !== PLAIN && proto !== null) return false;
  const keys = s.keys,
    values = s.values;
  let i = 0;
  for (const k in v) {
    if (!Object.prototype.hasOwnProperty.call(v, k)) return false; // (an inherited key: not plain data)
    if (i >= keys.length || keys[i] !== k || !unchanged(v[k], values[i])) return false;
    i++;
  }
  return i === keys.length;
}

module.exports = { snapshot, unchanged };
