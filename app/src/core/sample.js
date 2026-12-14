// @ts-check
'use strict';
const { random } = require('./rand');
/**
 * `k` items of a list, picked at random and in random order, each item as likely as any
 * other: a partial Fisher-Yates shuffle of a copy (k steps). The usual shortcut,
 * `list.sort(() => Math.random() - 0.5)`, sorts the whole list to take a few, and favours
 * some positions over others.
 *
 * The randomness is the operating system's (core/rand.js): which peers a node picks can be
 * seen from outside.
 * @template T
 * @param {ReadonlyArray<T>} list
 * @param {number} [k] how many (default: all, so a full shuffle)
 * @returns {T[]}
 */
function sample(list, k = list.length) {
  const a = list.slice();
  const n = Math.min(Math.max(0, Math.floor(k)), a.length);
  for (let i = 0; i < n; i++) {
    const j = i + Math.floor(random() * (a.length - i));
    const t = a[i];
    a[i] = a[j];
    a[j] = t;
  }
  a.length = n;
  return a;
}

module.exports = { sample };
