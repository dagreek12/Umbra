// @ts-check
'use strict';
/**
 * Deterministic JSON (sorted keys) so every node hashes identical bytes. Byte-for-byte the
 * same output as the original map/join version (checked by scripts/selftest), just without
 * the intermediate arrays: undefined object values are left out, and an array element that
 * JSON can't represent becomes empty, as Array.join does.
 */
function canonical(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) {
    let s = '[';
    for (let i = 0; i < v.length; i++) {
      if (i) s += ',';
      const c = canonical(v[i]);
      if (c !== undefined) s += c;
    }
    return s + ']';
  }
  const keys = Object.keys(v).sort();
  let s = '{';
  let first = true;
  for (let i = 0; i < keys.length; i++) {
    const k = keys[i];
    const x = v[k];
    if (x === undefined) continue;
    if (!first) s += ',';
    first = false;
    s += JSON.stringify(k) + ':' + canonical(x);
  }
  return s + '}';
}

module.exports = { canonical };
