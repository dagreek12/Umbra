// @ts-check
'use strict';
/**
 * Worker thread for private payments: checks proofs (about 0.08 s each) and makes them
 * (0.3 s and up) so the main thread, which runs the network and the chain, doesn't stop for
 * either. See zk/pool.js.
 */
const { parentPort } = require('worker_threads');
const Z = require('./transfer');

const stmts = new Map();
const stmtOf = (seg, ringBits, nIn, form) => {
  const k = seg + ':' + ringBits + ':' + nIn + ':' + form;
  if (!stmts.has(k)) stmts.set(k, new Z.Transfer({ seg, ringBits, nIn, form }));
  return stmts.get(k);
};
// what arrives from another thread is a plain Uint8Array: the code here expects Buffers
const buf = (x) => (x instanceof Uint8Array && !Buffer.isBuffer(x) ? Buffer.from(x.buffer, x.byteOffset, x.length) : x);
// (one Buffer per array, however often a job names it: a payment's notes often share a ring,
// and the statement hashes each distinct ring once)
const deep = (o, seen = new Map()) => {
  if (o instanceof Uint8Array) {
    if (!seen.has(o)) seen.set(o, buf(o));
    return seen.get(o);
  }
  if (Array.isArray(o)) return o.map((x) => deep(x, seen));
  if (o && typeof o === 'object') {
    const out = {};
    for (const k of Object.keys(o)) out[k] = deep(o[k], seen);
    return out;
  }
  return o;
};

parentPort.on('message', (m) => {
  try {
    const stmt = stmtOf(m.seg, m.ringBits, m.nIn ?? 2, m.form === 2 ? 2 : 1);
    const a = deep(m.args);
    if (m.op === 'verify') parentPort.postMessage({ id: m.id, ok: Z.verifyTransfer(stmt, a) });
    else if (m.op === 'prove') {
      const r = Z.proveTransfer(stmt, a);
      parentPort.postMessage({ id: m.id, proof: r.proof, nf: r.nf, cm: r.cm });
    } else parentPort.postMessage({ id: m.id, error: 'unknown job' });
  } catch (e) {
    parentPort.postMessage({ id: m.id, error: String((e && e.message) || e) });
  }
});
parentPort.postMessage('ready');
