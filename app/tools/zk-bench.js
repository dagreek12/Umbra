#!/usr/bin/env node
// @ts-check
'use strict';
/**
 * How long a private payment's proof takes to make and to check, in both forms of proof
 * (src/zk/proof.js), for every number of notes a payment can spend. One thread, the
 * WebAssembly kernels where this runtime has them. Checking time is the median of single checks.
 *
 *   node tools/zk-bench.js [--runs 10] [--notes 0,1,2,4,8]
 */
const nodeCrypto = require('crypto');
const T = require('../src/zk/transfer');
const K = require('../src/zk/keccak');

const arg = (k, d) => {
  const i = process.argv.indexOf('--' + k);
  return i > 0 ? process.argv[i + 1] : d;
};
const RUNS = Math.max(1, +arg('runs', 10));
const SHAPES = String(arg('notes', '0,1,2,4,8')).split(',').map(Number);
const rnd = (k) => nodeCrypto.randomBytes(k);
const ms = (t) => Number(process.hrtime.bigint() - t) / 1e6;

function one(nIn, form) {
  const st = new T.Transfer({ seg: 4, ringBits: 14, nIn, form });
  const notes = Array.from({ length: nIn }, () => {
    const sk = rnd(32),
      rho = rnd(32),
      r = rnd(32),
      value = 100;
    return { sk, value, rho, r, cm: T.commitmentOf(value, T.ownerOf(sk), rho, r) };
  });
  const rings = notes.map((x, i) => {
    const g = rnd(st.ringSize * 32);
    x.cm.copy(g, (5 + i) * 32);
    return g;
  });
  const anchor = nIn ? undefined : rnd(32);
  const args = {
    inputs: notes.map((x, i) => ({ ...x, index: 5 + i })),
    outputs: [
      { value: 100 * nIn + 1, owner: T.ownerOf(rnd(32)) },
      { value: 0, owner: T.ownerOf(rnd(32)) },
    ],
    rings,
    pin: 1,
    anchor,
    message: Buffer.from('bench'),
    entropy: undefined,
    unsafe: undefined,
  };
  let res = T.proveTransfer(st, args); // (warm-up)
  let t = process.hrtime.bigint();
  const proveRuns = Math.max(1, Math.ceil(RUNS / 3));
  for (let i = 0; i < proveRuns; i++) res = T.proveTransfer(st, args);
  const prove = ms(t) / proveRuns;
  const check = { rings, nf: res.nf, cm: res.cm, pin: 1, pout: 0, anchor, message: args.message, proof: res.proof };
  if (!T.verifyTransfer(st, check)) throw new Error('a proof did not verify');
  // the median of single checks: steadier than the mean on a shared machine
  const each = [];
  for (let i = 0; i < RUNS; i++) {
    t = process.hrtime.bigint();
    T.verifyTransfer(st, check);
    each.push(ms(t));
  }
  each.sort((x, y) => x - y);
  return { bytes: res.proof.length, prove, verify: each[each.length >> 1] };
}

console.log(`Node ${process.version}, hashing ${K.hashMode()}, kernel ${K.kernelMode()}; ${RUNS} checks per row\n`);
console.log('notes | form | proof bytes | make (ms) | check (ms) | check vs form 1');
for (const n of SHAPES) {
  const a = one(n, 1),
    b = one(n, 2);
  const row = (f, r, rel) =>
    console.log(
      `${String(n).padStart(5)} | ${f}    | ${r.bytes.toLocaleString('en-US').padStart(11)} | ${r.prove.toFixed(0).padStart(9)} | ${r.verify.toFixed(1).padStart(10)} | ${rel}`,
    );
  row(1, a, '');
  row(2, b, `${((100 * b.verify) / a.verify).toFixed(0)}%`);
}
