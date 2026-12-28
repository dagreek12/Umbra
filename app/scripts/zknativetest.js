#!/usr/bin/env node
// @ts-check
'use strict';
/**
 * The native proof checker (src/zk/native/zkfast.c) against the JavaScript reference:
 *
 *   1. field multiplications in GF(2^128), on random values
 *   2. every native step on real proofs of both forms and every size: the columns and the
 *      commitment to the trees, the consistency hash, the rows and rows / Delta
 *   3. the verdicts on proofs with one bit changed anywhere and on changed public inputs, with the
 *      native code and without it (in a second process with UMBRA_ZK_NATIVE=0): the same, and only
 *      the unchanged proofs accepted
 *
 * Where the native checker is not built or can't be used here it says so and checks only that
 * proofs are still checked without it. On a Linux x86-64 build machine (CI) it must be there.
 *
 *     node scripts/zknativetest.js [--flips 100]
 */
const assert = require('assert');
const crypto = require('crypto');
const path = require('path');
const { spawnSync } = require('child_process');
const T = require('../src/zk/transfer');
const P = require('../src/zk/proof');
const G = require('../src/zk/gf128');
const N = require('../src/zk/native');

const argv = process.argv.slice(2);
const flips = Number(argv[argv.indexOf('--flips') + 1]) || 100;
const B = (a) => Buffer.from(a.buffer, a.byteOffset, a.byteLength);
const rnd = (k) => crypto.randomBytes(k);
let n = 0;
const ok = (t) => console.log(`  ✓ ${++n}. ${t}`);

/** A proof of a payment with nIn places (0: coins moved in), of the given form. */
function makeProof(nIn, form) {
  const st = new T.Transfer({ seg: 4, ringBits: 14, nIn, form });
  const notes = Array.from({ length: nIn }, () => {
    const sk = rnd(32),
      rho = rnd(32),
      r = rnd(32);
    return { sk, value: 100, rho, r, cm: T.commitmentOf(100, T.ownerOf(sk), rho, r) };
  });
  const rings = notes.map((x, i) => {
    const g = rnd(st.ringSize * 32);
    x.cm.copy(g, (5 + i) * 32);
    return g;
  });
  const anchor = nIn ? undefined : rnd(32);
  /** @type {any} */
  const args = {
    inputs: notes.map((x, i) => ({ ...x, index: 5 + i })),
    outputs: [
      { value: 100 * nIn + 1, owner: T.ownerOf(rnd(32)) },
      { value: 0, owner: T.ownerOf(rnd(32)) },
    ],
    rings,
    pin: 1,
    anchor,
    message: Buffer.from('b'),
  };
  const res = T.proveTransfer(st, args);
  return { nIn, form, rings, nf: res.nf, cm: res.cm, anchor, proof: res.proof };
}

/** Verdicts on changed copies of the cases, the same in every process (a fixed sequence). */
function verdicts(cases) {
  let seed = 12345;
  const R = (k) => (seed = (seed * 48271) % 2147483647) % k;
  const out = [];
  for (const c of cases) {
    const st = new T.Transfer({ seg: 4, ringBits: 14, nIn: c.nIn, form: c.form });
    const pub = { rings: c.rings, nf: c.nf, cm: c.cm, pin: 1, pout: 0, anchor: c.anchor, message: Buffer.from('b') };
    out.push(T.verifyTransfer(st, { ...pub, proof: c.proof }));
    for (let i = 0; i < flips; i++) {
      const p = Buffer.from(c.proof);
      p[R(p.length)] ^= 1 << R(8);
      out.push(T.verifyTransfer(st, { ...pub, proof: p }));
    }
    for (let i = 0; i < 20; i++) {
      const q = {
        ...pub,
        rings: pub.rings.map((r) => Buffer.from(r)),
        cm: pub.cm.map((x) => Buffer.from(x)),
        nf: pub.nf.map((x) => Buffer.from(x)),
      };
      const w = R(5);
      if (w === 0 && q.rings.length) {
        const r = q.rings[R(q.rings.length)];
        r[R(r.length)] ^= 1 << R(8);
      } else if (w === 1 && q.nf.length) q.nf[0][R(32)] ^= 1;
      else if (w === 2) q.cm[R(2)][R(32)] ^= 1 << R(8);
      else if (w === 3) q.pin = 2;
      else q.message = Buffer.from('c');
      out.push(T.verifyTransfer(st, { ...q, proof: c.proof }));
    }
  }
  return out.map((x) => (x ? 1 : 0)).join('');
}
const enc = (cases) =>
  JSON.stringify(
    cases.map((c) => ({
      ...c,
      rings: c.rings.map((r) => r.toString('base64')),
      nf: c.nf.map((x) => x.toString('base64')),
      cm: c.cm.map((x) => x.toString('base64')),
      anchor: c.anchor && c.anchor.toString('base64'),
      proof: c.proof.toString('base64'),
    })),
  );
const dec = (s) =>
  JSON.parse(s).map((c) => {
    const b = (x) => Buffer.from(x, 'base64');
    return {
      ...c,
      rings: c.rings.map(b),
      nf: c.nf.map(b),
      cm: c.cm.map(b),
      anchor: c.anchor && b(c.anchor),
      proof: b(c.proof),
    };
  });

// the second process: verdicts without the native code, on the cases read from stdin
if (argv[0] === '--verdicts') {
  const input = require('fs').readFileSync(0, 'utf8');
  process.stdout.write(verdicts(dec(input)));
  process.exit(0);
}

console.log('Native proof checker against the reference\n');
const Z = N.native();
const mustHave =
  !!process.env.CI && process.platform === 'linux' && process.arch === 'x64' && process.env.UMBRA_ZK_NATIVE !== '0';
if (!Z) {
  console.log(`  (no native checker here: ${N.why()})`);
  assert.ok(!mustHave, `a Linux x86-64 build machine must have the native checker (${N.why()})`);
  const c = makeProof(1, 2);
  const st = new T.Transfer({ seg: 4, ringBits: 14, nIn: 1, form: 2 });
  const pub = { rings: c.rings, nf: c.nf, cm: c.cm, pin: 1, pout: 0, message: Buffer.from('b') };
  assert.ok(T.verifyTransfer(st, { ...pub, proof: c.proof }));
  const bad = Buffer.from(c.proof);
  bad[bad.length >> 1] ^= 1;
  assert.ok(!T.verifyTransfer(st, { ...pub, proof: bad }));
  ok('without it, proofs are checked as before: a good one is accepted and a changed one refused');
  console.log('\nAll native checks passed (the native checker is not used on this computer).');
  process.exit(0);
}

for (let i = 0; i < 5000; i++) {
  const x = rnd(16),
    y = rnd(16);
  const X = new Int32Array(4),
    Y = new Int32Array(4),
    R = new Int32Array(4);
  B(X).set(x);
  B(Y).set(y);
  G.mul(X, 0, Y, 0, R, 0);
  assert.ok(B(R).equals(Z.mul(x, y)), `multiplication ${i}`);
}
ok('5,000 multiplications in GF(2^128): the same as the reference');

const I = P._internals;
const u32 = (a) => Buffer.from(Uint32Array.from(a).buffer);
const all = [];
for (const form of [1, 2])
  for (const nIn of [0, 1, 2, 4, 8]) {
    const c = makeProof(nIn, form);
    all.push(c);
    const st = new T.Transfer({ seg: 4, ringBits: 14, nIn, form });
    const { W, Lpad, rowsN, S } = P.shape(st);
    const proof = c.proof;
    let o = 4;
    const iv = proof.subarray(o, (o += 16));
    const corrB = proof.subarray(o, (o += (S.tau - 1) * W * 4));
    o += 32;
    const dB = proof.subarray(o, (o += Lpad / 8));
    o += st.degree * 16;
    const pdOff = o;
    o += S.openBytes;
    const chall3 = proof.subarray(o, o + 16);
    const corr = new Int32Array((S.tau - 1) * W);
    B(corr).set(corrB);
    const js = I.reconstruct(S, iv, chall3, proof, pdOff, corr, W);
    const deltas = [],
      opens = [];
    for (let t = 0; t < S.tau; t++) {
      deltas.push(I.deltaOf(S, chall3, t));
      opens.push(pdOff + I.openAt(S, t));
    }
    const tags = Buffer.concat([S.T_NODE, S.T_LEAF, S.T_PRG, S.T_TREE, S.T_HCOM]);
    const aes = S.aes && W * 4 >= 4096 ? 1 : 0;
    const [cols, hcom] = Z.reconstruct(
      proof,
      iv,
      W * 4,
      aes,
      u32(S.ks),
      u32(S.base),
      u32(deltas),
      u32(opens),
      Buffer.from(corrB),
      tags,
    );
    assert.ok(cols.equals(B(js.cols)), `columns, form ${form}, ${nIn} places`);
    assert.ok(hcom.equals(js.hcom), `tree commitment, form ${form}, ${nIn} places`);
    const r = rnd(16),
      r2 = rnd(16);
    const R1 = new Int32Array(4),
      R2 = new Int32Array(4);
    B(R1).set(r);
    B(R2).set(r2);
    const tr = G.makeTable(R1, 0),
      tr2 = G.makeTable(R2, 0);
    const vt = new Int32Array(128 * 8);
    for (let k = 0; k < 128; k++) I.uhash(tr, tr2, js.cols, k * W, W, vt, k * 8);
    assert.ok(Z.uhash(cols, W * 4, r, r2).equals(B(vt)), `consistency hash, form ${form}, ${nIn} places`);
    const rowsJ = I.rowsFromCols(js.cols, W, rowsN);
    const Delta = G.fromBytes(chall3, 0);
    const dW = new Int32Array(Lpad >> 5);
    B(dW).set(dB);
    for (let i = 0; i < Lpad; i++) if ((dW[i >> 5] >>> (i & 31)) & 1) G.add(rowsJ, 4 * i, Delta, 0);
    const eps = new Int32Array(4);
    G.inv(Delta, 0, eps, 0);
    const te = G.makeTable(eps, 0);
    const NN = new Int32Array(Lpad * 4);
    for (let i = 0; i < Lpad * 4; i += 4) G.mulTab(te, rowsJ, i, NN, i);
    const [rowsZ, NZ] = Z.rows(cols, W * 4, rowsN, Buffer.from(dB), B(Delta), B(eps));
    assert.ok(rowsZ.equals(B(rowsJ)) && NZ.equals(B(NN)), `rows, form ${form}, ${nIn} places`);
  }
ok(
  'on proofs of both forms with 0, 1, 2, 4 and 8 places, every native step gives the same bytes: columns, tree commitment, consistency hash, rows and rows / Delta',
);

const cases = all.filter((c) => c.form === 2 && c.nIn <= 2).concat(all.filter((c) => c.form === 1 && c.nIn === 2));
const mine = verdicts(cases);
const other = spawnSync(process.execPath, [__filename, '--verdicts', '--flips', String(flips)], {
  input: enc(cases),
  env: { ...process.env, UMBRA_ZK_NATIVE: '0', UMBRA_ZK_KERNEL: 'wasm' },
  cwd: path.join(__dirname, '..'),
  maxBuffer: 1 << 20,
  encoding: 'utf8',
});
assert.equal(other.status, 0, String(other.stderr));
assert.equal(mine.length, other.stdout.length);
assert.equal(mine, other.stdout, 'the same verdicts with and without the native code');
const per = flips + 21;
const accepted = [...mine].flatMap((v, i) => (v === '1' ? [i] : []));
assert.deepEqual(
  accepted,
  cases.map((_, k) => k * per),
  'only the unchanged proofs are accepted',
);
ok(
  `${mine.length} checks of changed proofs and public inputs: the same verdicts with and without the native code, and only the ${cases.length} unchanged proofs accepted`,
);
console.log(`\nAll native checks passed (${N.why() || 'native checker in use'}).`);
