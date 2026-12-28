'use strict';
/**
 * Tests for private payments: the zero-knowledge proof system (src/zk), the chain's rules
 * (core/shielded.js), the wallet (core/shielded-wallet.js), a full node's store of payment
 * records (core/shielded-node.js) and what a light wallet accepts from nodes
 * (light/shielded.js).
 *
 *   node scripts/zktest.js            everything (about three minutes)
 *   node scripts/zktest.js --quick    skips the slowest forged-witness cases
 *   node scripts/zktest.js --full     also changes every single byte of a proof in turn (minutes more)
 *
 * The proof system is tested from the bottom up: field arithmetic against a bit-by-bit
 * reference, Keccak in its three forms against OpenSSL, the tag correlation the whole
 * scheme rests on, then proofs: honest ones verify; a prover that skips its own checks and
 * breaks any single rule is refused; any change to a finished proof or to what it was made
 * for is refused.
 */
const assert = require('assert');
const nodeCrypto = require('crypto');
const G = require('../src/zk/gf128');
const K = require('../src/zk/keccak');
const P = require('../src/zk/proof');
const T = require('../src/zk/transfer');
const fs = require('fs');
const os = require('os');
const path = require('path');
const C = require('../src/core/crypto');
const {
  Chain,
  State,
  MemoryStore,
  PARAMS,
  DECIMALS,
  signTx,
  signVote,
  txWeight,
  shieldedUnits,
  verifyStateProof,
  verifyAbsence,
} = require('../src/core/chain');
const U = require('../src/core/upgrades');
const SH = require('../src/core/shielded');
const HD = require('../src/core/hd');
const { encodeAddress, decodeAddress, sealNote, openNote, MEMO_MAX } = require('../src/core/shielded-wallet');
const { newKeypair } = require('../src/core/wallet');

const quick = process.argv.includes('--quick');
const full = process.argv.includes('--full');
// SHA3-256 of the proofs made in the known-answer checks below (UMBRA_ZK_KAT=print shows them)
const KNOWN_ANSWER = 'b2aa12b8c45585e84fcafafa12f3b0b724ed157ca5d67e91edc3da7355d84ea5';
const KNOWN_ANSWER_4 = '5efe8ec551484d77f3d48376bad3799dc30e61df4aff714753a85b45658fa3cf';
const KNOWN_ANSWER_8 = '92d9d621197bb8b8bf27808d552e5d1f3a0ca882a97b8b63c6bd7c2124dcf632';
const KNOWN_ANSWER_0 = '17a53b57d580323a4e9e9ef5e559fc03e504c155678d618dd7a5e9bb577f0e82';
const KNOWN_ANSWER_1 = '33d2a49bbdb8cbbea8cbb1f9c631b49786e3062286ed2776c469ecbe525a1601';
const KNOWN_ANSWER_FORM2 = 'b432bf8edf96125341b3b343b216c08e1ac8c0f759fd5e2e6c019344cddf0c8e';
let n = 0;
const ok = (msg) => console.log(`  ✓ ${++n}. ${msg}`);
// A wait inside the wallet doesn't keep a process open, so a test that waits on one for ever
// would end the run quietly. That must count as a failure, not as success.
let finished = false;
process.on('exit', (code) => {
  if (code === 0 && !finished) {
    console.error(
      `\nThe run ended after check ${n} without finishing: a step is waiting for something that never happens.`,
    );
    process.exitCode = 1;
  }
});
const rnd = (k) => nodeCrypto.randomBytes(k);
/** A challenge for a form of proof: 16 random bytes, the bits it must have zero cleared. */
const challOf = (S) => {
  const c = rnd(16);
  for (let b = 128 - S.grind; b < 128; b++) c[b >> 3] &= ~(1 << (b & 7));
  return c;
};
/** Every tree's opening for that challenge, and the corrections that make all trees use tree 0's mask. */
const openAll = (S, c, chall) =>
  Buffer.concat(
    Array.from({ length: S.tau }, (_, t) => P._internals.open(c, t, P._internals.deltaOf(S, chall, t), S.ks[t])),
  );
const corrOf = (S, c, W) => {
  const corr = new Int32Array((S.tau - 1) * W);
  for (let t = 1; t < S.tau; t++) for (let w = 0; w < W; w++) corr[(t - 1) * W + w] = c.us[0][w] ^ c.us[t][w];
  return corr;
};
const ms = () => Number(process.hrtime.bigint()) / 1e6;
const el = () => G.fromBytes(rnd(16), 0);

/* ---------- reference GF(2^128) arithmetic on BigInt ---------- */
const POLY = (1n << 128n) | 0x87n;
const big = (A, i = 0) => {
  let x = 0n;
  for (let w = 3; w >= 0; w--) x = (x << 32n) | BigInt(A[i + w] >>> 0);
  return x;
};
function bigMul(a, b) {
  let r = 0n;
  for (let i = 127n; i >= 0n; i--) {
    r <<= 1n;
    if (r >> 128n) r ^= POLY;
    if ((b >> i) & 1n) r ^= a;
  }
  return r;
}

/* ---------- a small statement, to test the proof system on its own ---------- */
/**
 * 200 committed bits. Bits 0-63 are free; bits 64-127 are w[64+i] = w[i] w[i+1] + w[i+7]
 * (indices mod 64); bit 128 is the product of bits 0-4 (degree 5); bits 0-15 equal the
 * public input; and one field-valued rule: w[129] * (g * pack(w[136..199]) + g^2 * pack(public)) = 0
 * with g a challenge, so with w[129] = 1 bits 136-199 must be g * the public value.
 */
class Toy {
  constructor() {
    this.L = 200;
    this.degree = 5;
    this.id = Buffer.from('umbra-zk1/test/toy');
  }
  digest(pub) {
    return K.sha3([pub.head, pub.tail]);
  }
  prepare(pub, coef) {
    return { head: pub.head, g: coef(), tail: G.fromBytes(Buffer.concat([pub.tail, Buffer.alloc(8)]), 0) };
  }
  eval(N, prep, b) {
    const x = new Int32Array(12);
    for (let i = 0; i < 64; i++) {
      G.mul(N, 4 * i, N, 4 * ((i + 1) % 64), x, 0);
      G.add(x, 0, N, 4 * ((i + 7) % 64));
      G.add(x, 0, N, 4 * (64 + i));
      b.bit(x, 0);
    }
    x.set(N.subarray(0, 4));
    for (let i = 1; i < 5; i++) G.mul(x, 0, N, 4 * i, x, 0);
    G.add(x, 0, N, 4 * 128);
    b.bit(x, 0);
    for (let i = 0; i < 16; i++) {
      x.set(N.subarray(4 * i, 4 * i + 4));
      x[0] ^= (prep.head[i >> 3] >> (i & 7)) & 1;
      b.bit(x, 0);
    }
    x.fill(0);
    for (let t = 63; t >= 0; t--) {
      G.mulX(x, 0);
      G.add(x, 0, N, 4 * (136 + t));
    }
    G.add(x, 0, prep.tail, 0);
    G.mul(x, 0, prep.g, 0, x, 0);
    G.mul(x, 0, N, 4 * 129, x, 0);
    b.field(x, 0);
  }
  witness(pub, free) {
    const w = new Uint8Array(this.L);
    for (let i = 0; i < 64; i++) w[i] = i < 16 ? (pub.head[i >> 3] >> (i & 7)) & 1 : free[i] & 1;
    for (let i = 0; i < 64; i++) w[64 + i] = (w[i] & w[(i + 1) % 64]) ^ w[(i + 7) % 64];
    w[128] = w[0] & w[1] & w[2] & w[3] & w[4];
    w[129] = 1;
    for (let t = 0; t < 64; t++) w[136 + t] = (pub.tail[t >> 3] >> (t & 7)) & 1;
    return w;
  }
}

(async () => {
  await C.init();
  console.log(
    `Zero-knowledge proof tests (hashing: ${K.hashMode()}; signatures and key exchange: ${C.provider().name})\n`,
  );

  /* 1. field */
  {
    for (let i = 0; i < 2000; i++) {
      const a = el(),
        b = el(),
        r = new Int32Array(4);
      G.mul(a, 0, b, 0, r, 0);
      const want = bigMul(big(a), big(b));
      assert.equal(big(r), want);
      const tab = G.makeTable(b, 0);
      G.mulTab(tab, a, 0, r, 0);
      assert.equal(big(r), want);
      const x = Int32Array.from(a);
      G.mulX(x, 0);
      assert.equal(big(x), bigMul(big(a), 2n));
      if (i < 50) {
        G.inv(a, 0, r, 0);
        G.mul(r, 0, a, 0, r, 0);
        assert.equal(big(r), 1n);
        G.mul(a, 0, b, 0, a, 0); // the result may overwrite an operand
        assert.equal(big(a), want);
      }
    }
    for (const [a, b] of [
      [0n, 5n],
      [1n, (1n << 128n) - 1n],
      [(1n << 128n) - 1n, (1n << 128n) - 1n],
      [1n << 127n, 2n],
    ]) {
      const A = new Int32Array(4),
        B = new Int32Array(4),
        R = new Int32Array(4);
      for (let w = 0; w < 4; w++) {
        A[w] = Number((a >> BigInt(32 * w)) & 0xffffffffn) | 0;
        B[w] = Number((b >> BigInt(32 * w)) & 0xffffffffn) | 0;
      }
      G.mul(A, 0, B, 0, R, 0);
      assert.equal(big(R), bigMul(a, b));
    }
    ok('GF(2^128): multiplication, table multiplication, times-X and inverse agree with a bit-by-bit reference');
  }

  /* 2. Keccak */
  {
    for (let i = 0; i < 150; i++) {
      const m = rnd(nodeCrypto.randomInt(0, 700));
      const len = nodeCrypto.randomInt(1, 1500);
      const parts = [m.subarray(0, m.length >> 1), m.subarray(m.length >> 1)];
      const ref = (alg, o) => nodeCrypto.createHash(alg, o).update(m).digest();
      for (const [name, h] of [
        ['selected', (rate, sfx, out) => (sfx === 6 ? K.sha3(parts) : K.xof(rate === 168 ? 128 : 256, parts, out))],
        ['JavaScript', (rate, sfx, out) => K.spongeJs(rate, sfx, parts, out)],
      ]) {
        assert.ok(h(136, 6, 32).equals(ref('sha3-256')), name + ' SHA3-256');
        assert.ok(h(168, 0x1f, len).equals(ref('shake128', { outputLength: len })), name + ' SHAKE128');
        assert.ok(h(136, 0x1f, len).equals(ref('shake256', { outputLength: len })), name + ' SHAKE256');
      }
    }
    // the same permutation on single bits and on field elements, in segments
    for (let i = 0; i < 20; i++) {
      const m = rnd(nodeCrypto.randomInt(0, 136));
      const S = new Uint8Array(1600);
      for (let p = 0; p < m.length; p++) for (let b = 0; b < 8; b++) S[8 * p + b] = (m[p] >> b) & 1;
      S[8 * m.length + 1] ^= 1;
      S[8 * m.length + 2] ^= 1;
      S[1087] ^= 1;
      const F = new Int32Array(6400),
        F2 = new Int32Array(6400);
      for (let j = 0; j < 1600; j++) F[4 * j] = S[j];
      K.roundsBits(S, 0, 24);
      const out = Buffer.alloc(32);
      for (let j = 0; j < 256; j++) out[j >> 3] |= S[j] << (j & 7);
      assert.ok(out.equals(nodeCrypto.createHash('sha3-256').update(m).digest()));
      let R = K.roundsField(F, F2, 0, 4);
      R = K.roundsField(R, R === F ? F2 : F, 4, 20);
      R = K.roundsField(R, R === F ? F2 : F, 20, 24, 256);
      for (let j = 0; j < 256; j++)
        assert.ok(R[4 * j] === S[j] && !R[4 * j + 1] && !R[4 * j + 2] && !R[4 * j + 3], 'field rounds');
    }
    ok(
      `Keccak: SHA3-256, SHAKE128 and SHAKE256 (the ${K.hashMode()} path and the JavaScript one) match OpenSSL; the bit and field-element round functions compute the same hash`,
    );
  }

  /* 3. the tag correlation: what the verifier rebuilds is q = v + u * Delta */
  for (const S of [P.SCHEMES[1], P.SCHEMES[2]]) {
    const I = P._internals;
    const W = 16; // 512-bit strings
    const iv = rnd(16);
    const c = I.commit(S, iv, rnd(16), W);
    const delta = challOf(S);
    const proof = openAll(S, c, delta);
    const corr = corrOf(S, c, W);
    const r = I.reconstruct(S, iv, delta, proof, 0, corr, W);
    assert.ok(r.hcom.equals(c.hcom), 'the rebuilt commitments hash to the same value');
    const v = I.rowsFromCols(c.cols, W, W * 32),
      q = I.rowsFromCols(r.cols, W, W * 32);
    const D = G.fromBytes(delta, 0);
    for (let i = 0; i < W * 32; i++) {
      const want = Int32Array.from(v.subarray(4 * i, 4 * i + 4));
      if ((c.us[0][i >> 5] >>> (i & 31)) & 1) G.add(want, 0, D, 0);
      assert.ok(G.eq(q, 4 * i, want, 0), `form ${S.v}, row ${i}`);
    }
    // a wrong opening (one sibling seed changed) no longer matches the commitment
    proof[5] ^= 1;
    assert.ok(!I.reconstruct(S, iv, delta, proof, 0, corr, W).hcom.equals(c.hcom));
  }
  {
    const I = P._internals;
    // transpose
    const A = new Int32Array(32).map(() => nodeCrypto.randomInt(0, 2 ** 32) | 0),
      B = A.slice();
    I.transpose32(B);
    for (let i = 0; i < 32; i++) for (let j = 0; j < 32; j++) assert.equal((B[i] >>> j) & 1, (A[j] >>> i) & 1);
    ok(
      'commitment trees (both forms: 16 trees of 256 leaves, or 17 of 256 and 128 with Delta 8 bits short): opening all but one leaf per tree gives the verifier exactly q = v + u * Delta for every bit, and a changed opening no longer matches',
    );
  }

  /* the WebAssembly kernel (two SHAKE128 streams side by side, and the row sums) against the JavaScript path */
  {
    const I = P._internals;
    const kn = K.kernel();
    const same = (a, b) =>
      Buffer.from(a.buffer, a.byteOffset, a.byteLength).equals(Buffer.from(b.buffer, b.byteOffset, b.byteLength));
    let trees = 0;
    if (kn) {
      // rows shorter than a SHAKE block, of a block and a half, and of several blocks
      for (const S of [P.SCHEMES[1], P.SCHEMES[2]])
        for (const W of [4, 16, 44, 64, 212]) {
          const iv = rnd(16),
            root = rnd(16);
          const a = I.commit(S, iv, root, W);
          kn.layout(W * 4);
          const b = I.commitK(S, kn, iv, root, W);
          assert.ok(same(a.cols, b.cols) && a.hcom.equals(b.hcom), `commit, ${W} words`);
          for (let t = 0; t < S.tau; t++)
            assert.ok(
              same(a.us[t], b.us[t]) && a.trees[t].equals(b.trees[t]) && a.coms[t].equals(b.coms[t]),
              `tree ${t}`,
            );
          const corr = corrOf(S, a, W);
          // the hidden leaf first, last and anywhere
          const top = Buffer.alloc(16, 255);
          for (let b = 128 - S.grind; b < 128; b++) top[b >> 3] &= ~(1 << (b & 7));
          for (const delta of [
            Buffer.alloc(16),
            top,
            challOf(S),
            Buffer.from(Array.from({ length: 16 }, (_, t) => (t < 15 || !S.grind ? 1 << (t % 8) : 0))),
          ]) {
            const proof = openAll(S, a, delta);
            const r1 = I.reconstruct(S, iv, delta, proof, 0, corr, W);
            kn.layout(W * 4);
            const r2 = I.reconstructK(S, kn, iv, delta, proof, 0, corr, W);
            assert.ok(
              same(r1.cols, r2.cols) && r1.hcom.equals(r2.hcom) && r1.hcom.equals(a.hcom),
              `form ${S.v}: reconstruct, ${W} words`,
            );
            proof[5 + 16 * 3] ^= 1; // a wrong opening is a wrong opening on both paths
            kn.layout(W * 4);
            const bad = I.reconstructK(S, kn, iv, delta, proof, 0, corr, W);
            assert.ok(bad.hcom.equals(I.reconstruct(S, iv, delta, proof, 0, corr, W).hcom) && !bad.hcom.equals(a.hcom));
            trees += S.tau;
          }
          kn.wipe();
          assert.ok(
            kn.m.subarray(512, kn.end).every((x) => x === 0),
            'nothing of a proof stays in the kernel memory',
          );
        }
    }
    // the field kernel: Keccak rounds on field elements, single multiplications, the ring lookup
    const fk = K.fieldKernel();
    let fieldRounds = 0;
    if (fk) {
      const ri = () => nodeCrypto.randomInt(0, 2 ** 32) | 0;
      for (const [from, to, only] of [
        [0, 4, 0],
        [8, 12, 0],
        [20, 24, 256],
        [0, 24, 0],
        [3, 4, 0],
        [22, 24, 1],
        [5, 10, 1600],
      ]) {
        const S0 = new Int32Array(6400).map(ri);
        fk.A.set(S0);
        const got = fk.rounds(from, to, only);
        const want = K.roundsField(S0.slice(), new Int32Array(6400), from, to, only);
        const n = only ? only * 4 : 6400;
        assert.ok(same(got.subarray(0, n), want.subarray(0, n)), `field rounds ${from}-${to}`);
        fieldRounds += to - from;
      }
      // elements that are 0 or 1 stay 0 or 1: the field rounds compute the bit rounds
      const bits = Uint8Array.from({ length: 1600 }, () => nodeCrypto.randomInt(2));
      fk.A.fill(0);
      for (let i = 0; i < 1600; i++) fk.A[4 * i] = bits[i];
      const outF = fk.rounds(0, 24);
      K.roundsBits(bits, 0, 24);
      for (let i = 0; i < 1600; i++)
        assert.ok(outF[4 * i] === bits[i] && !outF[4 * i + 1] && !outF[4 * i + 2] && !outF[4 * i + 3], 'bits');
      // the ring lookup: the entry at a position, found by folding the table with the position's bits
      const size = 256;
      fk.rings(size);
      const table = new Int32Array(size * 4).map(ri);
      for (const pos of [0, 1, 77, 255]) {
        fk.Y[0].set(table);
        const bit = new Int32Array(4);
        for (let b = 0, len = size >> 1; b < 8; b++, len >>= 1) {
          bit[0] = (pos >> b) & 1;
          fk.foldRing(0, b === 0, len, bit, 0);
        }
        assert.ok(same(fk.F.subarray(0, 4), table.subarray(4 * pos, 4 * pos + 4)), `ring entry ${pos}`);
        assert.ok(same(fk.Y[0], table), 'the table is left as it was');
      }
      fk.rings(1 << 14);
      fk.wipe();
    }
    // whole proofs: the same bytes and the same verdicts with and without it
    const toy = new Toy();
    const pub = { head: rnd(2), tail: rnd(8) };
    const msg = Buffer.from('kernel');
    const w = toy.witness(pub, rnd(64));
    const e = rnd(32);
    const p1 = P.prove(toy, pub, w, msg, { entropy: e }),
      p2 = P.prove(toy, pub, w, msg, { entropy: e, noKernel: true });
    assert.ok(p1.equals(p2), 'the kernel changes no byte of a proof');
    assert.ok(P.verify(toy, pub, p1, msg) && P.verify(toy, pub, p1, msg, { noKernel: true }));
    for (let i = 0; i < p1.length; i += 53) {
      const bad = Buffer.from(p1);
      bad[i] ^= 1 << (i % 8);
      assert.ok(
        !P.verify(toy, pub, bad, msg) && !P.verify(toy, pub, bad, msg, { noKernel: true }),
        `changed byte ${i}`,
      );
    }
    ok(
      kn && fk
        ? `the WebAssembly kernels give the JavaScript path's results exactly: two SHAKE128 streams at once and the row sums (${trees} trees rebuilt both ways for five row lengths), Keccak on field elements (${fieldRounds} rounds on random states, and the bit rounds), the ring lookup; whole proofs byte for byte, the same verdict on changed proofs; nothing of a proof stays in their memory`
        : `this runtime runs ${kn ? 'only the hashing kernel' : fk ? 'only the field kernel' : 'neither WebAssembly kernel'}: the rest is JavaScript (the same proofs, slower)`,
    );
  }

  /* 4. the proof system on a small statement */
  {
    const toy = new Toy();
    const pub = { head: rnd(2), tail: rnd(8) };
    const msg = Buffer.from('message');
    const w = toy.witness(pub, rnd(64));
    const proof = P.prove(toy, pub, w, msg);
    assert.equal(proof.length, P.shape(toy).size);
    assert.ok(P.verify(toy, pub, proof, msg));
    assert.ok(!P.verify(toy, pub, proof, Buffer.from('messagf')), 'another message');
    assert.ok(!P.verify(toy, { head: pub.head, tail: rnd(8) }, proof, msg), 'another public input');
    assert.ok(!P.verify(toy, pub, proof.subarray(0, proof.length - 1), msg), 'truncated');
    assert.ok(!P.verify(toy, pub, Buffer.concat([proof, Buffer.alloc(1)]), msg), 'extended');
    assert.ok(!P.verify(toy, pub, 'not a proof', msg));
    // two proofs of the same thing share nothing but their size
    const again = P.prove(toy, pub, w, msg);
    assert.ok(!again.equals(proof) && again.length === proof.length && P.verify(toy, pub, again, msg));
    // the same randomness gives the same proof (so a recorded proof can pin the format)
    const e = Buffer.alloc(32, 7);
    assert.ok(P.prove(toy, pub, w, msg, { entropy: e }).equals(P.prove(toy, pub, w, msg, { entropy: e })));
    // every part matters: flip one bit in every 11th byte, and in the first and last byte of each field
    // (--full flips a bit in every byte, which takes a few minutes)
    const sh = P.shape(toy);
    const fields = [4, 16, (P.TAU - 1) * sh.W * 4, 32, sh.Lpad / 8, sh.d * 16, P.TAU * P._internals.PDECOM, 16];
    const edges = new Set();
    for (let o = 0, i = 0; i < fields.length; o += fields[i++]) edges.add(o).add(o + fields[i] - 1);
    assert.equal(Math.max(...edges), proof.length - 1);
    let flipped = 0;
    for (let i = 0; i < proof.length; i++) {
      if (!full && i % 11 && !edges.has(i)) continue;
      const bad = Buffer.from(proof);
      bad[i] ^= 1 << (i % 8);
      assert.ok(!P.verify(toy, pub, bad, msg), `changed byte ${i} still verified`);
      flipped++;
    }
    // a prover that breaks one rule: each kind of constraint is enforced on its own
    assert.throws(
      () =>
        P.prove(
          toy,
          pub,
          Uint8Array.from(w, (b, i) => (i === 70 ? b ^ 1 : b)),
          msg,
        ),
      /does not satisfy/,
    );
    const broken = (i) => {
      const bad = Uint8Array.from(w);
      bad[i] ^= 1;
      return P.verify(toy, pub, P.prove(toy, pub, bad, msg, { unsafe: true }), msg);
    };
    assert.ok(!broken(70), 'an AND gate');
    assert.ok(!broken(128), 'the degree-5 product');
    assert.ok(!broken(3), 'a public input bit');
    assert.ok(!broken(150), 'the field-valued rule');
    assert.ok(!broken(30), 'a free bit that gates depend on');
    // bits no rule reads are free: the proof still verifies
    assert.ok(broken(131));
    // with the gate bit off, the field-valued rule doesn't bind
    {
      const w2 = Uint8Array.from(w);
      w2[129] = 0;
      w2[150] ^= 1;
      assert.ok(P.verify(toy, pub, P.prove(toy, pub, w2, msg), msg));
    }
    ok(
      `proofs on a small statement: honest proofs verify; ${flipped} single-bit changes spread over every field of the proof, another message or public input are refused; breaking any one rule (an AND gate, a degree-5 product, a public bit, a field-valued rule) is refused`,
    );
  }

  /* 5. the private-payment statement */
  const stmt = new T.Transfer({ seg: 4, ringBits: 14 });
  const N = stmt.ringSize;
  const note = (sk, value) => {
    const rho = rnd(32),
      r = rnd(32);
    return { sk, value, rho, r, cm: T.commitmentOf(value, T.ownerOf(sk), rho, r) };
  };
  const ringWith = (cm, index) => {
    const b = rnd(N * 32);
    cm.copy(b, index * 32);
    return b;
  };
  const message = Buffer.from('a transaction');
  {
    // the hashes are plain SHA3-256 of short byte strings
    const sk = rnd(32),
      rho = rnd(32),
      r = rnd(32);
    const h = (...parts) => nodeCrypto.createHash('sha3-256').update(Buffer.concat(parts)).digest();
    const v8 = Buffer.alloc(8);
    v8.writeBigUInt64LE(123456789n);
    assert.ok(T.ownerOf(sk).equals(h(Buffer.from('umbra.zk1.pk....'), sk)));
    assert.ok(T.nullifierOf(sk, rho).equals(h(Buffer.from('umbra.zk1.nf....'), sk, rho)));
    assert.ok(
      T.commitmentOf(123456789, T.ownerOf(sk), rho, r).equals(
        h(Buffer.from('umbra.zk1.cm....'), v8, T.ownerOf(sk), rho, r),
      ),
    );
    assert.ok(T.rhoOf([rho, r], 1).equals(h(Buffer.from('umbra.zk1.rho...'), rho, r, Buffer.from([1]))));
    assert.ok(
      T.rhoOf([rho, r, sk, rho], 0).equals(h(Buffer.from('umbra.zk1.rho...'), rho, r, sk, rho, Buffer.from([0]))),
    );
    assert.throws(() => T.commitmentOf(2 ** 52, sk, rho, r), /out of range/);
    assert.throws(() => T.commitmentOf(-1, sk, rho, r), /out of range/);
    assert.throws(() => T.commitmentOf(1.5, sk, rho, r), /out of range/);
  }

  const timings = { prove: [], verify: [] };
  const run = (args, pubOver = {}) => {
    let t = ms();
    const res = T.proveTransfer(stmt, { message, ...args });
    timings.prove.push(ms() - t);
    t = ms();
    const good = T.verifyTransfer(stmt, {
      rings: args.rings,
      nf: res.nf,
      cm: res.cm,
      pin: args.pin || 0,
      pout: args.pout || 0,
      message,
      proof: res.proof,
      ...pubOver,
    });
    timings.verify.push(ms() - t);
    return { res, good };
  };
  const skA = rnd(32),
    skB = rnd(32);
  const owner = () => T.ownerOf(rnd(32));
  {
    // two notes in, two out, a public fee out
    const a = note(skA, 700_000_000),
      b = note(skB, 55_000_000);
    const rings = [ringWith(a.cm, 0), ringWith(b.cm, N - 1)];
    const args = {
      inputs: [
        { ...a, index: 0 },
        { ...b, index: N - 1 },
      ],
      outputs: [
        { value: 600_000_000, owner: owner() },
        { value: 154_900_000, owner: owner() },
      ],
      rings,
      pout: 100_000,
    };
    const { res, good } = run(args);
    assert.ok(good);
    assert.equal(res.proof.length, stmt.proofBytes);
    assert.ok(res.nf[0].equals(T.nullifierOf(skA, a.rho)) && res.nf[1].equals(T.nullifierOf(skB, b.rho)));
    res.notes.forEach((o, j) => {
      assert.ok(o.rho.equals(T.rhoOf(res.nf, j)));
      assert.ok(o.cm.equals(T.commitmentOf(o.value, o.owner, o.rho, o.r)) && o.cm.equals(res.cm[j]));
    });
    const pub = { rings, nf: res.nf, cm: res.cm, pin: 0, pout: 100_000, message, proof: res.proof };
    const v = (over) => T.verifyTransfer(stmt, { ...pub, ...over });
    assert.ok(v({}));
    assert.ok(!v({ pout: 100_001 }), 'another public amount out');
    assert.ok(!v({ pin: 1 }), 'another public amount in');
    assert.ok(!v({ message: Buffer.from('another transaction') }));
    assert.ok(!v({ nf: [res.nf[1], res.nf[0]] }), 'nullifiers swapped');
    assert.ok(!v({ nf: [res.nf[0], rnd(32)] }), 'another nullifier');
    assert.ok(!v({ cm: [res.cm[1], res.cm[0]] }), 'outputs swapped');
    assert.ok(!v({ rings: [rings[1], rings[0]] }), 'rings swapped');
    {
      const r2 = Buffer.from(rings[0]);
      r2[32 * 77] ^= 1; // someone else's commitment in the ring changed
      assert.ok(!v({ rings: [r2, rings[1]] }), 'a ring that differs in one other entry');
    }
    {
      // one changed bit in the middle of each field of the proof, and at both ends
      const sh = P.shape(stmt);
      const fields = [4, 16, (P.TAU - 1) * sh.W * 4, 32, sh.Lpad / 8, sh.d * 16, P.TAU * P._internals.PDECOM, 16];
      const at = [0, res.proof.length - 1];
      for (let o = 0, i = 0; i < fields.length; o += fields[i++]) at.push(o + (fields[i] >> 1));
      at.push(4 + 16 + (P.TAU - 1) * sh.W * 4 + 32 + sh.Lpad / 8 - 1); // a padding bit of the masked witness
      for (const i of at) {
        const bad = Buffer.from(res.proof);
        bad[i] ^= 0x80;
        assert.ok(!v({ proof: bad }), `proof byte ${i} changed`);
      }
    }
    assert.ok(
      !v({ pin: -1 }) && !v({ pout: 2 ** 52 }) && !v({ pin: 0.5 }),
      'amounts out of range are refused, not thrown',
    );
    assert.ok(!v({ rings: [rings[0].subarray(32), rings[1]] }), 'a ring of the wrong size');
    ok(
      'private payment, two notes in and two out: the proof verifies, and is refused for any other amount, message, nullifier, output, ring or proof byte',
    );
  }
  {
    // largest values: every carry of the adders is exercised
    const M = 2 ** 52 - 1;
    const a = note(skA, M),
      b = note(skB, M);
    const rings = [ringWith(a.cm, 9000), ringWith(b.cm, 1)];
    const { good } = run({
      inputs: [
        { ...a, index: 9000 },
        { ...b, index: 1 },
      ],
      outputs: [
        { value: M, owner: owner() },
        { value: M, owner: owner() },
      ],
      rings,
      pin: M,
      pout: M,
    });
    assert.ok(good);
    // one real note and an unused input; value enters from outside (a deposit)
    const c = note(skA, 5);
    const r3 = [ringWith(c.cm, 123), rnd(N * 32)];
    assert.ok(
      run({
        inputs: [{ ...c, index: 123 }],
        outputs: [
          { value: 1_000_004, owner: owner() },
          { value: 1, owner: owner() },
        ],
        rings: r3,
        pin: 1_000_000,
      }).good,
    );
    // no notes in at all: a pure deposit, here into rings that are all padding
    const empty = [T.ringOf(stmt, []), T.ringOf(stmt, [])];
    assert.ok(run({ outputs: [{ value: 42, owner: owner() }], rings: empty, pin: 42 }).good);
    // everything leaves: a withdrawal with no value left in notes
    const d = note(skB, 999);
    assert.ok(
      run({ inputs: [undefined, { ...d, index: 7 }], rings: [rnd(N * 32), ringWith(d.cm, 7)], pout: 999 }).good,
    );
    ok(
      'private payment shapes: largest values (all carries), one note plus an unused input, a deposit with no notes in, a withdrawal that leaves nothing behind',
    );
  }
  {
    // an honest prover is stopped before it makes a proof of something false
    const a = note(skA, 100);
    const rings = [ringWith(a.cm, 4), rnd(N * 32)];
    const base = { inputs: [{ ...a, index: 4 }], rings, message };
    const bad = (over, why) =>
      assert.throws(() => T.proveTransfer(stmt, { ...base, ...over }), /does not satisfy/, why);
    bad({ outputs: [{ value: 101, owner: owner() }] }, 'more out than in');
    bad({ outputs: [{ value: 99, owner: owner() }] }, 'less out than in');
    bad({ outputs: [{ value: 100, owner: owner() }], inputs: [{ ...a, index: 5 }] }, 'wrong place in the ring');
    bad(
      { outputs: [{ value: 100, owner: owner() }], inputs: [{ ...a, sk: rnd(32), index: 4 }] },
      "someone else's note",
    );
    bad(
      { outputs: [{ value: 100, owner: owner() }], inputs: [{ ...a, value: 100, enable: 0, index: 4 }] },
      'an unused input with value',
    );
    ok(
      'the prover refuses to prove a false statement: unbalanced amounts, a note that is not in the ring, a note it has no key for, a switched-off input with value',
    );
  }
  {
    // a dishonest prover (its own check skipped) is refused by the verifier, rule by rule
    const a = note(skA, 100),
      b = note(skB, 50);
    const rings = [ringWith(a.cm, 4), ringWith(b.cm, 10)];
    const forged = (over, pubOver) => {
      const res = T.proveTransfer(stmt, {
        inputs: [
          { ...a, index: 4 },
          { ...b, index: 10 },
        ],
        outputs: [
          { value: 100, owner: owner() },
          { value: 50, owner: owner() },
        ],
        rings,
        message,
        unsafe: true,
        ...over,
      });
      return T.verifyTransfer(stmt, {
        rings,
        nf: res.nf,
        cm: res.cm,
        pin: 0,
        pout: 0,
        message,
        proof: res.proof,
        ...pubOver,
      });
    };
    assert.ok(forged({}), 'the unchanged case verifies (the skipped check is the only difference)');
    const cases = [
      [
        'coins from nothing (150 in, 1,000,150 out)',
        {
          outputs: [
            { value: 1_000_100, owner: owner() },
            { value: 50, owner: owner() },
          ],
        },
      ],
      [
        'a note that is not in the ring',
        {
          inputs: [
            { ...a, index: 4 },
            { ...note(skB, 50), index: 10 },
          ],
        },
      ],
      [
        'a note spent without its key',
        {
          inputs: [
            { ...a, sk: rnd(32), index: 4 },
            { ...b, index: 10 },
          ],
        },
      ],
      [
        'a switched-off input that still carries value',
        {
          inputs: [
            { ...a, index: 4 },
            { ...note(skB, 50), enable: 0, index: 10 },
          ],
        },
      ],
    ];
    if (!quick)
      cases.push(
        [
          'a note claimed at a higher value than was committed',
          {
            inputs: [
              { ...a, value: 1_000_000, index: 4 },
              { ...b, index: 10 },
            ],
            outputs: [
              { value: 1_000_000, owner: owner() },
              { value: 50, owner: owner() },
            ],
          },
        ],
        ['more public value out than went in', {}, { pout: 5 }],
      );
    for (const [why, over, pubOver] of cases) assert.ok(!forged(over, pubOver), why);
    // and at the level of single wires: a carry, a middle state of a hash, the position
    const pubOf = (res) => ({ rings, nf: res.nf, cm: res.cm, pin: 0, pout: 0 });
    const honest = T.proveTransfer(stmt, {
      inputs: [
        { ...a, index: 4 },
        { ...b, index: 10 },
      ],
      outputs: [
        { value: 100, owner: owner() },
        { value: 50, owner: owner() },
      ],
      rings,
      message,
    });
    const w = stmt.witness(
      {
        ins: [
          { ...a, enable: 1, index: 4 },
          { ...b, enable: 1, index: 10 },
        ],
        outs: honest.notes.map((o) => ({ value: o.value, owner: o.owner, r: o.r })),
      },
      pubOf(honest),
    );
    assert.ok(P.verify(stmt, pubOf(honest), P.prove(stmt, pubOf(honest), w, message), message));
    const wires = [
      ['a carry bit', stmt.car.s[0] + 3],
      ['a bit of a middle hash state', stmt.ins[0].hcm.mids[2] + 777],
      ['a bit of the ring position', stmt.ins[1].idx + 2],
    ];
    if (!quick)
      wires.push(
        ['a bit of the committed owner tag', stmt.ins[0].pk + 100],
        ['the last carry of the totals', stmt.car.v + 52],
      );
    for (const [why, i] of wires) {
      const bad = Uint8Array.from(w);
      bad[i] ^= 1;
      assert.ok(
        !P.verify(stmt, pubOf(honest), P.prove(stmt, pubOf(honest), bad, message, { unsafe: true }), message),
        why,
      );
    }
    ok(
      `a cheating prover is refused: ${cases.map((c) => c[0]).join('; ')}; and single changed wires (${wires.map((x) => x[0]).join(', ')})`,
    );
    /*
     * No wire is left unconstrained. With two real notes in, every committed bit is fixed by
     * the public input, so flipping any one of them must break at least one rule. This runs
     * the rules directly (the same code the verifier runs) on the witness with one bit
     * flipped: every bit of the small fields, and a sample of the rest (--full: many more).
     */
    {
      const pub = pubOf(honest);
      const prep = stmt.prepare(pub, el);
      const keys = [el(), el(), el(), el()];
      const { Lpad } = P.shape(stmt);
      const N0 = new Int32Array(Lpad * 4);
      const holds = (bits) => {
        for (let i = 0; i < stmt.L; i++) N0[4 * i] = bits[i];
        const b = new P.Batch(keys);
        stmt.eval(N0, prep, b);
        return G.isZero(b.done(), 0);
      };
      assert.ok(holds(w), 'the honest witness satisfies every rule');
      const pickBits = new Set();
      const all = (o, len, step = 1) => {
        for (let i = 0; i < len; i += step) pickBits.add(o + i);
      };
      for (const inp of stmt.ins) {
        all(inp.e, 1);
        all(inp.idx, stmt.ringBits);
        all(inp.val, T.VALUE_BITS, 3);
        for (const k of ['sk', 'rho', 'r', 'pk', 'cm']) all(inp[k], 256, full ? 8 : 61);
      }
      for (const out of stmt.outs) {
        all(out.val, T.VALUE_BITS, 3);
        for (const k of ['pk', 'r']) all(out[k], 256, full ? 8 : 61);
      }
      for (const [off, len] of [
        [stmt.car.s[0], T.VALUE_BITS],
        [stmt.car.u, T.VALUE_BITS + 1],
        [stmt.car.t, T.VALUE_BITS],
        [stmt.car.v, T.VALUE_BITS + 1],
      ])
        all(off, len, full ? 1 : 4);
      all(0, stmt.L, full ? 53 : 997); // and across everything, the middle states of the hashes included
      let free = 0;
      for (const i of pickBits) {
        const bad = Uint8Array.from(w);
        bad[i] ^= 1;
        if (holds(bad)) free++;
      }
      assert.equal(free, 0, 'a committed bit could be changed without breaking any rule');
      ok(
        `no wire is unconstrained: flipping any one of ${pickBits.size} committed bits (all of the positions, switches and carries sampled, and bits across every hash) breaks a rule`,
      );
    }
  }
  {
    // the proof format is pinned: the same inputs and randomness must always give this proof
    const sk = Buffer.alloc(32, 1);
    const fixed = { sk, value: 1000, rho: Buffer.alloc(32, 2), r: Buffer.alloc(32, 3) };
    fixed.cm = T.commitmentOf(fixed.value, T.ownerOf(sk), fixed.rho, fixed.r);
    const ring = T.ringOf(stmt, [Buffer.alloc(32, 9), fixed.cm]);
    const katArgs = {
      inputs: [
        { ...fixed, index: 1 },
        { sk: Buffer.alloc(32, 4), rho: Buffer.alloc(32, 5), r: Buffer.alloc(32, 6), value: 0, enable: 0, index: 0 },
      ],
      outputs: [
        { value: 900, owner: Buffer.alloc(32, 7), r: Buffer.alloc(32, 8) },
        { value: 50, owner: Buffer.alloc(32, 10), r: Buffer.alloc(32, 11) },
      ],
      rings: [ring, ring],
      pout: 50,
      message: Buffer.from('known answer'),
      entropy: Buffer.alloc(32, 12),
    };
    const res = T.proveTransfer(stmt, katArgs);
    // the JavaScript path makes the very same proof as the WebAssembly kernel
    const stmtJs = new T.Transfer({ seg: 4, ringBits: 14, noKernel: true });
    assert.ok(T.proveTransfer(stmtJs, { ...katArgs, noKernel: true }).proof.equals(res.proof));
    const fk = K.fieldKernel();
    if (fk) {
      // (and nothing of the proof's secret values is left in the field kernel's memory)
      assert.ok(fk.A.every((x) => x === 0) && fk.B.every((x) => x === 0) && fk.F.every((x) => x === 0));
    }
    const digest = K.sha3([res.proof]).toString('hex');
    if (process.env.UMBRA_ZK_KAT === 'print') console.log('    known-answer digest:', digest);
    else
      assert.equal(
        digest,
        KNOWN_ANSWER,
        'the proof format changed: proofs made by other versions would no longer verify',
      );
    const checkArgs = {
      rings: [ring, ring],
      nf: res.nf,
      cm: res.cm,
      pin: 0,
      pout: 50,
      message: Buffer.from('known answer'),
      proof: res.proof,
    };
    // (checked with and without the WebAssembly kernel)
    assert.ok(T.verifyTransfer(stmt, checkArgs) && T.verifyTransfer(stmtJs, { ...checkArgs, noKernel: true }));
    // a changed proof is refused on both paths alike
    for (const at of [0, 20, 4000, 100000, res.proof.length - 1]) {
      const bad = Buffer.from(res.proof);
      bad[at] ^= 4;
      assert.ok(
        !T.verifyTransfer(stmt, { ...checkArgs, proof: bad }) &&
          !T.verifyTransfer(stmtJs, { ...checkArgs, proof: bad, noKernel: true }),
        `changed byte ${at}`,
      );
    }
    ok(`known answer: fixed inputs and randomness give the recorded proof, byte for byte (kernel: ${K.kernelMode()})`);
  }

  /* the second form of proof (FAEST v3's layout, grinding and AES stream): the same checks */
  {
    const S2 = P.SCHEMES[2];
    // its layout: 17 trees, one of 256 leaves and 16 of 128, 120 bits of Delta and 8 paid for in work
    assert.deepEqual([S2.tau, S2.ks[0], S2.ks[1], S2.ks[16], S2.grind, S2.base[16] + S2.ks[16]], [17, 8, 7, 7, 8, 120]);
    const toy = new Toy();
    toy.proofForm = 2;
    const pub = { head: rnd(2), tail: rnd(8) };
    const msg = Buffer.from('message');
    const w = toy.witness(pub, rnd(64));
    const proof = P.prove(toy, pub, w, msg);
    const sh = P.shape(toy);
    assert.ok(proof.length === sh.size && proof.subarray(0, 4).toString() === 'UZK2' && P.verify(toy, pub, proof, msg));
    assert.ok(!P.verify(toy, pub, proof, Buffer.from('messagf')) && !P.verify(new Toy(), pub, proof, msg));
    // the challenge's last 8 bits are zero, and the counter that found it is in the proof
    const c3 = proof.subarray(proof.length - 20, proof.length - 4);
    assert.ok(c3[15] === 0 && !c3.equals(Buffer.alloc(16)));
    // the same randomness gives the same proof, on both paths
    const e = Buffer.alloc(32, 7);
    const pk = P.prove(toy, pub, w, msg, { entropy: e });
    assert.ok(pk.equals(P.prove(toy, pub, w, msg, { entropy: e, noKernel: true })));
    // every part matters: a bit flipped in every 7th byte and at both ends of every field
    const fields = [4, 16, (S2.tau - 1) * sh.W * 4, 32, sh.Lpad / 8, sh.d * 16, S2.openBytes, 16, 4];
    const edges = new Set();
    for (let o = 0, i = 0; i < fields.length; o += fields[i++]) edges.add(o).add(o + fields[i] - 1);
    assert.equal(Math.max(...edges), proof.length - 1);
    let flipped = 0;
    for (let i = 0; i < proof.length; i++) {
      if (!full && i % 7 && !edges.has(i)) continue;
      const bad = Buffer.from(proof);
      bad[i] ^= 1 << (i % 8);
      assert.ok(!P.verify(toy, pub, bad, msg), `form 2: changed byte ${i} still verified`);
      flipped++;
    }
    // another counter: the challenge no longer comes out of the transcript
    const ctrBad = Buffer.from(proof);
    ctrBad.writeUInt32LE(ctrBad.readUInt32LE(ctrBad.length - 4) + 1, ctrBad.length - 4);
    assert.ok(!P.verify(toy, pub, ctrBad, msg));
    // a cheating prover is refused rule by rule, as in the first form
    const broken = (i) => {
      const bad = Uint8Array.from(w);
      bad[i] ^= 1;
      return P.verify(toy, pub, P.prove(toy, pub, bad, msg, { unsafe: true }), msg);
    };
    assert.ok(!broken(70) && !broken(128) && !broken(3) && !broken(150) && !broken(30) && broken(131));

    // a private payment in the second form: every shape proves and verifies, a forgery does not,
    // and a proof of one form is no proof of the other
    const shapes = quick ? [0, 1, 2] : [0, 1, 2, 4, 8];
    for (const k of shapes) {
      const st2 = new T.Transfer({ seg: 4, ringBits: 14, nIn: k, form: 2 }),
        st1 = new T.Transfer({ seg: 4, ringBits: 14, nIn: k });
      const notes = Array.from({ length: k }, (_, i) => note(rnd(32), 10 + i));
      const rings = notes.map((x, i) => ringWith(x.cm, 3 + i));
      const total = notes.reduce((t, x) => t + x.value, 0);
      const anchor = k ? undefined : rnd(32);
      const args = {
        inputs: notes.map((x, i) => ({ ...x, index: 3 + i })),
        outputs: [
          { value: total + 7, owner: owner() },
          { value: 0, owner: owner() },
        ],
        rings,
        pin: 7,
        anchor,
        message,
      };
      const res = T.proveTransfer(st2, args);
      assert.equal(res.proof.length, st2.proofBytes);
      const check = { rings, nf: res.nf, cm: res.cm, pin: 7, pout: 0, anchor, message, proof: res.proof };
      assert.ok(T.verifyTransfer(st2, check), `form 2, ${k} notes`);
      assert.ok(!T.verifyTransfer(st1, check), `a form-2 proof is not a form-1 proof (${k} notes)`);
      const res1 = T.proveTransfer(st1, args);
      assert.ok(T.verifyTransfer(st1, { ...check, nf: res1.nf, cm: res1.cm, proof: res1.proof }));
      assert.ok(!T.verifyTransfer(st2, { ...check, nf: res1.nf, cm: res1.cm, proof: res1.proof }));
      // more out than in, made by a prover that skips its own check
      const forged = T.proveTransfer(st2, {
        ...args,
        outputs: [
          { value: total + 8, owner: owner() },
          { value: 0, owner: owner() },
        ],
        unsafe: true,
      });
      assert.ok(
        !T.verifyTransfer(st2, { ...check, nf: forged.nf, cm: forged.cm, proof: forged.proof }),
        `form 2, ${k} notes: coins from nothing`,
      );
    }
    // its format is pinned too
    const stmt2 = new T.Transfer({ seg: 4, ringBits: 14, form: 2 });
    const sk = Buffer.alloc(32, 1);
    const fixed = { sk, value: 1000, rho: Buffer.alloc(32, 2), r: Buffer.alloc(32, 3) };
    fixed.cm = T.commitmentOf(fixed.value, T.ownerOf(sk), fixed.rho, fixed.r);
    const ring = T.ringOf(stmt2, [Buffer.alloc(32, 9), fixed.cm]);
    const katArgs = {
      inputs: [
        { ...fixed, index: 1 },
        { sk: Buffer.alloc(32, 4), rho: Buffer.alloc(32, 5), r: Buffer.alloc(32, 6), value: 0, enable: 0, index: 0 },
      ],
      outputs: [
        { value: 900, owner: Buffer.alloc(32, 7), r: Buffer.alloc(32, 8) },
        { value: 50, owner: Buffer.alloc(32, 10), r: Buffer.alloc(32, 11) },
      ],
      rings: [ring, ring],
      pout: 50,
      message: Buffer.from('known answer'),
      entropy: Buffer.alloc(32, 12),
    };
    const kres = T.proveTransfer(stmt2, katArgs);
    const stmt2Js = new T.Transfer({ seg: 4, ringBits: 14, form: 2, noKernel: true });
    assert.ok(T.proveTransfer(stmt2Js, { ...katArgs, noKernel: true }).proof.equals(kres.proof));
    const digest = K.sha3([kres.proof]).toString('hex');
    if (process.env.UMBRA_ZK_KAT === 'print') console.log('    known-answer digest (second form):', digest);
    else assert.equal(digest, KNOWN_ANSWER_FORM2, 'the second form of proof changed');
    ok(
      `the second form of proof (17 trees of 256 and 128 leaves, 8 bits of the challenge paid for by grinding, seeds stretched with AES-128-CTR): ${proof.length.toLocaleString('en-US')} bytes for the small statement, both paths give the same bytes; ${flipped} changed bytes and another grinding counter are refused; a cheating prover is refused rule by rule; private payments of ${shapes.join(', ')} notes prove and verify, a forgery does not, and neither form passes for the other; the recorded proof, byte for byte`,
    );
  }
  const avg = (a) => (a.reduce((x, y) => x + y, 0) / a.length).toFixed(0);
  const shapes = [];
  {
    // payments that can spend four and eight notes: the same rules over more places
    const s4 = new T.Transfer({ seg: 4, ringBits: 14, nIn: 4 });
    const s8 = new T.Transfer({ seg: 4, ringBits: 14, nIn: 8 });
    assert.ok(stmt.proofBytes < s4.proofBytes && s4.proofBytes < s8.proofBytes);
    assert.ok(!s4.id.equals(stmt.id) && !s8.id.equals(s4.id), 'each shape is its own statement');
    assert.throws(() => new T.Transfer({ nIn: -1 }));
    assert.throws(() => new T.Transfer({ nIn: 9 }));
    const sks = Array.from({ length: 8 }, () => rnd(32));
    const pubOf = (res, a) => ({
      rings: a.rings,
      nf: res.nf,
      cm: res.cm,
      pin: a.pin || 0,
      pout: a.pout || 0,
      message,
      proof: res.proof,
    });
    const timed = (fn) => {
      const t0 = ms();
      const out = fn();
      return [out, ms() - t0];
    };

    // four places: three notes and an unused place
    const n4 = [note(sks[0], 300), note(sks[1], 20), note(sks[2], 1)];
    const at4 = [5, N - 1, 4000];
    const a4 = {
      inputs: n4.map((x, i) => ({ ...x, index: at4[i] })),
      outputs: [
        { value: 250, owner: owner() },
        { value: 61, owner: owner() },
      ],
      rings: [...n4.map((x, i) => ringWith(x.cm, at4[i])), rnd(N * 32)],
      pout: 10,
    };
    const [r4, prove4] = timed(() => T.proveTransfer(s4, { message, ...a4 }));
    const v4 = (over) => T.verifyTransfer(s4, { ...pubOf(r4, a4), ...over });
    const [good4, verify4] = timed(() => v4({}));
    assert.ok(good4);
    assert.deepEqual([r4.proof.length, r4.nf.length], [s4.proofBytes, 4]);
    n4.forEach((x, i) => assert.ok(r4.nf[i].equals(T.nullifierOf(x.sk, x.rho))));
    r4.notes.forEach((o, j) => assert.ok(o.rho.equals(T.rhoOf(r4.nf, j)), 'new notes are tied to all four nullifiers'));
    assert.ok(!v4({ pout: 11 }), 'another public amount');
    assert.ok(!v4({ nf: [r4.nf[0], r4.nf[1], r4.nf[3], r4.nf[2]] }), 'nullifiers in another order');
    assert.ok(!v4({ nf: [r4.nf[0], r4.nf[1], r4.nf[2], rnd(32)] }), 'another nullifier in the unused place');
    assert.ok(!v4({ rings: [a4.rings[0], a4.rings[1], a4.rings[3], a4.rings[2]] }), 'rings in another order');
    assert.ok(!v4({ nf: r4.nf.slice(0, 2) }) && !v4({ rings: a4.rings.slice(0, 3) }), 'too few: refused, not thrown');
    // a proof for one shape is not a proof for another
    assert.ok(!T.verifyTransfer(stmt, { ...pubOf(r4, a4), rings: a4.rings.slice(0, 2), nf: r4.nf.slice(0, 2) }));
    assert.ok(
      !T.verifyTransfer(s8, {
        ...pubOf(r4, a4),
        rings: [...a4.rings, ...a4.rings],
        nf: [...r4.nf, ...sks.slice(0, 4)],
      }),
    );
    shapes.push([4, s4, prove4, verify4]);

    // eight places, all used, with values that carry through every adder
    const M = 2 ** 52 - 1;
    const n8 = [M, M, M - 15, 1, 2, 3, 4, 5].map((v, i) => note(sks[i], v));
    const at8 = n8.map((_, i) => (i * 2311 + 7) % N);
    const a8 = {
      inputs: n8.map((x, i) => ({ ...x, index: at8[i] })),
      outputs: [
        { value: M, owner: owner() },
        { value: M, owner: owner() },
      ],
      rings: n8.map((x, i) => ringWith(x.cm, at8[i])),
      pout: M,
    };
    const [r8, prove8] = timed(() => T.proveTransfer(s8, { message, ...a8 }));
    const [good8, verify8] = timed(() => T.verifyTransfer(s8, pubOf(r8, a8)));
    assert.ok(good8);
    assert.equal(r8.proof.length, s8.proofBytes);
    assert.ok(!T.verifyTransfer(s8, { ...pubOf(r8, a8), pout: M - 1 }));
    assert.ok(!T.verifyTransfer(s8, { ...pubOf(r8, a8), pin: 1 }));
    {
      const nf = r8.nf.slice();
      [nf[6], nf[7]] = [nf[7], nf[6]];
      assert.ok(!T.verifyTransfer(s8, { ...pubOf(r8, a8), nf }), 'the last two nullifiers swapped');
      const bad = Buffer.from(r8.proof);
      bad[bad.length >> 1] ^= 4;
      assert.ok(!T.verifyTransfer(s8, { ...pubOf(r8, a8), proof: bad }), 'a changed proof byte');
    }
    shapes.push([8, s8, prove8, verify8]);
    ok(
      'larger payments: four places (three notes and an unused place) and eight (all used, largest values) prove and verify; another amount, nullifier order, ring order or shape is refused',
    );

    // a prover that skips its own checks is refused in the new places as well
    const extra = note(sks[3], 500);
    const forged4 = (over) => {
      const a = { ...a4, ...over };
      const res = T.proveTransfer(s4, { message, unsafe: true, ...a });
      return T.verifyTransfer(s4, pubOf(res, a));
    };
    assert.ok(forged4({}), 'the unchanged case verifies (the skipped check is the only difference)');
    const cases4 = [
      [
        'a third note claimed at a higher value than was committed',
        {
          inputs: [a4.inputs[0], a4.inputs[1], { ...a4.inputs[2], value: 1_000_001 }],
          outputs: [{ value: 1_000_250, owner: owner() }, a4.outputs[1]],
        },
      ],
      [
        'a switched-off fourth place that still carries value',
        {
          inputs: [...a4.inputs, { ...extra, enable: 0, index: 9 }],
          outputs: [{ value: 750, owner: owner() }, a4.outputs[1]],
        },
      ],
      [
        'a third note that is not in its ring',
        { inputs: [a4.inputs[0], a4.inputs[1], { ...note(sks[2], 1), index: 4000 }] },
      ],
    ];
    for (const [why, over] of cases4) assert.ok(!forged4(over), why);
    if (!quick) {
      const a = { ...a8, inputs: [...a8.inputs.slice(0, 7), { ...a8.inputs[7], sk: rnd(32) }] };
      const res = T.proveTransfer(s8, { message, unsafe: true, ...a });
      assert.ok(!T.verifyTransfer(s8, pubOf(res, a)), 'an eighth note spent without its key');
    }
    // and no wire is unconstrained there either: four real notes, the rules run directly
    const ring4 = [...a4.rings.slice(0, 3), ringWith(extra.cm, 9)];
    const plan = T.planTransfer({
      nIn: 4,
      inputs: [...a4.inputs, { ...extra, index: 9 }],
      outputs: [{ value: 750, owner: owner() }, a4.outputs[1]],
    });
    const pub = { rings: ring4, nf: plan.nf, cm: plan.cm, pin: 0, pout: 10 };
    const w = s4.witness({ ins: plan.ins, outs: plan.outs }, pub);
    const prep = s4.prepare(pub, el);
    const keys = [el(), el(), el(), el()];
    const N0 = new Int32Array(P.shape(s4).Lpad * 4);
    const holds = (bits) => {
      for (let i = 0; i < s4.L; i++) N0[4 * i] = bits[i];
      const b = new P.Batch(keys);
      s4.eval(N0, prep, b);
      return G.isZero(b.done(), 0);
    };
    assert.ok(holds(w), 'the honest witness satisfies every rule');
    const picks = new Set();
    const all = (o, len, step = 1) => {
      for (let i = 0; i < len; i += step) picks.add(o + i);
    };
    for (const inp of s4.ins) {
      all(inp.e, 1);
      all(inp.idx, s4.ringBits, full ? 1 : 3);
      all(inp.val, T.VALUE_BITS, full ? 3 : 17);
    }
    s4.car.s.forEach((o, i) => all(o, T.VALUE_BITS + i, full ? 1 : 7));
    all(s4.car.u, T.VALUE_BITS + 3, full ? 1 : 7);
    all(s4.car.t, T.VALUE_BITS, full ? 1 : 7);
    all(s4.car.v, T.VALUE_BITS + 1, full ? 1 : 7);
    all(0, s4.L, full ? 211 : 4999);
    let free = 0;
    for (const i of picks) {
      const bad = Uint8Array.from(w);
      bad[i] ^= 1;
      if (holds(bad)) free++;
    }
    assert.equal(free, 0, 'a committed bit could be changed without breaking any rule');
    ok(
      `a cheating prover is refused in the larger shapes too: ${cases4.map((c) => c[0]).join('; ')}${quick ? '' : '; an eighth note spent without its key'}; and flipping any one of ${picks.size} committed bits of a four-note payment breaks a rule`,
    );

    // the formats of the larger shapes are pinned as well
    const kat = (st, want, tag) => {
      const k = st.nIn;
      const fixed = Array.from({ length: k - 1 }, (_, i) => {
        const x = {
          sk: Buffer.alloc(32, 20 + i),
          value: 1000 + i,
          rho: Buffer.alloc(32, 40 + i),
          r: Buffer.alloc(32, 60 + i),
        };
        return { ...x, cm: T.commitmentOf(x.value, T.ownerOf(x.sk), x.rho, x.r) };
      });
      const ring = T.ringOf(
        st,
        fixed.map((x) => x.cm),
      );
      const total = fixed.reduce((t, x) => t + x.value, 0);
      const args = {
        inputs: [
          ...fixed.map((x, i) => ({ ...x, index: i })),
          { sk: Buffer.alloc(32, 4), rho: Buffer.alloc(32, 5), r: Buffer.alloc(32, 6), value: 0, enable: 0, index: 0 },
        ],
        outputs: [
          { value: total - 950, owner: Buffer.alloc(32, 7), r: Buffer.alloc(32, 8) },
          { value: 900, owner: Buffer.alloc(32, 10), r: Buffer.alloc(32, 11) },
        ],
        rings: Array.from({ length: k }, () => ring),
        pout: 50,
        message: Buffer.from('known answer'),
        entropy: Buffer.alloc(32, 12),
      };
      const res = T.proveTransfer(st, args);
      const stJs = new T.Transfer({ seg: 4, ringBits: 14, nIn: k, noKernel: true });
      assert.ok(T.proveTransfer(stJs, { ...args, noKernel: true }).proof.equals(res.proof), `${tag}: both paths`);
      const digest = K.sha3([res.proof]).toString('hex');
      if (process.env.UMBRA_ZK_KAT === 'print') console.log(`    known-answer digest (${tag}):`, digest);
      else assert.equal(digest, want, `the proof format for ${tag} changed`);
      const pubArgs = { ...args, nf: res.nf, cm: res.cm, pin: 0, proof: res.proof };
      assert.ok(T.verifyTransfer(st, pubArgs) && T.verifyTransfer(stJs, { ...pubArgs, noKernel: true }));
    };
    kat(s4, KNOWN_ANSWER_4, 'four notes');
    kat(s8, KNOWN_ANSWER_8, 'eight notes');
    ok('known answers for the four-note and eight-note payments: the recorded proofs, byte for byte');
  }
  {
    /*
     * The two small shapes: a payment that spends one note, and one that spends none (coins
     * that only come in from a public balance). The same rules with fewer notes, with two
     * differences that get their own checks here: the totals have fewer bits on the inputs'
     * side than on the outputs', and a payment without nullifiers numbers its new notes
     * from an anchor.
     */
    const s0 = new T.Transfer({ seg: 4, ringBits: 14, nIn: 0 });
    const s1 = new T.Transfer({ seg: 4, ringBits: 14, nIn: 1 });
    assert.ok(s0.proofBytes < s1.proofBytes && s1.proofBytes < stmt.proofBytes);
    assert.ok(
      !s0.id.equals(s1.id) && !s1.id.equals(stmt.id) && !s0.id.equals(stmt.id),
      'each shape is its own statement',
    );
    const M = 2 ** 52 - 1;
    const anchor = rnd(32);
    const timed = (fn) => {
      const t0 = ms();
      const out = fn();
      return [out, ms() - t0];
    };
    const pubOf = (res, a) => ({
      rings: a.rings || [],
      nf: res.nf,
      cm: res.cm,
      pin: a.pin || 0,
      pout: a.pout || 0,
      anchor: a.anchor,
      message,
      proof: res.proof,
    });

    // one note in
    const n1 = note(skA, 1000);
    const a1 = {
      inputs: [{ ...n1, index: 77 }],
      outputs: [
        { value: 940, owner: owner() },
        { value: 50, owner: owner() },
      ],
      rings: [ringWith(n1.cm, 77)],
      pout: 10,
    };
    const [r1, prove1] = timed(() => T.proveTransfer(s1, { message, ...a1 }));
    const v1 = (over) => T.verifyTransfer(s1, { ...pubOf(r1, a1), ...over });
    const [good1, verify1] = timed(() => v1({}));
    assert.ok(good1);
    assert.deepEqual([r1.proof.length, r1.nf.length], [s1.proofBytes, 1]);
    assert.ok(r1.nf[0].equals(T.nullifierOf(n1.sk, n1.rho)));
    r1.notes.forEach((o, j) => assert.ok(o.rho.equals(T.rhoOf(r1.nf, j)), 'new notes are tied to the nullifier'));
    assert.ok(!v1({ pout: 11 }) && !v1({ pin: 1 }), 'another public amount');
    assert.ok(!v1({ nf: [rnd(32)] }), 'another nullifier');
    assert.ok(!v1({ rings: [ringWith(n1.cm, 78)] }), 'another ring');
    assert.ok(!v1({ cm: [r1.cm[1], r1.cm[0]] }), 'the new notes swapped');
    assert.ok(
      !v1({ nf: [] }) && !v1({ rings: [] }) && !v1({ nf: [r1.nf[0], rnd(32)] }),
      'not one: refused, not thrown',
    );
    // largest values through every carry: 2M in (a note and the public amount), 2M out
    const nM = note(skB, M);
    const aM = {
      inputs: [{ ...nM, index: 3 }],
      outputs: [
        { value: M, owner: owner() },
        { value: M - 1, owner: owner() },
      ],
      rings: [ringWith(nM.cm, 3)],
      pin: M,
      pout: 1,
    };
    assert.ok(T.verifyTransfer(s1, pubOf(T.proveTransfer(s1, { message, ...aM }), aM)));
    // its one place unused: coins in through the one-note shape
    const aU = { outputs: [{ value: 41, owner: owner() }], rings: [T.ringOf(s1, [])], pin: 42, pout: 1 };
    assert.ok(T.verifyTransfer(s1, pubOf(T.proveTransfer(s1, { message, ...aU }), aU)));

    // no note in
    const a0 = {
      outputs: [
        { value: 900, owner: owner() },
        { value: 50, owner: owner() },
      ],
      pin: 1000,
      pout: 50,
      anchor,
    };
    const [r0, prove0] = timed(() => T.proveTransfer(s0, { message, ...a0 }));
    const v0 = (over) => T.verifyTransfer(s0, { ...pubOf(r0, a0), ...over });
    const [good0, verify0] = timed(() => v0({}));
    assert.ok(good0);
    assert.deepEqual([r0.proof.length, r0.nf.length], [s0.proofBytes, 0]);
    r0.notes.forEach((o, j) => {
      assert.ok(o.rho.equals(T.rho0Of(anchor, j)), 'new notes are numbered from the anchor');
      assert.ok(o.cm.equals(T.commitmentOf(o.value, o.owner, o.rho, o.r)));
    });
    assert.ok(!r0.notes[0].rho.equals(r0.notes[1].rho));
    assert.ok(!v0({ anchor: rnd(32) }), 'another anchor: the notes would have another number');
    assert.ok(!v0({ anchor: undefined }) && !v0({ anchor: Buffer.alloc(31) }), 'no anchor: refused, not thrown');
    assert.ok(!v0({ pin: 1001 }) && !v0({ pin: 999 }) && !v0({ pout: 49 }), 'another public amount');
    assert.ok(!v0({ nf: [rnd(32)] }) && !v0({ rings: [rnd(N * 32)] }), 'not none: refused, not thrown');
    assert.throws(() => T.rhoOf([], 0), /anchor/);
    assert.throws(() => T.planTransfer({ nIn: 0, outputs: [] }), /anchor/);
    // (an anchor never gives the number a nullifier would, whatever its bytes)
    assert.ok(!T.rho0Of(r1.nf[0], 0).equals(T.rhoOf([r1.nf[0]], 0)));
    const aL = {
      outputs: [
        { value: M - 7, owner: owner() },
        { value: 3, owner: owner() },
      ],
      pin: M,
      pout: 4,
      anchor,
    };
    assert.ok(T.verifyTransfer(s0, pubOf(T.proveTransfer(s0, { message, ...aL }), aL)), 'the largest amount in');
    // a proof for one shape is not a proof for another
    assert.ok(!T.verifyTransfer(s1, { ...pubOf(r0, a0), nf: [rnd(32)], rings: [rnd(N * 32)] }));
    assert.ok(!T.verifyTransfer(s0, { ...pubOf(r1, a1), nf: [], rings: [], anchor }));
    assert.ok(
      !T.verifyTransfer(stmt, { ...pubOf(r1, a1), nf: [r1.nf[0], rnd(32)], rings: [a1.rings[0], a1.rings[0]] }),
    );
    shapes.unshift([0, s0, prove0, verify0], [1, s1, prove1, verify1]);
    ok(
      'smaller payments: one note in (also with the largest values, and with its place unused) and none in (coins from a public balance, numbered from an anchor) prove and verify; another amount, nullifier, ring, anchor or shape is refused',
    );

    // a prover that skips its own checks
    const forged = (st, a) => {
      const res = T.proveTransfer(st, { message, unsafe: true, ...a });
      return T.verifyTransfer(st, pubOf(res, a));
    };
    assert.ok(
      forged(s1, a1) && forged(s0, a0),
      'the unchanged cases verify (the skipped check is the only difference)',
    );
    const o2 = (x, y) => [
      { value: x, owner: owner() },
      { value: y, owner: owner() },
    ];
    const cheats = [
      ['one note: coins from nothing', s1, { ...a1, outputs: o2(1_000_940, 50) }],
      ['one note: one micro-coin too many out', s1, { ...a1, outputs: o2(941, 50) }],
      // 3M out against M - 2 in: the totals agree in every bit but the top one of the outputs'
      [
        'one note: a total that wraps around (2^53 too much out)',
        s1,
        { inputs: [{ ...note(skA, M - 2), index: 5 }], outputs: o2(M, M), rings: [rnd(N * 32)], pout: M },
      ],
      ['one note: a note that is not in the ring', s1, { ...a1, inputs: [{ ...note(skA, 1000), index: 77 }] }],
      ['one note: spent without its key', s1, { ...a1, inputs: [{ ...n1, sk: rnd(32), index: 77 }] }],
      ['one note: switched off but still carrying value', s1, { ...a1, inputs: [{ ...n1, enable: 0, index: 77 }] }],
      [
        'one note: claimed at a higher value than was committed',
        s1,
        { ...a1, inputs: [{ ...n1, value: 2000, index: 77 }], outputs: o2(1940, 50) },
      ],
      ['no note: more out than came in', s0, { ...a0, outputs: o2(900, 51) }],
      ['no note: less out than came in', s0, { ...a0, outputs: o2(900, 49) }],
      [
        'no note: a total that wraps around (2^53 too much out)',
        s0,
        { outputs: o2(M, M), pin: M - 2, pout: M, anchor },
      ],
      ['no note: 2^52 too much out', s0, { outputs: o2(M, 2), pin: 1, pout: 0, anchor }],
    ];
    for (const c of cheats) {
      if (c[0].includes('wraps')) {
        // (make sure the case is what it says: the ring holds the note, so only the totals are wrong)
        const inp = c[2].inputs;
        if (inp)
          c[2].rings = [
            ringWith(T.commitmentOf(inp[0].value, T.ownerOf(inp[0].sk), inp[0].rho, inp[0].r), inp[0].index),
          ];
      }
      assert.ok(!forged(c[1], c[2]), c[0]);
    }
    /*
     * The wrapped totals break exactly one rule, and it is the last one: the top bit of the
     * outputs' total, which the inputs' side of these shapes has no bit to compare with.
     * Without that rule both forgeries would be proofs. The rules are run directly here, on
     * the plain bits, with a batch that counts.
     */
    const brokenRules = (st, a) => {
      const plan = T.planTransfer({ nIn: st.nIn, anchor: a.anchor, inputs: a.inputs, outputs: a.outputs });
      const pub = {
        rings: a.rings || [],
        nf: plan.nf,
        cm: plan.cm,
        pin: a.pin || 0,
        pout: a.pout || 0,
        anchor: a.anchor,
      };
      const w = st.witness({ ins: plan.ins, outs: plan.outs }, pub);
      const N0 = new Int32Array(P.shape(st).Lpad * 4);
      for (let i = 0; i < st.L; i++) N0[4 * i] = w[i];
      const bad = [];
      let count = 0;
      const rec = {
        bit: (X, i) => {
          if (X[i] | X[i + 1] | X[i + 2] | X[i + 3]) bad.push(count);
          count++;
        },
        field: (X, i) => rec.bit(X, i),
      };
      st.eval(N0, st.prepare(pub, el), rec);
      return { bad, count };
    };
    for (const c of cheats.filter((x) => x[0].includes('wraps'))) {
      const { bad, count } = brokenRules(c[1], c[2]);
      assert.deepEqual(bad, [count - 1], c[0] + ': the one rule it breaks is the top bit of the outputs');
    }
    assert.deepEqual(brokenRules(s1, a1).bad, []);
    assert.deepEqual(brokenRules(s0, a0).bad, []);

    // no wire is unconstrained in either shape: the rules run directly, one bit flipped at a time
    let flipped = 0;
    for (const [st, a] of [
      [s1, a1],
      [s0, a0],
    ]) {
      const plan = T.planTransfer({ nIn: st.nIn, anchor: a.anchor, inputs: a.inputs, outputs: a.outputs });
      const pub = {
        rings: a.rings || [],
        nf: plan.nf,
        cm: plan.cm,
        pin: a.pin || 0,
        pout: a.pout || 0,
        anchor: a.anchor,
      };
      const w = st.witness({ ins: plan.ins, outs: plan.outs }, pub);
      const prep = st.prepare(pub, el);
      const keys = [el(), el(), el(), el()];
      const N0 = new Int32Array(P.shape(st).Lpad * 4);
      const holds = (bits) => {
        for (let i = 0; i < st.L; i++) N0[4 * i] = bits[i];
        const b = new P.Batch(keys);
        st.eval(N0, prep, b);
        return G.isZero(b.done(), 0);
      };
      assert.ok(holds(w), 'the honest witness satisfies every rule');
      const picks = new Set();
      const all = (o, len, step = 1) => {
        for (let i = 0; i < len; i += step) picks.add(o + i);
      };
      for (const inp of st.ins) {
        all(inp.e, 1);
        all(inp.idx, st.ringBits);
        all(inp.val, T.VALUE_BITS, full ? 1 : 3);
        for (const k of ['sk', 'rho', 'r', 'pk', 'cm']) all(inp[k], 256, full ? 8 : 61);
      }
      for (const out of st.outs) {
        all(out.val, T.VALUE_BITS, full ? 1 : 3);
        for (const k of ['pk', 'r']) all(out[k], 256, full ? 8 : 61);
      }
      // every carry of the totals, the last ones above all
      if (st.nIn) all(st.car.u, T.VALUE_BITS + st.nIn - 1);
      all(st.car.t, T.VALUE_BITS);
      all(st.car.v, T.VALUE_BITS + 1);
      all(0, st.L, full ? 53 : 997);
      let free = 0;
      for (const i of picks) {
        const bad = Uint8Array.from(w);
        bad[i] ^= 1;
        if (holds(bad)) free++;
      }
      assert.equal(free, 0, 'a committed bit could be changed without breaking any rule');
      // (every committed bit is accounted for: the fields, the hashes' middle states and the carries)
      const nMid = 24 / st.seg - 1;
      const perIn = 256 * 5 + T.VALUE_BITS + 1 + st.ringBits + 3 * nMid * 1600;
      const perOut = 256 * 2 + T.VALUE_BITS + nMid * 1600;
      const carries = (st.nIn ? T.VALUE_BITS + st.nIn - 1 : 0) + T.VALUE_BITS + T.VALUE_BITS + 1;
      assert.equal(st.L, st.nIn * perIn + 2 * perOut + carries);
      flipped += picks.size;
    }
    ok(
      `a cheating prover is refused in the smaller shapes: ${cheats.map((c) => c[0]).join('; ')}; a wrapped total breaks one rule only, the top bit of the outputs' total; and flipping any one of ${flipped} committed bits breaks a rule`,
    );

    // the formats of the smaller shapes are pinned as well
    const fixedNote = { sk: Buffer.alloc(32, 21), value: 1000, rho: Buffer.alloc(32, 41), r: Buffer.alloc(32, 61) };
    fixedNote.cm = T.commitmentOf(fixedNote.value, T.ownerOf(fixedNote.sk), fixedNote.rho, fixedNote.r);
    const fixedOuts = [
      { value: 900, owner: Buffer.alloc(32, 7), r: Buffer.alloc(32, 8) },
      { value: 50, owner: Buffer.alloc(32, 10), r: Buffer.alloc(32, 11) },
    ];
    const kat = (st, args, want, tag) => {
      const res = T.proveTransfer(st, args);
      const stJs = new T.Transfer({ seg: 4, ringBits: 14, nIn: st.nIn, noKernel: true });
      assert.ok(T.proveTransfer(stJs, { ...args, noKernel: true }).proof.equals(res.proof), `${tag}: both paths`);
      const digest = K.sha3([res.proof]).toString('hex');
      if (process.env.UMBRA_ZK_KAT === 'print') console.log(`    known-answer digest (${tag}):`, digest);
      else assert.equal(digest, want, `the proof format for ${tag} changed`);
      const pubArgs = {
        ...args,
        rings: args.rings || [],
        nf: res.nf,
        cm: res.cm,
        pin: args.pin || 0,
        proof: res.proof,
      };
      assert.ok(T.verifyTransfer(st, pubArgs) && T.verifyTransfer(stJs, { ...pubArgs, noKernel: true }));
      for (const at of [0, 20, 4000, res.proof.length - 1]) {
        const bad = Buffer.from(res.proof);
        bad[at] ^= 4;
        assert.ok(!T.verifyTransfer(st, { ...pubArgs, proof: bad }), `${tag}: changed byte ${at}`);
      }
    };
    kat(
      s1,
      {
        inputs: [{ ...fixedNote, index: 1 }],
        outputs: fixedOuts,
        rings: [T.ringOf(s1, [Buffer.alloc(32, 9), fixedNote.cm])],
        pout: 50,
        message: Buffer.from('known answer'),
        entropy: Buffer.alloc(32, 12),
      },
      KNOWN_ANSWER_1,
      'one note',
    );
    kat(
      s0,
      {
        outputs: fixedOuts,
        pin: 1000,
        pout: 50,
        anchor: Buffer.alloc(32, 13),
        message: Buffer.from('known answer'),
        entropy: Buffer.alloc(32, 12),
      },
      KNOWN_ANSWER_0,
      'no note',
    );
    ok('known answers for the one-note and the no-note payment: the recorded proofs, byte for byte');
  }
  console.log(
    `\n  proof: ${stmt.proofBytes.toLocaleString('en-US')} bytes for ${stmt.L.toLocaleString('en-US')} committed bits; ring of ${N.toLocaleString('en-US')}; proving ${avg(timings.prove)} ms, verifying ${avg(timings.verify)} ms (averages over ${timings.prove.length} proofs here)`,
  );
  for (const [k, st, pm, vm] of shapes)
    console.log(
      `  up to ${k} notes: ${st.proofBytes.toLocaleString('en-US')} bytes for ${st.L.toLocaleString('en-US')} committed bits; proving ${pm.toFixed(0)} ms, verifying ${vm.toFixed(0)} ms`,
    );

  /* ================= private payments on the chain ================= */
  const UMB = (x) => Math.round(x * DECIMALS);
  const hex = (b) => b.toString('hex');
  /** A chain with four validators; step(txs) makes and commits one block. */
  function testChain(params = { features: ['shielded'] }) {
    const ks = Array.from({ length: 4 }, () => newKeypair());
    const g = Chain.buildGenesis({
      chainId: 'zk-test',
      timestamp: Date.now() - 1e7,
      founder: ks[0].address,
      founderPubKey: C.toHex(ks[0].publicKey),
      bootstrap: ks.map((k) => ({ address: k.address, pubKey: C.toHex(k.publicKey) })),
      sites: [],
      params,
    });
    const store = new MemoryStore();
    const ch = new Chain(g, { store });
    let ts = g.timestamp;
    const step = (txs = []) => {
      for (const tx of txs) ch.submitTx(tx);
      const signer = ks.find((k) => k.address === ch.expectedProposer(0));
      const b = ch.buildProposal(signer, 0, (ts += 1000));
      b.commit = {
        round: 0,
        sigs: ks.map((k) => ({ v: k.address, s: signVote(k, g.chainId, b.height, 0, 'precommit', b.hash).sig })),
      };
      ch.addBlock(b);
      return b;
    };
    return { ch, ks, g, store, step };
  }
  // a wallet's keys for private payments, as core/shielded-wallet.js derives them
  const zkWallet = () => {
    const k = HD.shieldedKeys({ seed: rnd(32), alg: 'ml-dsa-65' });
    const sk = Buffer.from(k.spend);
    return { sk, owner: T.ownerOf(sk), kem: k.kem, address: encodeAddress(T.ownerOf(sk), k.kem.publicKey) };
  };
  let clock = Date.now();
  /**
   * A private payment made by hand (the engine's wallet does the same in _shPay).
   *   ins: notes to spend ({ w: wallet, value, rho, r, i })   outs: [{ w: wallet, value }]
   * Returns { tx, signer, made: the new notes with the positions they will get if this is
   * the next private payment on the chain }.
   */
  function pay(
    t,
    {
      signer,
      ins = [],
      outs = [],
      amount = 0,
      out = 0,
      to,
      nIn = 2,
      fee = SH.minFee(nIn),
      rings,
      nonce,
      garbage,
      form = 1,
      exp,
    },
  ) {
    const { ch, g } = t;
    const st = ch.state;
    const sealed = st.zk.sealed;
    const spare = SH.ringsFor(Math.max(0, sealed - 1), sealed)[0] || [0, 0];
    const refs =
      rings ||
      Array.from({ length: nIn }, (_, i) =>
        ins[i] ? SH.ringsFor(ins[i].i, sealed)[0] : ins[0] ? SH.ringsFor(ins[0].i, sealed)[0] : spare,
      );
    const me = zkWallet();
    const dest = [0, 1].map((j) => (outs[j] ? outs[j].w : me));
    const sg = signer || newKeypair({ sig: 'ml-dsa-44' });
    const txNonce = nonce ?? ch.nextNonce(sg.address);
    // (a payment that spends no note numbers its new notes from its sender and transaction number)
    const anchor = nIn === 0 ? SH.anchorOf(g.chainId, sg.address, txNonce) : undefined;
    const plan = T.planTransfer({
      nIn,
      anchor,
      inputs: ins.map((x, i) => ({
        sk: x.w.sk,
        value: x.value,
        rho: x.rho,
        r: x.r,
        index: x.i - refs[i][0] * SH.STEP,
      })),
      outputs: [0, 1].map((j) => ({ value: outs[j] ? outs[j].value : 0, owner: dest[j].owner })),
    });
    const data = {
      nf: plan.nf.map(hex),
      cm: plan.cm.map(hex),
      rings: refs,
      enc: plan.notes.map((x, j) =>
        sealNote(dest[j].kem.publicKey, x.cm, { value: x.value, r: x.r, memo: outs[j] && outs[j].memo }).toString(
          'base64',
        ),
      ),
    };
    if (out) data.out = out;
    // (as the rules want it, unless a test says otherwise; "none": left out)
    const last = exp === undefined && ch.featureOn(SH.EXPIRY) ? SH.expiryFor(ch.height) : exp;
    if (last !== undefined && last !== 'none') data.exp = last;
    const fields = { type: 'shielded', fee, nonce: txNonce, timestamp: clock++, data };
    if (amount) fields.amount = amount;
    if (out) fields.to = to;
    const message = SH.bindingOf({ ...fields, from: sg.address }, g.chainId);
    data.proof = garbage
      ? rnd(SH.PROOF_BYTES(nIn, form)).toString('base64')
      : T.proveTransfer(SH.stmt(nIn, form), {
          inputs: plan.ins,
          outputs: plan.outs,
          rings: refs.map(([k, c]) => SH.ringOf(st, k, c)),
          pin: amount,
          pout: out + fee,
          anchor,
          message,
        }).proof.toString('base64');
    const tx = signTx(fields, sg, g.chainId, { withPubKey: !ch.knowsKey(sg.address) });
    const made = plan.notes.map((x, j) => ({
      w: dest[j],
      value: x.value,
      rho: x.rho,
      r: x.r,
      cm: x.cm,
      i: st.zk.count + j,
    }));
    return { tx, signer: sg, made };
  }
  /** The same transaction with some fields changed, signed again by its sender: only the proof can object. */
  const resigned = (t, p, change) => {
    const { id: _i, sig: _s, pubKey: _p, v: _v, chainId: _c, from: _f, ...fields } = p.tx;
    const f = change({ ...fields, data: { ...fields.data } });
    return signTx(f, p.signer, t.g.chainId, { withPubKey: p.tx.pubKey !== undefined });
  };
  const refused = (t, tx, why) => assert.throws(() => t.ch.submitTx(tx), why);
  const encodeSize = (tx) => require('../src/core/txcodec').encodeTx(tx).length;
  const supplyOk = (t) => assert.equal(t.ch.state.totalSupply(), PARAMS.TOTAL_SUPPLY);

  const t = testChain();
  const alice = zkWallet(),
    bob = zkWallet();
  let aliceNote, bobNote, changeNote;
  {
    // a network that hasn't switched private payments on refuses them
    const off = testChain({ features: [] });
    refused(
      off,
      pay(off, { signer: off.ks[0], amount: UMB(10), outs: [{ w: alice, value: UMB(10) - SH.MIN_FEE }], garbage: true })
        .tx,
      /not switched on/,
    );
    // experimental, but voted for by default from 1.15.1: the ceiling on the private pool first (bit 16, see
    // featuretest.js); --no-signal leaves them out
    assert.equal(U.signalFor(off.ch.state.upgrades, new Set()), 0b10111111110100111);
    assert.equal(
      U.signalFor(off.ch.state.upgrades, U.skipSet('private-limit,private-expiry,shielded,private-room')),
      0b111111110100111,
    );
    assert.equal(U.signalFor(off.ch.state.upgrades, new Set(), U.alsoSet('shielded')), 0b10111111110100111);
    assert.ok(
      !U.standardFeatures().includes('shielded') && U.FEATURES.shielded.experimental && U.FEATURES.shielded.voted,
    );
    assert.ok(!U.standardFeatures().includes('private-room') && U.FEATURES['private-room'].after === 'shielded');
    // (bits 3 and 4 were this feature in 0.6.0 and 0.6.1, under other rules: no feature may use them again)
    assert.ok(!Object.values(U.FEATURES).some((f) => f.bit === 3 || f.bit === 4));
    assert.equal(new Set(Object.values(U.FEATURES).map((f) => f.bit)).size, Object.keys(U.FEATURES).length);
    off.ch.setSignal('none', 'shielded');
    assert.equal(off.step().signal, 0b10111111110100111);
    assert.throws(() => off.ch.setSignal('none', 'nonsense'), /unknown feature/);

    // public coins become a private note
    const founder = t.ks[0];
    const before = t.ch.state.bal(founder.address);
    const accounts = t.ch.state.nonces.size;
    const p = pay(t, {
      signer: founder,
      amount: UMB(500),
      outs: [{ w: alice, value: UMB(500) - SH.MIN_FEE, memo: 'welcome' }],
    });
    assert.ok(SH.proofKnown(t.ch.state, p.tx.id) === null);
    const b = t.step([p.tx]);
    assert.equal(b.txs.length, 1);
    const st = t.ch.state;
    assert.deepEqual(st.zk, { count: 2, sealed: 2, pool: UMB(500) - SH.MIN_FEE });
    assert.equal(st.notes.get('0'), hex(p.made[0].cm));
    assert.equal(st.notes.get('1'), hex(p.made[1].cm));
    assert.ok(st.nullifiers.has(p.tx.data.nf[0]) && st.nullifiers.has(p.tx.data.nf[1]) && st.nullifiers.size === 2);
    const paidFee = b.proposer === founder.address ? SH.MIN_FEE + PARAMS.BLOCK_REWARD * 0.6 : 0;
    assert.equal(
      st.bal(founder.address),
      before - UMB(500) + paidFee,
      'the public balance pays the amount; the fee comes out of it inside the proof',
    );
    assert.equal(st.nonce(founder.address), 1);
    assert.equal(st.nonces.size, accounts + 1);
    supplyOk(t);
    // the recipient's wallet finds the note: it opens with its key and matches its commitment
    const o = openNote(alice.kem.secretKey, p.made[0].cm, Buffer.from(p.tx.data.enc[0], 'base64'));
    assert.deepEqual([o.value, o.memo], [UMB(500) - SH.MIN_FEE, 'welcome']);
    assert.ok(
      T.commitmentOf(
        o.value,
        alice.owner,
        T.rhoOf(
          p.tx.data.nf.map((x) => Buffer.from(x, 'hex')),
          0,
        ),
        o.r,
      ).equals(p.made[0].cm),
    );
    assert.equal(
      openNote(bob.kem.secretKey, p.made[0].cm, Buffer.from(p.tx.data.enc[0], 'base64')),
      null,
      "someone else's key opens nothing",
    );
    aliceNote = p.made[0];
    ok(
      'coins moved into a private note: the chain records two commitments, two nullifiers and the pool total; the fee is paid inside the proof; only the recipient can open the note; experimental, so validators vote for it only when told to',
    );
  }
  {
    // a payment between notes: sent by a one-time address that leaves nothing behind
    const st0 = t.ch.state;
    const accounts = [st0.nonces.size, st0.pubkeys.size, st0.balances.size];
    const p = pay(t, {
      ins: [aliceNote],
      outs: [
        { w: bob, value: UMB(120) },
        { w: alice, value: aliceNote.value - UMB(120) - SH.MIN_FEE },
      ],
    });
    assert.equal(p.tx.amount, undefined);
    assert.equal(p.tx.to, undefined);
    // while it waits, a second spend of the same note is refused; so is spending a note made in this block
    t.ch.submitTx(p.tx);
    refused(
      t,
      pay(t, { ins: [aliceNote], outs: [{ w: alice, value: aliceNote.value - SH.MIN_FEE }] }).tx,
      /already spent/,
    );
    refused(
      t,
      pay(t, {
        ins: [{ ...p.made[0] }],
        outs: [{ w: bob, value: UMB(120) - SH.MIN_FEE }],
        rings: [
          [0, 4],
          [0, 4],
        ],
        garbage: true,
      }).tx,
      /reaches past the notes that existed/,
    );
    const b = t.step();
    assert.equal(b.txs.length, 1);
    const st = t.ch.state;
    assert.deepEqual([st.nonces.size, st.pubkeys.size], accounts.slice(0, 2), 'no account for the one-time sender');
    assert.ok(!st.nonces.has(p.tx.from) && !st.pubkeys.has(p.tx.from) && st.bal(p.tx.from) === 0);
    assert.equal(st.zk.pool, UMB(500) - 2 * SH.MIN_FEE);
    assert.equal(st.zk.count, 4);
    supplyOk(t);
    // it can't be included twice, and the spent note can't be spent again
    refused(t, p.tx, /already spent/);
    refused(
      t,
      pay(t, { ins: [aliceNote], outs: [{ w: alice, value: aliceNote.value - SH.MIN_FEE }] }).tx,
      /already spent/,
    );
    bobNote = p.made[0];
    changeNote = p.made[1];
    ok(
      'a payment between notes: no public amounts, a one-time sender that leaves no account; the same note twice, a note made in the same block, and a replay are all refused',
    );
  }
  {
    // the proof is bound to the whole transaction: nothing can be changed afterwards, even by its sender
    const thief = newKeypair();
    const p = pay(t, {
      ins: [bobNote],
      outs: [{ w: bob, value: UMB(20) }],
      out: UMB(100) - SH.MIN_FEE,
      to: thief.address,
    });
    const bad = (change, why) => refused(t, resigned(t, p, change), /invalid proof/, why);
    bad((f) => ({ ...f, to: t.ks[1].address }), 'the public recipient');
    bad((f) => {
      f.data.out += 1;
      return f;
    }, 'the public amount out');
    bad((f) => ({ ...f, fee: f.fee + 1 }), 'the fee');
    bad((f) => {
      f.data.enc = [f.data.enc[1], f.data.enc[0]];
      return f;
    }, 'the encrypted notes');
    bad((f) => ({ ...f, timestamp: f.timestamp + 1 }), 'the timestamp');
    // someone else can't reuse the proof in a transaction of their own
    const { id: _i, sig: _s, pubKey: _p, from: _f, v: _v, chainId: _c, ...copy } = p.tx;
    refused(t, signTx({ ...copy, nonce: t.ch.nextNonce(thief.address) }, thief, t.g.chainId), /invalid proof/);
    // a proof that failed is remembered: asking again costs nothing
    const junk = pay(t, { ins: [bobNote], outs: [{ w: bob, value: bobNote.value - SH.MIN_FEE }], garbage: true }).tx;
    const realVerify = T.verifyTransfer;
    let checks = 0;
    T.verifyTransfer = (...args) => {
      checks++;
      return realVerify(...args);
    };
    refused(t, junk, /invalid proof/);
    refused(t, junk, /invalid proof/);
    T.verifyTransfer = realVerify;
    assert.equal(checks, 1, 'the second refusal should not check the proof again');
    assert.equal(SH.proofKnown(t.ch.state, junk.id), false);
    // a payment edited in place after its ID and encoding were worked out: both are worked out
    // again (they are remembered by the data's shape and leaves, not by reading 200 KB each time)
    {
      const { encodeTx, sigBytesOf } = require('../src/core/txcodec');
      const { txId } = require('../src/core/chain');
      for (const edit of [
        (x) => (x.data.nf[0] = x.data.nf[0].replace(/^./, (c) => (c === '0' ? '1' : '0'))),
        (x) => (x.data.cm = [x.data.cm[1], x.data.cm[0]]),
        (x) => (x.data.rings[1] = [x.data.rings[1][0], x.data.rings[1][1] - 1]),
        (x) => (x.data.enc[1] = x.data.enc[0]),
        (x) => (x.data.proof = x.data.proof.slice(0, -4) + 'AAA='),
        (x) => (x.data.out = 5),
      ]) {
        const x = JSON.parse(JSON.stringify(p.tx));
        const wire = Buffer.from(encodeTx(x));
        assert.equal(txId(x), p.tx.id);
        assert.ok(sigBytesOf(x));
        edit(x);
        assert.notEqual(txId(x), p.tx.id, 'the ID follows the change');
        assert.equal(sigBytesOf(x), null);
        const now = encodeTx(x);
        assert.ok(!now || !now.equals(wire));
        refused(t, x, /tx id mismatch/);
      }
      const same = JSON.parse(JSON.stringify(p.tx)); // (an untouched copy is still the same payment)
      assert.equal(txId(same), p.tx.id);
    }
    // the untouched payment goes through: coins arrive at a public address
    t.step([p.tx]);
    assert.equal(t.ch.state.bal(thief.address), UMB(100) - SH.MIN_FEE);
    assert.equal(t.ch.state.zk.pool, UMB(500) - 3 * SH.MIN_FEE - (UMB(100) - SH.MIN_FEE));
    supplyOk(t);
    ok(
      'the proof binds the whole transaction: a changed recipient, amount, fee, encrypted note or timestamp, or the proof copied into another transaction, is refused; a bad proof is checked once and remembered; coins leave to a public address',
    );
  }
  {
    // malformed payments are refused before any proof is looked at
    const base = pay(t, {
      ins: [changeNote],
      outs: [{ w: alice, value: changeNote.value - SH.MIN_FEE }],
      garbage: true,
    });
    const bad = (change, why) => refused(t, resigned(t, base, change), why);
    bad((f) => ({ ...f, fee: PARAMS.MIN_FEE }), /fee too low for a private payment/);
    bad((f) => {
      f.data.extra = 1;
      return f;
    }, /unknown field/);
    bad((f) => {
      f.data.nf = [f.data.nf[0], f.data.nf[0]];
      return f;
    }, /2, 4 or 8 different nullifiers/);
    bad((f) => {
      f.data.nf = [f.data.nf[0].toUpperCase(), f.data.nf[1]];
      return f;
    }, /2, 4 or 8 different nullifiers/);
    bad((f) => {
      f.data.nf = [...f.data.nf, hex(rnd(32))]; // three: not a shape
      return f;
    }, /2, 4 or 8 different nullifiers/);
    bad((f) => {
      f.data.nf = [...f.data.nf, hex(rnd(32)), hex(rnd(32))]; // four nullifiers, still two rings
      return f;
    }, /one ring per nullifier/);
    const four = (f) => {
      f.data.nf = [...f.data.nf, hex(rnd(32)), hex(rnd(32))];
      f.data.rings = [...f.data.rings, ...f.data.rings];
      return f;
    };
    // a payment with four places pays for four, and carries the longer proof
    bad(four, /fee too low for a private payment that spends up to 4 notes \(at least 0\.175 UMB\)/);
    bad((f) => ({ ...four(f), fee: SH.minFee(4) }), /with 4 nullifiers carries a proof of/);
    bad((f) => {
      f.data.cm = [f.data.cm[0]];
      return f;
    }, /two note commitments/);
    bad((f) => {
      f.data.rings = [
        [0, SH.RING + 1],
        [0, 0],
      ];
      return f;
    }, /one ring per nullifier/);
    bad((f) => {
      f.data.rings = [
        [-1, 0],
        [0, 0],
      ];
      return f;
    }, /one ring per nullifier/);
    bad((f) => {
      f.data.rings = [
        [0, 1.5],
        [0, 0],
      ];
      return f;
    }, /one ring per nullifier/);
    bad((f) => {
      f.data.enc = [f.data.enc[0].slice(4), f.data.enc[1]];
      return f;
    }, /two encrypted notes/);
    bad((f) => {
      f.data.proof = f.data.proof.slice(0, -4);
      return f;
    }, /carries a proof of/);
    bad((f) => {
      // the same bytes written another way (unused bits of the last character set)
      const s = f.data.proof;
      const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
      const i = s.length - 2;
      f.data.proof = s.slice(0, i) + alphabet[alphabet.indexOf(s[i]) ^ 1] + s.slice(i + 1);
      assert.ok(Buffer.from(f.data.proof, 'base64').equals(Buffer.from(s, 'base64')) && f.data.proof !== s);
      return f;
    }, /carries a proof of/);
    bad((f) => {
      f.data.out = 0;
      return f;
    }, /bad public amount out/);
    bad((f) => ({ ...f, to: t.ks[1].address }), /names a public recipient only when/);
    bad((f) => {
      f.data.out = 5;
      return f;
    }, /bad recipient/);
    bad((f) => ({ ...f, amount: 2 ** 52 }), /bad amount/);
    // not enough public coins behind a deposit
    const poor = newKeypair();
    refused(
      t,
      pay(t, { signer: poor, amount: UMB(1), outs: [{ w: alice, value: UMB(1) - SH.MIN_FEE }], garbage: true }).tx,
      /insufficient balance/,
    );
    // the pool can never pay out more than it holds, whatever a proof says
    const s2 = t.ch.state.clone();
    s2.zk = { ...s2.zk, pool: 5 };
    const drain = pay(t, {
      ins: [changeNote],
      outs: [],
      out: changeNote.value - SH.MIN_FEE,
      to: poor.address,
      garbage: true,
    }).tx;
    assert.throws(
      () => SH.precheck(s2, drain, drain.id, () => 0, 9),
      /more would leave the private pool than it holds/,
    );
    ok(
      'malformed private payments are refused before their proof is looked at: low fee, unknown or missing fields, three nullifiers, four nullifiers with two rings, the fee or the proof of a smaller shape, wrong sizes, a proof written in a second encoding, public amounts without a recipient or the reverse; deposits need the public coins; the pool can never pay out more than it holds',
    );
  }
  {
    // the ceiling on the pool ("private-limit"), and an operator's stop
    const c = testChain({ features: ['shielded', 'private-limit'] });
    const [f] = c.ks;
    const dep = (x, o = {}) =>
      pay(c, { signer: f, nIn: 0, amount: x + SH.minFee(0), outs: [{ w: alice, value: x }], ...o });
    const first = dep(UMB(100));
    c.step([first.tx]);
    // as if others had filled the pool to 10 UMB below its ceiling
    const fill = SH.POOL_LIMIT - UMB(10) - c.ch.state.zk.pool;
    c.ch.state.add(f.address, -fill);
    c.ch.state.zk = { ...c.ch.state.zk, pool: SH.POOL_LIMIT - UMB(10) };
    c.ch._pend = null; // (the mempool's own copy of the state was made before)
    supplyOk(c);
    refused(
      c,
      dep(UMB(10) + 1, { garbage: true }).tx,
      /hold at most 1,000,000 UMB on this network for now, and there is room for 10 UMB more/,
    );
    // (a proposer that puts one in its block anyway: no validator takes the block)
    {
      const over = dep(UMB(10) + 1).tx;
      const s2 = c.ch.state.clone();
      assert.throws(
        () => SH.applyShielded(s2, over, over.id, c.ch.height + 1, c.g.chainId, (a) => s2.bal(a)),
        /hold at most 1,000,000 UMB/,
      );
      assert.equal(s2.zk.pool, c.ch.state.zk.pool, 'nothing changed');
      const free = c.ch.state.clone(); // the same payment where the rule is not on
      free.upgrades = { ...free.upgrades, active: { shielded: 0 } };
      SH.applyShielded(free, over, over.id, c.ch.height + 1, c.g.chainId, (a) => free.bal(a));
      assert.equal(free.zk.pool, SH.POOL_LIMIT + 1);
    }
    c.step([dep(UMB(10)).tx]);
    assert.equal(c.ch.state.zk.pool, SH.POOL_LIMIT, 'exactly full is allowed');
    refused(c, dep(1, { garbage: true }).tx, /room for 0 UMB more/);
    // full, or over it (the rule can switch on above a pool that holds more): between notes and out still work
    c.ch.state.add(f.address, -UMB(5));
    c.ch.state.zk = { ...c.ch.state.zk, pool: SH.POOL_LIMIT + UMB(5) };
    c.ch._pend = null;
    const between = pay(c, { nIn: 1, ins: [first.made[0]], outs: [{ w: bob, value: UMB(100) - SH.minFee(1) }] });
    c.step([between.tx]);
    const leaves = pay(c, {
      nIn: 1,
      ins: [between.made[0]],
      out: between.made[0].value - SH.minFee(1),
      to: f.address,
    });

    // paused: a validator leaves private payments out of its blocks; others still put them in,
    // it follows those blocks, and only its vote on a new one is held back
    c.ch.submitTx(leaves.tx);
    c.ch.pausePrivate = true;
    assert.equal(c.step().txs.length, 0, 'left out');
    assert.ok(c.ch.mempool.has(leaves.tx.id), 'and still waiting');
    c.ch.pausePrivate = false;
    const signer = () => c.ks.find((k) => k.address === c.ch.expectedProposer(0));
    const b = c.ch.buildProposal(signer(), 0, c.ch.tip.timestamp + 1000);
    assert.equal(b.txs.length, 1);
    assert.equal(c.ch.heldBack(b), false);
    c.ch.pausePrivate = true;
    assert.equal(c.ch.heldBack(b), true);
    assert.equal(c.ch.heldBack({ ...b, txs: [] }), false);
    c.ch.validateProposal(b); // (valid all the same)
    b.commit = {
      round: 0,
      sigs: c.ks.map((k) => ({
        v: k.address,
        s: signVote(k, c.g.chainId, b.height, 0, 'precommit', b.hash).sig,
      })),
    };
    c.ch.addBlock(b);
    assert.ok(c.ch.state.zk.pool < SH.POOL_LIMIT, 'coins left the full pool');
    supplyOk(c);
    ok(
      'the ceiling on the private pool: a payment that would take it over 1,000,000 UMB is refused to the last unit, in the mempool and in a block, one that fills it exactly is not; payments between notes and coins going out always work; a paused validator leaves private payments out and holds back its vote, and still follows blocks that have them',
    );
  }
  {
    // payments that name their last block ("private-expiry")
    const c = testChain({ features: ['shielded', 'private-expiry'] });
    const [f] = c.ks;
    const dep = (o = {}) =>
      pay(c, { signer: f, nIn: 0, amount: UMB(9) + SH.minFee(0), outs: [{ w: alice, value: UMB(9) }], ...o });
    const E = SH.expiryFor(0);
    // (the same block for every payment of an hour, six to seven hours ahead)
    assert.deepEqual([E, SH.expiryFor(1), SH.expiryFor(900), SH.expiryFor(901)], [5400, 6300, 6300, 7200]);
    refused(c, dep({ garbage: true, exp: 'none' }).tx, /names the last block it may be in/);
    for (const exp of [901, 0, -900, 900.5, '900', 2 ** 33 - (2 ** 33 % 900), null])
      refused(c, dep({ garbage: true, exp }).tx, /is a multiple of 900/);
    refused(c, dep({ garbage: true, exp: 22_500 }).tx, /expires within a day/);
    const old = testChain({ features: ['shielded'] });
    refused(
      old,
      pay(old, {
        signer: old.ks[0],
        nIn: 0,
        amount: UMB(1) + SH.minFee(0),
        outs: [{ w: alice, value: UMB(1) }],
        garbage: true,
        exp: 900,
      }).tx,
      /do not expire on this network yet/,
    );
    const one = dep({ exp: 900 });
    // the proof covers it: nobody on the way can give a payment more time
    const longer = resigned(c, one, (x) => ({ ...x, data: { ...x.data, exp: 1800 } }));
    refused(c, longer, /invalid proof/);
    // up to its last block, and in none after it
    const at = (h) => {
      const s2 = c.ch.state.clone();
      SH.applyShielded(s2, one.tx, one.tx.id, h, c.g.chainId, (a) => s2.bal(a));
      return s2.zk.count;
    };
    assert.equal(at(900), 2);
    assert.throws(() => at(901), /has expired/);
    // one that waits in a node's mempool past its last block leaves it
    c.ch.submitTx(one.tx);
    assert.ok(c.ch.mempool.has(one.tx.id));
    const real = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(c.ch), 'height');
    Object.defineProperty(c.ch, 'height', { configurable: true, get: () => 900 });
    c.ch._rebuildPending();
    assert.ok(!c.ch.mempool.has(one.tx.id));
    delete c.ch.height;
    assert.ok(real && c.ch.height === 0);
    c.ch._pend = null;
    // in a block, through the binary form and without its proof: the number stays and so does the ID
    const { encodeTx, decodeTx } = require('../src/core/txcodec');
    const { txId } = require('../src/core/chain');
    const wire = encodeTx(one.tx);
    const back = decodeTx(wire, c.g.chainId, { remember: true });
    assert.deepEqual({ ...back, id: one.tx.id }, one.tx);
    assert.ok(encodeTx(back).equals(wire) && wire.length < Buffer.from(one.tx.data.proof, 'base64').length + 12000);
    const hollow = SH.withoutProof(one.tx);
    assert.ok(hollow.data.exp === 900 && txId(hollow) === one.tx.id);
    assert.deepEqual(decodeTx(encodeTx(hollow), c.g.chainId, { allowNoSig: true }).data, hollow.data);
    assert.equal(SH.viewOf(one.tx, (n) => n).data.lastBlock, 900);
    assert.equal(c.step([one.tx]).txs.length, 1);
    supplyOk(c);

    // the wallet: notes held until the last block has passed, the same payment sent again
    // until then, and given up for good after it
    const { addShieldedWallet } = require('../src/core/shielded-wallet');
    class W {}
    addShieldedWallet(W);
    const w = new W();
    const note = { nf: 'aa', v: 5, pend: 'p1', pendAt: 100, pendUntil: 900 };
    const line = { tx: 'p1', at: 100, until: 900 };
    const again = [];
    let height = 104;
    let holds = null;
    Object.assign(w, {
      _shKept: new Map([['p1', { tx: 'the payment', at: 100 }]]),
      _shMeta: () => ({ notes: [note] }),
      _shWaiting: () => new Map([['p1', line]]),
      _shxView: () => ({ height }),
      _shxSpent: () => null,
      _shxPending: () => holds,
      _shDirect: (tx) => again.push([height, tx]),
      _log: () => {},
    });
    const tick = async (h) => {
      height = h;
      w._shExpire();
      await new Promise((r) => {
        setImmediate(r);
      });
    };
    for (const h of [104, 115, 116, 117, 131, 132]) await tick(h); // (a light wallet can't see what nodes hold)
    assert.deepEqual(again, [
      [116, 'the payment'],
      [132, 'the payment'],
    ]);
    holds = true; // (its node still has it)
    await tick(400);
    assert.equal(again.length, 2);
    holds = false;
    await tick(401);
    assert.equal(again.length, 3);
    await tick(900);
    assert.ok(note.pend === 'p1' && !line.lost, 'it could still be in the last block');
    await tick(916);
    assert.ok(note.pend === undefined && note.pendUntil === undefined && line.lost === true && !w._shKept.size);
    ok(
      'payments that name their last block: required once the rule is on and refused before, a multiple of 900 and at most a day ahead; the proof covers it, so nobody can move it; good up to that block and in none after it, and dropped from the mempool then; the wallet holds the notes until it has passed and sends the very same payment again meanwhile',
    );
  }
  {
    // payments that spend more than two notes, on the chain
    const f = t.ks[0];
    const made = [];
    for (const [a, b] of [
      [30, 20],
      [10, 5],
      [4, 3],
    ]) {
      const p = pay(t, {
        signer: f,
        amount: UMB(a + b) + SH.MIN_FEE,
        outs: [
          { w: alice, value: UMB(a) },
          { w: alice, value: UMB(b) },
        ],
      });
      t.step([p.tx]);
      made.push(...p.made);
    }
    const before = { nf: t.ch.state.nullifiers.size, count: t.ch.state.zk.count, pool: t.ch.state.zk.pool };
    // four places, three of them used
    const three = made.slice(0, 3); // 30 + 20 + 10
    const p4 = pay(t, { nIn: 4, ins: three, outs: [{ w: bob, value: UMB(60) - SH.minFee(4) }] });
    assert.deepEqual([p4.tx.data.nf.length, p4.tx.data.rings.length, p4.tx.fee], [4, 4, UMB(0.175)]);
    assert.equal(Buffer.from(p4.tx.data.proof, 'base64').length, SH.PROOF_BYTES(4));
    assert.deepEqual([txWeight(p4.tx), shieldedUnits(p4.tx)], [0, 140]);
    // the same payment cannot pay the two-note fee
    refused(
      t,
      pay(t, { nIn: 4, ins: three, fee: SH.MIN_FEE, outs: [{ w: bob, value: UMB(60) - SH.MIN_FEE }], garbage: true })
        .tx,
      /fee too low for a private payment that spends up to 4 notes/,
    );
    t.step([p4.tx]);
    assert.equal(t.ch.state.nullifiers.size, before.nf + 4, 'all four nullifiers are recorded, the unused one too');
    assert.equal(t.ch.state.zk.pool, before.pool - SH.minFee(4));
    refused(
      t,
      pay(t, { ins: [three[2]], outs: [{ w: alice, value: three[2].value - SH.MIN_FEE }], garbage: true }).tx,
      /already spent/,
    );
    // eight places, five used: the three left over, the note the four-note payment made, and an older one
    const five = [...made.slice(3), p4.made[0], changeNote];
    const sum = five.reduce((x, y) => x + y.value, 0);
    const p8 = pay(t, { nIn: 8, ins: five, out: sum - SH.minFee(8), to: f.address });
    assert.deepEqual([p8.tx.data.nf.length, p8.tx.fee, shieldedUnits(p8.tx)], [8, UMB(0.325), 260]);
    assert.ok(JSON.stringify(p8.tx).length < 640 * 1024 + 4096, 'the largest payment fits the room a transaction has');
    const pub0 = t.ch.state.bal(f.address);
    const b8 = t.step([p8.tx]);
    assert.ok(b8.txs.some((x) => x.id === p8.tx.id));
    const cut = b8.proposer === f.address ? SH.minFee(8) + PARAMS.BLOCK_REWARD * 0.6 : 0;
    assert.equal(t.ch.state.bal(f.address), pub0 + sum - SH.minFee(8) + cut);
    assert.equal(t.ch.state.nullifiers.size, before.nf + 12);
    assert.equal(t.ch.state.zk.count, before.count + 4);
    supplyOk(t);
    changeNote = null; // spent
    ok(
      `larger payments on the chain: three notes spent in a four-place payment (${Math.round(JSON.stringify(p4.tx).length / 1024)} KB, fee 0.175 UMB, 140 of a block's 2,560 units) and five in an eight-place one (${Math.round(JSON.stringify(p8.tx).length / 1024)} KB, fee 0.325 UMB, 260 units); every nullifier is recorded; the smaller fee is refused`,
    );
  }
  {
    // the smaller shapes on the chain: coins moved in without spending a note, and a payment that spends one
    const f = t.ks[0];
    // (a second account with coins, for the checks that need another sender)
    const other = newKeypair();
    t.step([
      signTx(
        {
          type: 'transfer',
          to: other.address,
          amount: UMB(200),
          nonce: t.ch.nextNonce(f.address),
          fee: PARAMS.MIN_FEE,
        },
        f,
        t.g.chainId,
        { withPubKey: !t.ch.knowsKey(f.address) },
      ),
    ]);
    const z0 = { ...t.ch.state.zk };
    const nulls0 = t.ch.state.nullifiers.size;
    const fee0 = SH.minFee(0),
      fee1 = SH.minFee(1);
    assert.deepEqual([fee0, fee1, SH.unitsOf(0), SH.unitsOf(1), SH.MIN_UNITS], [UMB(0.025), UMB(0.0625), 20, 50, 16]);
    assert.deepEqual([...SH.SHAPES], [0, 1, 2, 4, 8]);
    assert.deepEqual([...SH.SPEND_SHAPES], [1, 2, 4, 8]);
    const dep = pay(t, { signer: f, nIn: 0, amount: UMB(80), outs: [{ w: alice, value: UMB(80) - fee0, memo: 'in' }] });
    assert.deepEqual([dep.tx.data.nf, dep.tx.data.rings, dep.tx.fee], [[], [], fee0]);
    assert.equal(Buffer.from(dep.tx.data.proof, 'base64').length, SH.PROOF_BYTES(0));
    assert.deepEqual([shieldedUnits(dep.tx), SH.PROOF_BYTES(0), SH.PROOF_BYTES(1)], [20, 41524, 92468]);
    // what the chain refuses of these shapes, before it looks at a proof
    const junk = (o) => pay(t, { outs: [{ w: alice, value: 0 }], garbage: true, ...o }).tx;
    refused(t, junk({ nIn: 0 }), /spends no note moves coins in from the public balance/);
    refused(
      t,
      junk({ signer: f, nIn: 0, amount: UMB(1), fee: fee0 - 1 }),
      /fee too low for a private payment that spends no note \(at least 0\.025 UMB\)/,
    );
    refused(
      t,
      junk({ nIn: 1, fee: fee1 - 1 }),
      /fee too low for a private payment that spends one note \(at least 0\.0625 UMB\)/,
    );
    refused(t, junk({ nIn: 1, fee: fee0 }), /fee too low/);
    {
      // the proof of another shape, by its size
      const { id: _i, sig: _s, pubKey: _p, v: _v, chainId: _c, from: _f, ...fields } = dep.tx;
      const swapped = { ...fields, data: { ...fields.data, proof: rnd(SH.PROOF_BYTES(1)).toString('base64') } };
      refused(
        t,
        signTx(swapped, f, t.g.chainId, { withPubKey: dep.tx.pubKey !== undefined }),
        /with 0 nullifiers carries a proof of 41524 bytes/,
      );
      const three = {
        ...fields,
        data: {
          ...fields.data,
          nf: [hex(rnd(32)), hex(rnd(32)), hex(rnd(32))],
          rings: [
            [0, 0],
            [0, 0],
            [0, 0],
          ],
        },
      };
      refused(
        t,
        signTx(three, f, t.g.chainId, { withPubKey: dep.tx.pubKey !== undefined }),
        /0, 1, 2, 4 or 8 different nullifiers/,
      );
      const noList = { ...fields, data: { ...fields.data, nf: undefined } };
      delete noList.data.nf;
      refused(
        t,
        signTx(noList, f, t.g.chainId, { withPubKey: dep.tx.pubKey !== undefined }),
        /0, 1, 2, 4 or 8 different nullifiers/,
      );
    }
    // the same notes and proof under another sender: the proof is bound to the sender, and so is the notes' number
    {
      const { id: _i, sig: _s, pubKey: _p, v: _v, chainId: _c, from: _f, ...fields } = dep.tx;
      const stolen = signTx({ ...fields, nonce: t.ch.nextNonce(other.address) }, other, t.g.chainId, {
        withPubKey: !t.ch.knowsKey(other.address),
      });
      refused(t, stolen, /invalid proof/);
    }
    const b0 = t.step([dep.tx]);
    assert.equal(b0.txs.length, 1);
    let st = t.ch.state;
    assert.deepEqual(st.zk, { count: z0.count + 2, sealed: z0.count + 2, pool: z0.pool + UMB(80) - fee0 });
    assert.equal(st.nullifiers.size, nulls0, 'no nullifier: nothing was spent');
    supplyOk(t);
    // its notes are numbered from the sender and transaction number, and open for the recipient
    const anchor = SH.anchorOf(t.g.chainId, f.address, dep.tx.nonce);
    assert.ok(dep.made[0].rho.equals(T.rho0Of(anchor, 0)) && dep.made[1].rho.equals(T.rho0Of(anchor, 1)));
    assert.ok(!anchor.equals(SH.anchorOf(t.g.chainId, f.address, dep.tx.nonce + 1)));
    assert.ok(!anchor.equals(SH.anchorOf(t.g.chainId, other.address, dep.tx.nonce)));
    assert.ok(!anchor.equals(SH.anchorOf('another-chain', f.address, dep.tx.nonce)));
    const o = openNote(alice.kem.secretKey, dep.made[0].cm, Buffer.from(dep.tx.data.enc[0], 'base64'));
    assert.deepEqual([o.value, o.memo], [UMB(80) - fee0, 'in']);
    assert.ok(T.commitmentOf(o.value, alice.owner, T.rho0Of(anchor, 0), o.r).equals(dep.made[0].cm));
    // the same payment again, as its sender's next transaction: the proof (and the numbers of its notes) belong to the first
    {
      const again = resigned(t, dep, (x) => ({ ...x, nonce: x.nonce + 1 }));
      refused(t, again, /invalid proof/);
    }
    // a second one by the same sender: other numbers, so both notes can be spent later
    const dep2 = pay(t, {
      signer: f,
      nIn: 0,
      amount: UMB(80),
      outs: [{ w: alice, value: UMB(80) - fee0, memo: 'in' }],
    });
    assert.ok(!dep2.made[0].rho.equals(dep.made[0].rho) && !dep2.made[1].rho.equals(dep.made[1].rho));
    assert.ok(
      !T.nullifierOf(alice.sk, dep2.made[0].rho).equals(T.nullifierOf(alice.sk, dep.made[0].rho)),
      'two notes of one owner never share a nullifier',
    );
    t.step([dep2.tx]);
    // a payment that one note covers: the note that came in without a nullifier is spent like any other
    const one = pay(t, {
      nIn: 1,
      ins: [dep.made[0]],
      outs: [
        { w: bob, value: UMB(30), memo: 'one note' },
        { w: alice, value: UMB(80) - fee0 - UMB(30) - fee1 },
      ],
    });
    assert.deepEqual(
      [one.tx.data.nf.length, one.tx.data.rings.length, one.tx.fee, shieldedUnits(one.tx)],
      [1, 1, fee1, 50],
    );
    assert.equal(one.tx.data.nf[0], hex(T.nullifierOf(alice.sk, dep.made[0].rho)));
    assert.equal(Buffer.from(one.tx.data.proof, 'base64').length, SH.PROOF_BYTES(1));
    const accounts = t.ch.state.nonces.size;
    const b1 = t.step([one.tx]);
    assert.equal(b1.txs.length, 1);
    st = t.ch.state;
    assert.ok(st.nullifiers.has(one.tx.data.nf[0]) && st.nullifiers.size === nulls0 + 1);
    assert.equal(st.zk.pool, z0.pool + 2 * (UMB(80) - fee0) - fee1);
    assert.equal(st.nonces.size, accounts, 'its one-time sender leaves no account behind');
    one.made.forEach((x, j) => assert.ok(x.rho.equals(T.rhoOf([Buffer.from(one.tx.data.nf[0], 'hex')], j))));
    supplyOk(t);
    refused(
      t,
      pay(t, { nIn: 1, ins: [dep.made[0]], outs: [{ w: bob, value: UMB(80) - fee0 - fee1 }] }).tx,
      /already spent/,
    );
    // the other shapes still spend what these made: the second deposit's note and the one-note payment's change
    const mix = pay(t, {
      ins: [dep2.made[0], one.made[1]],
      outs: [{ w: bob, value: dep2.made[0].value + one.made[1].value - SH.MIN_FEE }],
    });
    assert.equal(t.step([mix.tx]).txs.length, 1);
    assert.equal(t.ch.state.nullifiers.size, nulls0 + 3);
    supplyOk(t);
    // both travel and are stored in the binary form, and lose their proofs like the others
    {
      const { encodeTx, decodeTx } = require('../src/core/txcodec');
      const { txId } = require('../src/core/chain');
      for (const x of [dep.tx, one.tx]) {
        const wire = encodeTx(x);
        assert.ok(
          wire && wire.length < Buffer.from(x.data.proof, 'base64').length + 12000,
          'the proof as bytes, not as text',
        );
        const back = decodeTx(wire, t.g.chainId, { remember: true });
        assert.deepEqual({ ...back, id: x.id }, x);
        assert.equal(txId(back), x.id);
        assert.ok(encodeTx(back).equals(wire));
        const hollow = SH.withoutProof(x);
        assert.ok(SH.proofRemoved(hollow) && txId(hollow) === x.id, 'the same ID without the proof');
        assert.equal(
          SH.viewOf(hollow, (n) => n / DECIMALS).data.proofBytes,
          null,
          "a removed proof's size went with it",
        );
        assert.equal(SH.viewOf(x, (n) => n / DECIMALS).data.proofBytes, SH.PROOF_BYTES(x.data.nf.length));
      }
      assert.deepEqual(
        [SH.viewOf(dep.tx, (n) => n / DECIMALS).data.places, SH.viewOf(one.tx, (n) => n / DECIMALS).data.places],
        [0, 1],
      );
    }
    // and in the record every wallet reads: a slot that is in use says so, whatever it counts
    {
      const { IDX, packIdx, unpackIdx } = require('../src/storage/notelog');
      for (const [x, h] of [
        [dep.tx, b0.height],
        [one.tx, b1.height],
      ]) {
        const rec = SH.noteRecord(x, h, t.g.chainId);
        const slot = packIdx(rec);
        const back = unpackIdx(slot);
        assert.deepEqual([slot.length, back.nf.length, back.h], [IDX, x.data.nf.length, h]);
        assert.ok(SH.recordBytes(back).equals(SH.recordBytes(rec)), 'the record read back is the record written');
        // a payment without nullifiers carries its anchor there: what a wallet numbers its new notes from
        assert.equal(back.anchor === undefined, x.data.nf.length > 0);
        if (!x.data.nf.length) {
          assert.ok(back.anchor.equals(SH.anchorOf(t.g.chainId, x.from, x.nonce)));
          assert.throws(() => SH.recordBytes({ ...back, anchor: undefined }), /carries its anchor/);
          assert.ok(
            !SH.recordBytes({ ...back, anchor: rnd(32) }).equals(SH.recordBytes(rec)),
            'the running hash covers it',
          );
        }
      }
      assert.equal(unpackIdx(Buffer.alloc(IDX)), null, 'an empty slot is not a payment that spent no note');
      const old = packIdx(SH.noteRecord(mix.tx, 9, t.g.chainId));
      old[1] = 0; // as written before these shapes existed
      assert.equal(unpackIdx(old).nf.length, 2);
      const odd = packIdx(SH.noteRecord(one.tx, 9, t.g.chainId));
      odd[1] = 0;
      assert.equal(unpackIdx(odd), null, 'an old slot never counted one note');
      odd[1] = 2;
      assert.equal(unpackIdx(odd), null);
      odd[1] = 1;
      odd[0] = 3;
      assert.equal(unpackIdx(odd), null);
    }
    ok(
      `smaller payments on the chain: coins moved in without spending a note (${Math.round(encodeSize(dep.tx) / 1024)} KB, fee 0.025 UMB, 20 of a block's 2,560 units, no nullifier, notes numbered from the sender and transaction number) and a payment that spends one note (${Math.round(encodeSize(one.tx) / 1024)} KB, fee 0.0625 UMB, 50 units); the notes they make are spent by every shape; a lower fee, another shape's proof, another sender or a second use of the same proof is refused`,
    );
  }
  {
    // "faster-proofs": a payment may carry a proof of the second form once the rule is on
    const off = testChain();
    const f2 = (tt) =>
      pay(tt, { signer: tt.ks[0], amount: UMB(3), outs: [{ w: alice, value: UMB(3) - SH.MIN_FEE }], form: 2 });
    const p2off = f2(off);
    assert.equal(SH.formOf(p2off.tx), 2);
    refused(off, p2off.tx, /second form/);
    const on = testChain({ features: ['shielded', 'faster-proofs'], maxShieldedPerBlock: 4 });
    const a = f2(on);
    on.ch.submitTx(a.tx);
    // the first form is still taken, and takes the room it always took
    const b = pay(on, { signer: on.ks[0], amount: UMB(3), outs: [{ w: alice, value: UMB(3) - SH.MIN_FEE }] });
    on.ch.submitTx(b.tx);
    assert.deepEqual([shieldedUnits(a.tx), shieldedUnits(b.tx), on.ch.shieldedRoom], [48, 80, 320]);
    assert.equal(on.step().txs.filter((x) => x.type === 'shielded').length, 2);
    assert.equal(on.ch.state.zk.count, 4);
    // a block holds 6 two-note payments of the second form where it holds 4 of the first
    for (let i = 0; i < 7; i++)
      on.ch.submitTx(
        pay(on, { signer: on.ks[0], amount: UMB(2), outs: [{ w: alice, value: UMB(2) - SH.MIN_FEE }], form: 2 }).tx,
      );
    assert.equal(on.step().txs.filter((x) => x.type === 'shielded').length, 6);
    assert.equal(on.step().txs.filter((x) => x.type === 'shielded').length, 1, 'the seventh waits a block');
    // a payment whose proof was removed from an old block counts as the second form: a final block is never refused for it
    assert.equal(
      shieldedUnits({ type: 'shielded', data: { nf: ['00'.repeat(32), '11'.repeat(32)], ph: 'ab'.repeat(32) } }),
      48,
    );
    ok(
      'proofs of the second form ("faster-proofs"): refused before the rule is on; once it is, taken beside the first form, at 6 tenths of the room for a two-note payment, so a block holds 6 of them where it held 4; a removed proof counts as the second form',
    );
  }
  {
    // room in a block: private payments have their own, counted by the size of their proofs
    assert.deepEqual(
      [
        txWeight({ type: 'shielded' }),
        txWeight({ type: 'transfer' }),
        shieldedUnits({ type: 'shielded' }),
        shieldedUnits({ type: 'transfer' }),
      ],
      [0, 1, 80, 0],
    );
    // in tenths of a hash's checking work: 10 per hash with a first-form proof, 6 to 8 with a second-form one
    assert.deepEqual([SH.unitsOf(2), SH.unitsOf(4), SH.unitsOf(8)], [80, 140, 260]);
    assert.deepEqual(
      [SH.unitsOf(0, 2), SH.unitsOf(1, 2), SH.unitsOf(2, 2), SH.unitsOf(4, 2), SH.unitsOf(8, 2)],
      [16, 35, 48, 84, 156],
    );
    assert.deepEqual([SH.minFee(2), SH.minFee(4), SH.minFee(8)], [UMB(0.1), UMB(0.175), UMB(0.325)]);
    // 32 two-note payments a block, or as many of the smallest as take the same room; a node
    // holds three blocks' worth of waiting ones, counted by that room
    assert.deepEqual(
      [
        t.ch.maxShieldedPerBlock,
        t.ch.shieldedRoom,
        t.ch.maxShieldedTxs,
        t.ch.maxShieldedPendingUnits,
        t.ch.maxShieldedPending,
      ],
      [32, 2560, 160, 7680, 480],
    );
    assert.equal(t.ch.maxBlockTxs, t.ch.maxTxsPerBlock + 160);
    {
      // a ring is built from the longest version of it made so far: the same bytes as built from nothing
      const st = t.ch.state;
      const fresh = (n) => {
        const r = Buffer.alloc(SH.RING * 32);
        for (let j = 0; j < n; j++) r.write(st.notes.get(String(j)), 32 * j, 'hex');
        return r;
      };
      const sealed = st.zk.sealed;
      assert.ok(sealed >= 8);
      st._zkc.rings.clear();
      st._zkc.full.clear();
      for (const n of [3, 1, sealed, 2, sealed - 1, 0, sealed])
        assert.ok(SH.ringOf(st, 0, n).equals(fresh(n)), `ring of the first ${n} notes`);
      assert.throws(() => SH.ringOf(st, 0, sealed + 1), /reaches past the notes/);
    }
    for (const bad of [0, 3, 257, 4.5, '8'])
      assert.throws(
        () => testChain({ features: ['shielded'], maxShieldedPerBlock: bad }),
        /maxShieldedPerBlock must be/,
      );
    // a chain whose blocks hold four of the smallest, and 100 ordinary payments
    const small = testChain({ features: ['shielded'], maxShieldedPerBlock: 4, maxTxsPerBlock: 100 });
    assert.deepEqual(
      [small.ch.shieldedRoom, small.ch.maxShieldedTxs, small.ch.maxShieldedPendingUnits],
      [320, 20, 5120],
    );
    const other = newKeypair();
    small.step([
      signTx(
        {
          type: 'transfer',
          to: other.address,
          amount: UMB(60),
          nonce: small.ch.nextNonce(small.ks[0].address),
          fee: PARAMS.MIN_FEE,
        },
        small.ks[0],
        small.g.chainId,
        { withPubKey: !small.ch.knowsKey(small.ks[0].address) },
      ),
    ]);
    const five = [];
    for (let i = 0; i < 5; i++) {
      const p = pay(small, { signer: small.ks[0], amount: UMB(5), outs: [{ w: alice, value: UMB(5) - SH.MIN_FEE }] });
      small.ch.submitTx(p.tx);
      five.push(p);
    }
    // ordinary payments from someone else that fill the block's other room to the last place,
    // and pay twice the fee of a private payment, so the block takes them first
    const plain = [];
    for (let n = 1; n <= 101; n++) {
      const tx = signTx(
        { type: 'transfer', to: small.ks[1].address, amount: 1, nonce: n, fee: 2 * SH.MIN_FEE },
        other,
        small.g.chainId,
        { withPubKey: n === 1 },
      );
      small.ch.submitTx(tx);
      plain.push(tx.id);
    }
    const b1 = small.step();
    assert.deepEqual(
      [
        b1.txs.length,
        b1.txs.filter((x) => x.type === 'shielded').length,
        plain.filter((id) => b1.txs.some((x) => x.id === id)).length,
      ],
      [104, 4, 100],
      'a block full of ordinary payments still takes its four private ones, and the other way round',
    );
    assert.equal(
      small.ch.maxBlockTxs,
      120,
      'room for 100 ordinary payments and 20 of the smallest private ones (second-form proofs)',
    );
    // a block with one private payment too many is refused before any proof is looked at
    const calls = { n: 0 };
    const realVerify = T.verifyTransfer;
    T.verifyTransfer = (...a) => {
      calls.n++;
      return realVerify(...a);
    };
    try {
      const over = small.ch.buildProposal(
        small.ks.find((k) => k.address === small.ch.expectedProposer(0)),
        0,
        Date.now(),
      );
      assert.deepEqual(
        [over.txs.length, over.txs.filter((x) => x.type === 'shielded').length],
        [2, 1],
        'the fifth private payment and the 101st ordinary one go into the next block',
      );
      const shieldedOf = (b) => b.txs.filter((x) => x.type === 'shielded');
      const tooMany = { ...over, txs: [...shieldedOf(b1), ...over.txs] };
      assert.throws(() => small.ch.validateProposal(tooMany), /block has too many private payments/);
      assert.equal(calls.n, 0, 'no proof was checked for a block that holds too many');
      // nor can ordinary payments use the room of private ones: 101 of them are one too many
      const plainOf = (b) => b.txs.filter((x) => x.type !== 'shielded');
      const tooManyPlain = { ...over, txs: [...plainOf(b1), ...plainOf(over)] };
      assert.throws(() => small.ch.validateProposal(tooManyPlain), /block has too many payments/);
      assert.throws(
        () => small.ch.validateProposal({ ...over, txs: [...b1.txs, ...over.txs, ...b1.txs.slice(0, 21)] }),
        /bad tx list/,
        'more transactions than both rooms together could hold (100 and 20 of the smallest)',
      );
    } finally {
      T.verifyTransfer = realVerify;
    }
    assert.equal(small.step().txs.filter((x) => x.type === 'shielded').length, 1);
    assert.equal(small.ch.state.zk.count, 10);
    assert.equal(small.ch.state.nonce(other.address), 101);
    // an eight-place payment takes more room than three of the smallest
    assert.ok(SH.unitsOf(8) > 3 * SH.UNIT && SH.unitsOf(8) <= small.ch.shieldedRoom);
    // the room is counted by the work: sixteen payments that spend no note fit where four two-note ones do
    for (let i = 0; i < 17; i++)
      small.ch.submitTx(
        pay(small, { signer: small.ks[0], nIn: 0, amount: UMB(1), outs: [{ w: alice, value: UMB(1) - SH.minFee(0) }] })
          .tx,
      );
    assert.equal(small.ch._pending().units, 340);
    assert.equal(small.step().txs.filter((x) => x.type === 'shielded').length, 16);
    assert.equal(small.step().txs.filter((x) => x.type === 'shielded').length, 1, 'the seventeenth waits a block');
    assert.equal(small.ch._pending().units, 0);
    // a node holds only so many waiting private payments, counted by the room they would take
    const pend = small.ch._pending();
    pend.units = small.ch.maxShieldedPendingUnits - SH.UNIT + 1;
    refused(
      small,
      pay(small, {
        signer: small.ks[0],
        amount: UMB(5),
        outs: [{ w: alice, value: UMB(5) - SH.MIN_FEE }],
        garbage: true,
      }).tx,
      /too many private payments are waiting/,
    );
    small.ch._rebuildPending();
    ok(
      "block room: private payments have their own (32 two-note payments a block by default, set in genesis; 20, 50, 80, 140 or 260 units each with a first-form proof, so 16 payments that spend no note fit where 4 two-note ones do): a block full of ordinary payments that pay more still takes its private ones, and a block full of private ones still takes every ordinary one; one too many of either is refused, the private kind before a proof is checked; a node holds three blocks' worth of waiting ones, by the room they take",
    );
  }
  {
    // another node replays every block from genesis and checks each proof itself
    const blocks = [];
    for (let h = 0; h <= t.ch.height; h++) blocks.push(t.store.get(h));
    const t0 = ms();
    const again = Chain.fromBlocks(JSON.parse(JSON.stringify(blocks)));
    assert.equal(again.state.root(), t.ch.state.root());
    assert.deepEqual(again.state.zk, t.ch.state.zk);
    assert.ok(ms() - t0 > 300, 'the replay checked the proofs itself');
    // a block whose private payment has a broken proof is refused by a node that hasn't seen it
    const bad = JSON.parse(JSON.stringify(blocks));
    const blk = bad.find((b) => b.txs.some((x) => x.type === 'shielded'));
    const stx = blk.txs.find((x) => x.type === 'shielded');
    stx.data.enc = [stx.data.enc[1], stx.data.enc[0]];
    assert.throws(() => Chain.fromBlocks(bad), /mismatch|invalid|bad/);
    // a saved state comes back with the same notes, nullifiers and pool, and the same root
    const snap = JSON.parse(JSON.stringify(t.ch.snapshot()));
    const st = State.fromJSON(snap.state, true);
    assert.equal(st.root(), t.ch.state.root());
    assert.deepEqual(st.zk, t.ch.state.zk);
    assert.equal(st.notes.size, t.ch.state.zk.count);
    assert.equal(new Chain(t.g, { store: t.store, snapshot: snap }).state.root(), t.ch.state.root());
    // light wallets can be shown, with proofs, that a note exists and whether a nullifier is spent
    const root = t.ch.state.root();
    const spentNf = [...t.ch.state.nullifiers.keys()][0];
    for (const key of ['c:0', 'n:' + spentNf, 'x:shielded'])
      assert.ok(verifyStateProof(root, t.ch.state.proof(key)), key);
    assert.deepEqual(t.ch.state.proof('x:shielded').value, { count: t.ch.state.zk.count, pool: t.ch.state.zk.pool });
    // the running hash over the records of every private payment (what light wallets check records against)
    let acc = SH.chunkStart(0);
    let payments = 0;
    for (const b of blocks)
      for (const tx of b.txs)
        if (tx.type === 'shielded') {
          const rec = SH.noteRecord(tx, b.height, t.g.chainId);
          // (a payment without nullifiers has its anchor where they would be)
          assert.equal(SH.recordBytes(rec).length, 5 + 32 + 32 * Math.max(1, tx.data.nf.length) + 128);
          acc = SH.chunkNext(acc, rec);
          payments++;
        }
    assert.equal(payments * 2, t.ch.state.zk.count);
    assert.equal(t.ch.state.chunks.get('0'), hex(acc));
    assert.equal(t.ch.state.chunks.size, 1);
    assert.ok(verifyStateProof(root, t.ch.state.proof('r:0')));
    assert.equal(t.ch.state.proof('r:0').value, hex(acc));
    assert.equal(st.chunks.get('0'), hex(acc), 'a saved state restores it');
    assert.equal(again.state.chunks.get('0'), hex(acc), 'a replay arrives at it');
    assert.ok(!SH.chunkStart(0).equals(SH.chunkStart(1)));
    const unspent = 'n:' + hex(rnd(32));
    assert.ok(verifyAbsence(root, t.ch.state.absenceProof(unspent)));
    // a chain that never used private payments has the same state tree as before the feature existed
    const plain = testChain({ features: ['shielded'] });
    plain.step();
    assert.ok(!plain.ch.state.leaves().some(([k]) => /^(c:|n:|r:|x:shielded)/.test(k)));
    ok(
      'every node checks the proofs itself when it replays blocks; a block with a tampered private payment is refused; saved states restore the notes, nullifiers, pool and the running hash over the records; notes, spent nullifiers and that hash can be proven to light wallets',
    );
  }
  {
    // A payment's ID covers its proof by the proof's hash, so a block that is final can be
    // stored, and handed to a node catching up, with the hash in the proof's place.
    const { txId, canonical, stripSig, blockHash } = require('../src/core/chain');
    const { encodeTx, decodeTx, proofBytesOf } = require('../src/core/txcodec');
    const { BlockStore } = require('../src/storage/blockstore');
    const { decodeBlock } = require('../src/storage/blockcodec');
    const fresh = pay(t, { signer: t.ks[0], amount: UMB(3), outs: [{ w: alice, value: UMB(3) - SH.MIN_FEE }] });
    const one = fresh.tx;
    const bytes = Buffer.from(one.data.proof, 'base64');
    const { proof: _proof, ...rest } = one.data;
    assert.equal(
      one.id,
      C.hashHex(canonical({ ...stripSig(one), data: { ...rest, ph: C.hashHex(bytes) } })),
      "the ID is the transaction's hash with the proof replaced by the proof's hash",
    );
    const flipped = Buffer.from(bytes);
    flipped[1000] ^= 1;
    assert.notEqual(txId({ ...one, data: { ...one.data, proof: flipped.toString('base64') } }), one.id);
    const bare = SH.withoutProof(one);
    assert.ok(SH.proofRemoved(bare) && !SH.proofRemoved(one));
    assert.deepEqual(Object.keys(bare.data).sort(), ['cm', 'enc', 'nf', 'ph', 'rings']);
    assert.equal(bare.data.ph, C.hashHex(bytes));
    assert.equal(txId(bare), one.id, 'the same ID without the proof');
    assert.equal(SH.withoutProof(bare), bare);
    const plainTx = signTx(
      { type: 'transfer', to: t.ks[1].address, amount: 5, nonce: 99, fee: PARAMS.MIN_FEE },
      t.ks[0],
      t.g.chainId,
    );
    assert.equal(SH.withoutProof(plainTx), plainTx, 'only private payments have a proof to remove');
    // the proof and a hash side by side, or a proof in other base64: hashed as they stand, and refused
    const both = { ...one, data: { ...one.data, ph: C.hashHex(bytes) } };
    assert.notEqual(txId(both), one.id);
    assert.throws(() => SH.checkShape(both, txId(both)), /not both/);
    const loose = { ...one, data: { ...one.data, proof: one.data.proof + '\n' } };
    assert.notEqual(txId(loose), one.id, 'two texts for the same bytes never share an ID');
    assert.throws(() => SH.checkShape(loose, txId(loose)), /carries a proof of/);
    assert.throws(() => SH.checkShape({ ...bare, data: { ...bare.data, ph: 'xyz' } }, 'x'), /needs its proof/);
    assert.throws(() => SH.checkShape({ ...bare, data: { ...rest } }, 'x'), /needs its proof/);

    // travelling and stored as bytes: a quarter smaller than JSON with base64, and exact
    const wire = encodeTx(one);
    assert.ok(wire[2] & 64, 'binary form');
    assert.ok(
      wire.length < 0.77 * JSON.stringify(one).length,
      `${wire.length} bytes against ${JSON.stringify(one).length}`,
    );
    const back = decodeTx(wire, t.g.chainId, { remember: true });
    assert.deepEqual({ ...back, id: one.id }, one);
    assert.equal(txId(back), one.id);
    assert.ok(proofBytesOf(back).equals(bytes), "the proof's bytes are read where they arrived");
    assert.ok(encodeTx(back).equals(wire));
    const { sig: _sig, ...unsigned } = bare;
    const small = encodeTx(unsigned, { allowNoSig: true });
    assert.ok(small.length < 0.04 * wire.length, `${small.length} bytes once the block is old`);
    assert.throws(() => decodeTx(small, t.g.chainId), /bad transaction encoding/, 'never accepted from the relay');
    assert.throws(() => decodeTx(encodeTx(bare), t.g.chainId), /bad transaction encoding/);
    assert.deepEqual({ ...decodeTx(small, t.g.chainId, { allowNoSig: true }), id: one.id }, unsigned);

    // as a new payment, or in a proposal, the form without the proof is refused; the real one still gets in
    refused(t, bare, /needs its proof/);
    t.ch.submitTx(one);
    const signer = t.ks.find((k) => k.address === t.ch.expectedProposer(0));
    const b = t.ch.buildProposal(signer, 0, t.ch.tip.timestamp + 1000);
    assert.ok(b.txs.includes(one));
    const hollow = { ...b, txs: b.txs.map((x) => SH.withoutProof(x)) };
    assert.equal(blockHash(hollow), b.hash, 'the same block by its hash');
    assert.throws(() => t.ch.validateProposal(hollow), /needs its proof/);
    b.commit = {
      round: 0,
      sigs: t.ks.map((k) => ({ v: k.address, s: signVote(k, t.g.chainId, b.height, 0, 'precommit', b.hash).sig })),
    };
    t.ch.addBlock(b);
    while (t.ch.height < 45) t.step();
    // (one more payment in a block that will still be recent when the old ones are cut)
    t.step([pay(t, { signer: t.ks[0], amount: UMB(2), outs: [{ w: alice, value: UMB(2) - SH.MIN_FEE }] }).tx]);

    // once blocks are final: a node that gets them without proofs and signatures arrives at the same state, checking no proof
    const blocks = [];
    for (let h = 0; h <= t.ch.height; h++) blocks.push(JSON.parse(JSON.stringify(t.store.get(h))));
    const strip = (x) => {
      const { sig: _sig2, ...r } = x;
      return SH.withoutProof(r);
    };
    const hollowed = () => blocks.map((blk) => (blk.height ? { ...blk, txs: blk.txs.map(strip) } : blk));
    const payments = blocks.flatMap((blk) => blk.txs).filter((x) => x.type === 'shielded');
    assert.ok(payments.length >= 8);
    const realVerify = T.verifyTransfer;
    let checks = 0;
    T.verifyTransfer = (...a) => {
      checks++;
      return realVerify(...a);
    };
    try {
      const again = Chain.fromBlocks(hollowed());
      assert.equal(checks, 0);
      assert.equal(again.state.root(), t.ch.state.root());
      assert.deepEqual(again.state.zk, t.ch.state.zk);
      assert.deepEqual([...again.state.nullifiers.keys()].sort(), [...t.ch.state.nullifiers.keys()].sort());
      // only some of a block's proofs removed: the ones that are there are checked
      const mixed = hollowed();
      let kept = 0;
      for (const blk of mixed)
        blk.txs = blk.txs.map((x) => {
          const orig = payments.find((y) => y.id === x.id);
          if (!orig || kept >= 2) return x;
          kept++;
          return orig;
        });
      Chain.fromBlocks(mixed);
      assert.equal(checks, 2);
    } finally {
      T.verifyTransfer = realVerify;
    }
    // what stays is still covered by the block's hash: nothing in it can be changed
    const tamper = (change, why) => {
      const bad = hollowed();
      const blk = bad.find((x) => x.height && x.txs.some((y) => y.type === 'shielded'));
      change(
        blk.txs.find((y) => y.type === 'shielded'),
        blk,
      );
      assert.throws(() => Chain.fromBlocks(bad), why);
    };
    tamper((x) => (x.data = { ...x.data, ph: hex(rnd(32)) }), /txRoot mismatch/);
    tamper((x) => (x.data = { ...x.data, nf: [x.data.nf[1], x.data.nf[0]] }), /txRoot mismatch/);
    tamper((x) => (x.data = { ...x.data, cm: [x.data.cm[0], hex(rnd(32))] }), /txRoot mismatch/);
    tamper((x) => (x.data = { ...x.data, enc: [x.data.enc[1], x.data.enc[0]] }), /txRoot mismatch/);
    tamper((x) => (x.fee += 1), /txRoot mismatch/);
    // and it is the commit that carries such a block: without 2/3 of stake behind it, it is refused
    tamper((x, blk) => (blk.commit = { round: 0, sigs: blk.commit.sigs.slice(0, 2) }), /commit|2\/3|stake|quorum/i);

    // the block store removes proofs from old blocks together with the signatures
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-zk-prune-'));
    const opts = { segmentSize: 10, keepSignatures: 15, syncWrites: true };
    let store = new BlockStore(path.join(dir, 'a'), opts);
    const kept = new Chain(t.g, { store });
    for (const blk of blocks.slice(1)) kept.addBlock(JSON.parse(JSON.stringify(blk)));
    // (what the transactions of the blocks that will be cut take, before and after)
    const txBytesBelow = (limit) => {
      let sum = 0;
      for (let h = 1; h < limit; h++) for (const x of store.get(h).txs) sum += encodeTx(x, { allowNoSig: true }).length;
      return sum;
    };
    const before = txBytesBelow(30);
    while (store.pruneStep(kept.height))
      await new Promise((r) => {
        setTimeout(r, 20);
      });
    const cut = store.prunedBelow();
    assert.equal(cut, 30, 'segments wholly older than 15 blocks');
    const where = (id) => {
      for (const blk of blocks) {
        const i = blk.txs.findIndex((x) => x.id === id);
        if (i >= 0) return [blk.height, i];
      }
      return null;
    };
    let gone = 0;
    let there = 0;
    for (const pmt of payments) {
      const [h, i] = where(pmt.id);
      const got = store.get(h).txs[i];
      assert.equal(got.id, pmt.id);
      assert.deepEqual(store.getTx(h, i), got);
      if (h < cut) {
        assert.ok(SH.proofRemoved(got) && got.sig === undefined, `block ${h}`);
        assert.equal(got.data.ph, C.hashHex(Buffer.from(pmt.data.proof, 'base64')));
        assert.deepEqual(got.data.enc, pmt.data.enc);
        gone++;
      } else {
        assert.equal(got.data.proof, pmt.data.proof);
        assert.equal(got.sig, pmt.sig);
        there++;
      }
    }
    assert.ok(gone >= 6 && there >= 1, `${gone} old payments and ${there} recent`);
    const after = txBytesBelow(30);
    assert.ok(after < 0.05 * before, `${after} bytes left of ${before}`);
    store.close();
    // reopened; a new node catches up from what this store hands out, checking only the proofs still there
    store = new BlockStore(path.join(dir, 'a'), opts);
    const served = [];
    for (let h = 0; h <= kept.height; h++) served.push(decodeBlock(store.getRaw(h), { txId }));
    checks = 0;
    T.verifyTransfer = (...a) => {
      checks++;
      return realVerify(...a);
    };
    try {
      const late = Chain.fromBlocks(served);
      assert.equal(late.state.root(), t.ch.state.root());
      assert.equal(checks, there);
    } finally {
      T.verifyTransfer = realVerify;
    }
    // the app and the explorer say so
    const [oh, oi] = where(payments[0].id);
    const view = SH.viewOf(store.get(oh).txs[oi], (x) => x / DECIMALS);
    assert.ok(view.data.proofRemoved && view.data.places === payments[0].data.nf.length);
    assert.equal(
      view.data.proofBytes,
      null,
      'its size went with it (it depends on the form, which only the proof said)',
    );
    assert.ok(!SH.viewOf(payments[0], (x) => x / DECIMALS).data.proofRemoved);
    store.close();
    fs.rmSync(dir, { recursive: true, force: true });
    ok(
      `old proofs can be removed: a payment's ID covers its proof by the proof's hash, so the same ID, transaction root and block hash hold with the hash in the proof's place; that form is refused as a new payment and in a proposal, and accepted in a block that is final (no proof checked, same state; nothing else in it can be changed); the block store removed the proofs of ${gone} old payments with their signatures (their transactions went from ${Math.round(before / 1024).toLocaleString('en-US')} KB to ${Math.round(after / 1024)} KB) and a node caught up from it; on the wire a payment is ${wire.length.toLocaleString('en-US')} bytes, not ${JSON.stringify(one).length.toLocaleString('en-US')}`,
    );
  }
  {
    // addresses and encrypted notes
    const w = zkWallet();
    const d = decodeAddress(w.address);
    assert.ok(d.owner.equals(w.owner) && Buffer.from(d.kemPub).equals(Buffer.from(w.kem.publicKey)));
    assert.ok(w.address.startsWith('uz1'));
    const i = 40;
    const typo = w.address.slice(0, i) + (w.address[i] === 'A' ? 'B' : 'A') + w.address.slice(i + 1);
    assert.throws(() => decodeAddress(typo), /mistake in it/);
    assert.throws(() => decodeAddress('umb1' + '0'.repeat(40)), /not a private address/);
    assert.throws(() => decodeAddress(w.address.slice(0, 30)), /incomplete/);
    assert.throws(() => decodeAddress(w.address + '!'), /incomplete|mistake/);
    const cm = rnd(32),
      r = rnd(32);
    const enc = sealNote(w.kem.publicKey, cm, { value: 123_456_789, r, memo: 'für Zoë ☕' });
    assert.equal(enc.length, SH.ENC_BYTES);
    assert.deepEqual(openNote(w.kem.secretKey, cm, enc), { value: 123_456_789, r, memo: 'für Zoë ☕' });
    assert.equal(openNote(w.kem.secretKey, rnd(32), enc), null, 'bound to its commitment');
    for (const at of [1, 600, 2 + SH.KEM_ROOM + 3, 2 + SH.KEM_ROOM + 20, SH.ENC_BYTES - 1]) {
      const badEnc = Buffer.from(enc);
      badEnc[at] ^= 1;
      assert.equal(openNote(w.kem.secretKey, cm, badEnc), null, `byte ${at} changed`);
    }
    assert.equal(
      sealNote(w.kem.publicKey, cm, { value: 1, r }).length,
      sealNote(w.kem.publicKey, cm, { value: 2 ** 52 - 1, r, memo: 'x'.repeat(MEMO_MAX) }).length,
    );
    assert.throws(() => sealNote(w.kem.publicKey, cm, { value: 1, r, memo: 'x'.repeat(MEMO_MAX + 1) }), /at most/);
    ok(
      'private addresses carry a check that catches typing errors; encrypted notes are all the same size, open only with the right key and commitment, and any changed byte is refused',
    );
  }
  {
    // the wallet, through the engine, on a local test network
    const { UmbraEngine } = require('../src/core/engine');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-zk-'));
    const PASS = 'correct horse battery staple';
    const e = new UmbraEngine(dir, { autostart: false });
    await e.init();
    e.setup(PASS);
    e.tryProduce();
    const micro = (x) => Math.round(x * 1e6);
    let v = e.shieldedOverview();
    assert.ok(v.on && v.available && v.experimental && v.address.startsWith('uz1'));
    assert.deepEqual(
      [v.balance, v.pool.notes, v.perBlock, v.ringSize, v.maxNotes, v.proofForm],
      [0, 0, 53, 16384, 8, 2],
    );
    assert.deepEqual(
      v.fees.map((f) => [f.notes, f.fee]),
      [
        [0, 0.025],
        [1, 0.0625],
        [2, 0.1],
        [4, 0.175],
        [8, 0.325],
      ],
    );
    await assert.rejects(async () => e.sendShielded({ to: bob.address, amount: 1 }), /not enough private balance/);
    await assert.rejects(async () => e.shield({ amount: 0 }), /enter a positive amount/);
    const pub0 = e.chain.state.bal(e.wallet.address);
    // coins moved in spend no note: the shortest proof and a quarter of a payment's fee
    const r1 = await e.shield({ amount: 500 });
    assert.ok(r1.id && r1.fee === 0.025);
    assert.deepEqual([r1.notes, r1.places, r1.hiddenAmong], [0, 0, []]);
    await e.shield({ amount: 40 }); // a second note, in the same block
    assert.deepEqual(
      [...e.chain.mempool.values()].map((x) => [x.data.nf.length, x.fee, Buffer.from(x.data.proof, 'base64').length]),
      [
        [0, UMB(0.025), SH.PROOF_BYTES(0, 2)],
        [0, UMB(0.025), SH.PROOF_BYTES(0, 2)],
      ],
    );
    assert.deepEqual(
      e.shieldedOverview().history.map((h) => [h.waiting, h.height]),
      [
        [true, undefined],
        [true, undefined],
      ],
    );
    e.tryProduce();
    v = e.shieldedOverview();
    assert.deepEqual([v.balance, v.notes.length, v.pool.notes, v.pool.coins], [540, 2, 4, 540]);
    assert.deepEqual(
      v.history.map((h) => [h.waiting, h.height]),
      [
        [false, e.chain.height],
        [false, e.chain.height],
      ],
      'the wallet sees its payments arrive in a block',
    );
    const proposerCut = (b) =>
      b.proposer === e.wallet.address ? b.txs.reduce((x, tx) => x + tx.fee, 0) + PARAMS.BLOCK_REWARD * 0.6 : 0;
    assert.equal(e.chain.state.bal(e.wallet.address), pub0 - UMB(540.05) + proposerCut(e.chain.tip));
    // pay a private address. One of the notes covers it, so the payment spends that one alone
    // (the smallest that does) and the change comes back; the recipient's wallet (another
    // seed) can read the note and its message
    const r2 = await e.sendShielded({ to: bob.address, amount: 120.5, memo: 'thanks for lunch' });
    assert.deepEqual([r2.notes, r2.places, r2.fee, r2.hiddenAmong], [1, 1, 0.0625, [4]]);
    v = e.shieldedOverview();
    assert.equal(v.pending, 500, 'a note being spent is set aside until the payment is in a block');
    assert.equal(v.balance, 40);
    await assert.rejects(
      async () => e.sendShielded({ to: bob.address, amount: 45 }),
      /this needs 45\.0625 UMB including the fee, and 40 UMB is free \(500 UMB more is in a payment that isn't in a block yet/,
    );
    e.tryProduce();
    const sent = e.chain.tip.txs.find((x) => x.id === r2.id);
    assert.ok(sent && sent.amount === undefined && sent.to === undefined && !e.chain.state.nonces.has(sent.from));
    const got = [0, 1].map((j) =>
      openNote(bob.kem.secretKey, Buffer.from(sent.data.cm[j], 'hex'), Buffer.from(sent.data.enc[j], 'base64')),
    );
    assert.deepEqual([got[0].value, got[0].memo, got[1]], [UMB(120.5), 'thanks for lunch', null]);
    assert.deepEqual(
      [sent.data.nf.length, sent.fee, Buffer.from(sent.data.proof, 'base64').length],
      [1, UMB(0.0625), SH.PROOF_BYTES(1, 2)],
    );
    v = e.shieldedOverview();
    assert.deepEqual([v.balance, v.pending, v.notes.map((x) => x.value)], [419.4375, 0, [379.4375, 40]]);
    await assert.rejects(async () => e.sendShielded({ to: bob.address, amount: 500 }), /not enough private balance/);
    // more than either note holds: both go in (a two-place payment), and one comes back
    const r3 = await e.unshield({ amount: 400 });
    assert.deepEqual([r3.notes, r3.places, r3.fee, r3.hiddenAmong], [2, 2, 0.1, [6, 6]]);
    e.tryProduce();
    v = e.shieldedOverview();
    assert.deepEqual([micro(v.balance), v.notes.length], [19_337_500, 1]);
    assert.ok(r3.id);
    assert.equal(e.chain.state.totalSupply(), PARAMS.TOTAL_SUPPLY);

    // many small notes: a payment takes as many as it needs, up to eight in one transaction...
    for (let i = 0; i < 9; i++) {
      await e.shield({ amount: 2 });
      if (i % 5 === 4) e.tryProduce(); // (a block now and then, as on a live network)
    }
    e.tryProduce();
    v = e.shieldedOverview();
    assert.deepEqual([micro(v.balance), v.notes.length], [37_337_500, 10]);
    // ...and when eight are not enough, it first combines eight into one, waits for the block, and then pays.
    // The fees for that are counted: of 37.3375 UMB in ten notes, 36.8375 can be sent (0.325 to combine
    // eight, 0.175 for the payment that then spends three), and not a coin more
    assert.deepEqual(e._shPlan(UMB(36.8)), { steps: 1, most: UMB(36.8375) });
    assert.deepEqual(e._shPlan(UMB(36.9)), { steps: null, most: UMB(36.8375) });
    await assert.rejects(
      async () => e.sendShielded({ to: bob.address, amount: 36.9 }),
      /your 10 notes hold 37\.3375 UMB, a payment spends 8 at a time, and combining them first costs 0\.325 UMB a time\. The most you could send is 36\.8375 UMB/,
    );
    await assert.rejects(
      async () => e.sendShielded({ to: bob.address, amount: 37.3 }),
      /not enough private balance: this needs 37\.3625 UMB/,
    );
    const steps = [];
    e.on('event', (ev) => {
      if (/combining 8 of your 10 notes first/.test(ev.text)) steps.push(ev.text);
    });
    const h0 = e.chain.height;
    const run = { done: false };
    const paying = e.sendShielded({ to: bob.address, amount: 35, memo: 'ten notes' }).finally(() => {
      run.done = true;
    });
    while (!run.done) {
      await new Promise((res) => {
        setTimeout(res, 100);
      });
      if (e.shieldedOverview().busy) e.tryProduce(); // blocks keep coming while it works
    }
    const r4 = await paying;
    assert.equal(steps.length, 1);
    assert.deepEqual([r4.notes, r4.places, r4.fee], [3, 4, 0.175]);
    e.tryProduce();
    const mine = [];
    for (let h = h0 + 1; h <= e.chain.height; h++)
      for (const x of e.chain.getBlock(h).txs) if (x.type === 'shielded') mine.push(x);
    assert.deepEqual(
      mine.map((x) => [x.data.nf.length, x.fee]),
      [
        [8, UMB(0.325)],
        [4, UMB(0.175)],
      ],
      'an eight-note payment to itself, then the payment',
    );
    const paid = openNote(
      bob.kem.secretKey,
      Buffer.from(mine[1].data.cm[0], 'hex'),
      Buffer.from(mine[1].data.enc[0], 'base64'),
    );
    assert.deepEqual([paid.value, paid.memo], [UMB(35), 'ten notes']);
    v = e.shieldedOverview();
    assert.deepEqual([micro(v.balance), v.notes.length, v.busy], [1_837_500, 1, null]);
    assert.equal(e.chain.state.totalSupply(), PARAMS.TOTAL_SUPPLY);

    // combining by hand: the smallest notes (up to eight) become one
    await assert.rejects(async () => e.combineShielded(), /fewer than two free private notes/);
    await e.shield({ amount: 7 });
    e.tryProduce();
    assert.equal(e.shieldedOverview().notes.length, 2);
    const r5 = await e.combineShielded();
    assert.deepEqual([r5.notes, r5.places], [2, 2]);
    e.tryProduce();
    v = e.shieldedOverview();
    assert.deepEqual([micro(v.balance), v.notes.length], [8_737_500, 1]);
    assert.deepEqual(
      v.history.slice(0, 4).map((h) => h.kind),
      ['combined notes', 'made private', 'sent privately', 'combined notes'],
    );
    assert.ok(v.history.length === 17 && v.history.every((h) => !h.waiting && h.height > 0));
    // the explorer view shows what is public about a private payment and nothing else
    const view = e.block({ height: e.chain.height }).txs[0];
    assert.deepEqual(
      [view.type, view.from, view.to, view.amount, view.data.private],
      ['shielded', null, null, 0, true],
    );
    assert.equal(e.overview().shielded.balance, v.balance);
    ok(
      'the wallet: coins made private without spending a note (0.025 UMB), a private address paid from the one note that covers it (0.0625 UMB) with a message only the recipient reads, coins made public again from two notes; a larger payment takes along as many notes as its shape has places; one that needs ten notes combines eight first, waits for the block and then pays, by itself; notes being spent are set aside until their payment is in a block, and each payment shows the block it arrived in',
    );

    {
      // a block whose private payments this node has not seen yet: the workers check their
      // proofs, all at once, and the chain's own look at the block is then quick
      const tc = { ch: e.chain, g: { chainId: e.chainId } };
      const n0 = e.chain.nextNonce(e.wallet.address);
      const mk = (i, garbage) =>
        pay(tc, {
          signer: e.wallet,
          amount: UMB(3),
          nonce: n0 + i,
          outs: [{ w: alice, value: UMB(3) - SH.MIN_FEE }],
          garbage,
        }).tx;
      const good = [mk(0), mk(1), mk(2)];
      const bad = mk(3, true);
      // The next block as its proposer would send it, holding the three. (This node checked
      // their proofs when it took them; forget that, to stand in for a node that never saw them.)
      const { blockHash, txRootOf } = require('../src/core/chain');
      for (const x of good) e.chain.submitTx(x);
      const proposer = e.signers().find((k) => k && k.address === e.chain.expectedProposer());
      const block = e.chain.buildProposal(proposer, 0, Date.now());
      const privateIn = (b) => b.txs.filter((x) => x.type === 'shielded').length;
      assert.equal(privateIn(block), 3);
      const forget = () => good.forEach((x) => e.chain.state._zkc.ok.delete(x.id));
      forget();
      const rehash = (b) => {
        const out = { ...b, txRoot: txRootOf(b.txs), txCount: b.txs.length };
        out.hash = blockHash(out);
        out.sig = C.toHex(C.provider().dsa.sign(proposer.secretKey, C.fromHex(out.hash))); // (as its proposer would sign it)
        return out;
      };
      assert.equal(e._blockProofs({ ...block, height: block.height + 1 }), null, 'only for the next block');
      // a body that is not the one the hash names (the hash is what was signed): no proof is looked at
      assert.equal(e._blockProofs({ ...block, txs: [...block.txs, bad] }), null);
      assert.equal(e._blockProofs({ ...block, txs: [bad], txCount: 1 }), null);
      assert.equal(e._blockProofs({ ...block, txs: block.txs.slice(1), txCount: block.txs.length - 1 }), null);
      // more private payments than a block may hold: refused by the chain, so no proof is looked at
      // (a devnet has every rule on, "private-room" too: twice the genesis room)
      assert.equal(e.chain.shieldedRoom, 2 * SH.UNIT * e.chain.maxShieldedPerBlock);
      const fit = Math.floor(e.chain.shieldedRoom / SH.unitsOfTx(good[0]));
      const many = Array.from({ length: fit + 1 }, () => ({ ...good[0], id: hex(rnd(32)) }));
      assert.equal(e._blockProofs(rehash({ ...block, txs: many })), null);
      assert.equal(e.zkPool.backlog, 0);
      const calls = { n: 0 };
      const realVerify = T.verifyTransfer;
      T.verifyTransfer = (...a) => {
        calls.n++;
        return realVerify(...a);
      };
      try {
        const checked0 = e.zkPool.checked;
        const wait = e._blockProofs(block);
        const again = e._blockProofs(block); // the same proposal sent again: no second check
        assert.ok(wait && again);
        await Promise.all([wait, again]);
        assert.deepEqual(
          good.map((x) => SH.proofKnown(e.chain.state, x.id)),
          [true, true, true],
        );
        assert.equal(e.zkPool.checked - checked0, 3, 'each proof was checked once');
        assert.equal(e._blockProofs(block), null, 'nothing is left to check');
        // a block that does hold a payment with a bad proof: the workers find it, the chain refuses it
        const withBad = rehash({ ...block, txs: [...block.txs, bad] });
        await e._blockProofs(withBad);
        assert.equal(SH.proofKnown(e.chain.state, bad.id), false);
        assert.equal(e.zkPool.checked - checked0, 4);
        assert.throws(() => e.chain.validateProposal(withBad), /invalid proof/);
        assert.throws(() => e.chain.submitTx(bad), /invalid proof/);
        const b = e.tryProduce();
        assert.equal(e.chain.height, block.height);
        assert.equal(privateIn(b), 3);
        assert.equal(calls.n, 0, 'the thread that runs the chain checked no proof itself');
      } finally {
        T.verifyTransfer = realVerify;
      }
      // the order of work in the pool, on one that never starts a worker (so everything stays where it is put)
      const { ZkPool } = require('../src/zk/pool');
      const q = new ZkPool({ threads: 1, seg: SH.SEG, ringBits: SH.RING_BITS });
      q.started = true;
      const job = (i) => ({ nf: [0, 0], i });
      const pa = q.verify(job(1), { key: 'a' });
      const pb = q.verify(job(2), { key: 'b' });
      q.verify(job(3), { key: 'c', urgent: true });
      assert.strictEqual(q.verify(job(2), { key: 'b' }), pb, 'one check per payment');
      assert.strictEqual(
        q.verify(null, { key: 'b', urgent: true }),
        pb,
        'and it moves ahead once a block waits for it',
      );
      q.prove({ inputs: [0, 0], i: 9 }); // the wallet's own proof goes first
      assert.deepEqual([q.urgent.map((j) => j.args.i), q.queue.map((j) => j.args.i)], [[9, 3, 2], [1]]);
      assert.deepEqual([q.backlog, q.has('a'), q.has('nobody')], [4, true, false]);
      // (a node lets as much work wait as the private payments it holds: three blocks' room)
      assert.deepEqual(
        [q.maxWaiting, q.maxUnits, e.zkPool.maxWaiting, e.zkPool.maxUnits],
        [96, 0, e.chain.maxShieldedPending, e.chain.maxShieldedPendingUnits],
      );
      {
        // by work: a few large proofs fill what many small ones would
        const w = new ZkPool({ threads: 1, waiting: 1000, waitingUnits: 300 });
        w.started = true;
        for (let i = 0; i < 3; i++) w.verify(job(i), { key: 'big' + i, units: 80 });
        assert.equal(await w.verify(job(9), { key: 'big9', units: 80 }), null, 'a fourth large one is turned away');
        assert.ok(w.has('big2') && !w.has('big9') && w.queueUnits === 240);
        w.verify(job(8), { key: 'small', units: 16 });
        w.verify(null, { key: 'big0', urgent: true }); // (moved ahead: no longer counted as waiting)
        assert.equal(w.queueUnits, 176);
        w.close();
      }
      for (let i = q.queue.length; i < q.maxWaiting; i++) q.verify(job(100 + i), { key: 'k' + i });
      assert.equal(await q.verify(job(0), { key: 'late' }), null, 'arriving proofs are refused when too many wait');
      assert.equal(
        await q.verify(null, { key: 'late', urgent: true }),
        null,
        '(and nothing to check is nothing to check)',
      );
      q.verify(job(0), { key: 'late', urgent: true });
      assert.ok(q.has('late') && q.urgent.length === 4, "a waiting block's proofs never are");
      q.close();
      assert.deepEqual([await pa, await pb, q.backlog], [null, null, 0]);
      assert.ok(
        new ZkPool({ threads: 3 }).size === 3 && new ZkPool({ threads: 99 }).size === 8 && new ZkPool({}).size >= 1,
      );
      ok(
        "proofs of a block this node hasn't seen are checked on the workers, each once, before the chain looks at the block: the thread that runs consensus checks none itself; a bad proof is known as bad and the block refused; a body that isn't the one the signed hash names, or that holds more private payments than a block may, costs no proof check at all; a waiting block's proofs go ahead of arriving payments and are never refused for a full queue",
      );
    }

    // the node's store of records: what its own wallet and light wallets read
    const { IDX, ENC, unpackIdx } = require('../src/storage/notelog');
    const total = e.chain.state.zk.count / 2;
    assert.equal(e.noteLog.count, total);
    const idx0 = e.noteLog.rawIdx(0, total);
    const enc0 = e.noteLog.rawEnc(0, total);
    assert.deepEqual([idx0.length, enc0.length], [total * IDX, total * ENC]);
    {
      // the stored records give the running hash the chain holds, and carry each payment's block and transaction
      let acc = SH.chunkStart(0);
      const recs = e.noteLog.read(0, total);
      for (const r of recs) acc = SH.chunkNext(acc, r);
      assert.equal(hex(acc), e.chain.state.chunks.get('0'));
      const last = recs[total - 1];
      const tx = e.chain.getBlock(last.h).txs.find((x) => x.id === hex(last.id));
      assert.ok(tx && tx.data.cm[1] === hex(last.cm[1]) && Buffer.from(tx.data.enc[0], 'base64').equals(last.enc[0]));
    }
    // what it sends a light wallet: the records, with proof of the pool's size and of the running hash
    const asked = (type, body) => {
      let reply = null;
      const peer = { send: (t2, d) => (reply = { t: t2, d }) };
      assert.equal(e._shServe(type, body, peer), true);
      return reply;
    };
    {
      const r = asked('getnotes', { id: 7, chunk: 0, from: 3 });
      assert.deepEqual([r.t, r.d.id, r.d.chunk, r.d.from, r.d.height], ['notes', 7, 0, 3, e.chain.height]);
      assert.ok(Buffer.from(r.d.recs, 'base64').equals(idx0.subarray(3 * IDX)));
      const root = e.chain.state.root();
      assert.deepEqual(
        r.d.items.map((it) => [it.key, verifyStateProof(root, it)]),
        [
          ['x:shielded', true],
          ['r:0', true],
        ],
      );
      const none = asked('getnotes', { id: 8, chunk: 5, from: 0 }); // a chunk the chain hasn't reached
      assert.equal(none.d.recs, '');
      // (the size of the tree is the genesis's: a test network's has a million buckets)
      assert.ok(
        none.d.items[1].absent && verifyAbsence(root, none.d.items[1], e.chain.treeBits),
        'with proof that it is empty',
      );
      assert.equal(e.chain.treeBits, 20);
      const page = asked('getnoteenc', { id: 9, from: 2, n: 3 });
      assert.ok(Buffer.from(page.d.enc, 'base64').equals(enc0.subarray(2 * ENC, 5 * ENC)));
      assert.equal(Buffer.from(asked('getnoteenc', { id: 1, from: 0, n: 100000 }).d.enc, 'base64').length, total * ENC);
      for (const bad of [
        { chunk: -1, from: 0 },
        { chunk: 0, from: -1 },
        { chunk: 0.5, from: 0 },
        { chunk: 0, from: 5000 },
        {},
      ])
        assert.equal(asked('getnotes', bad), null, 'a malformed question gets no answer');
      assert.equal(asked('getnoteenc', { from: 0, n: 0 }), null);
      assert.equal(e._shServe('getproof', {}, {}), false, 'other messages are left to the engine');
    }
    // the wallet's records are rebuilt from the store: after losing them, and after a restore from the 24 words
    const phrase = e.recoveryPhrase({ password: PASS });
    const words = phrase.words.join(' ');
    e.stop();
    fs.rmSync(path.join(dir, 'wallet-meta.json'));
    const reopen = async () => {
      const x = new UmbraEngine(dir, { autostart: false });
      await x.init();
      x.unlock(PASS);
      await new Promise((res) => {
        setTimeout(res, 80);
      });
      return x;
    };
    const e1 = await reopen();
    const v1 = e1.shieldedOverview();
    assert.deepEqual(
      [micro(v1.balance), v1.notes.length, v1.address, v1.scanned],
      [8_737_500, 1, v.address, e1.chain.state.zk.count],
    );
    e1.stop();
    // the store itself is rebuilt from the node's blocks: when it is gone...
    for (const f of ['notes.idx', 'notes.enc']) fs.rmSync(path.join(dir, 'db', f));
    const e2 = await reopen();
    assert.ok(e2.noteLog.rawIdx(0, total).equals(idx0) && e2.noteLog.rawEnc(0, total).equals(enc0));
    assert.equal(micro(e2.shieldedOverview().balance), 8_737_500);
    e2.stop();
    // ...when its end was cut off mid-write...
    fs.truncateSync(path.join(dir, 'db', 'notes.idx'), (total - 2) * IDX + 99);
    const e3 = await reopen();
    assert.ok(e3.noteLog.rawIdx(0, total).equals(idx0) && e3.noteLog.rawEnc(0, total).equals(enc0));
    e3.stop();
    // ...and when a record in it is not what the chain holds
    {
      const f = path.join(dir, 'db', 'notes.idx');
      const raw = fs.readFileSync(f);
      raw[(total - 1) * IDX + 50] ^= 1;
      fs.writeFileSync(f, raw);
    }
    const e4 = await reopen();
    assert.ok(e4.noteLog.rawIdx(0, total).equals(idx0), 'read again from the blocks');
    assert.ok(e4.events.some((ev) => /didn't match the chain/.test(ev.text)));
    // looking through everything again finds the same notes
    e4.rescanShielded();
    await new Promise((res) => {
      setTimeout(res, 80);
    });
    assert.deepEqual([micro(e4.shieldedOverview().balance), e4.shieldedOverview().notes.length], [8_737_500, 1]);
    // an encrypted note damaged on disk while the node runs is noticed when the wallet reads it, and fetched again
    const flip = (file, at) => {
      const fd = fs.openSync(path.join(dir, 'db', file), 'r+');
      const b = Buffer.alloc(1);
      fs.readSync(fd, b, 0, 1, at);
      b[0] ^= 1;
      fs.writeSync(fd, b, 0, 1, at);
      fs.closeSync(fd);
    };
    flip('notes.enc', 2 * ENC + 1500);
    e4.rescanShielded();
    await new Promise((res) => {
      setTimeout(res, 150);
    });
    assert.ok(e4.events.some((ev) => /stored record of private payment 3 is damaged/.test(ev.text)));
    assert.ok(e4.noteLog.rawEnc(0, total).equals(enc0));
    assert.equal(micro(e4.shieldedOverview().balance), 8_737_500);
    e4.stop();
    // ...a damaged encrypted note is also caught when the node starts...
    flip('notes.enc', (total - 1) * ENC + 7);
    const e4b = await reopen();
    assert.ok(e4b.noteLog.rawEnc(0, total).equals(enc0));
    e4b.stop();
    // ...and a rebuild that was interrupted starts again
    {
      const tag = path.join(dir, 'db', 'notes.json');
      fs.writeFileSync(tag, JSON.stringify({ ...JSON.parse(fs.readFileSync(tag, 'utf8')), filling: 3 }));
      const fd = fs.openSync(path.join(dir, 'db', 'notes.idx'), 'r+');
      fs.writeSync(fd, Buffer.alloc(4 * IDX), 0, 4 * IDX, 5 * IDX); // payments 6 to 9 not written yet
      fs.closeSync(fd);
      const e4c = await reopen();
      assert.ok(e4c.noteLog.rawIdx(0, total).equals(idx0) && e4c.noteLog.filling === null);
      assert.equal(JSON.parse(fs.readFileSync(tag, 'utf8')).filling, undefined);
      e4c.stop();
    }
    // a wallet restored elsewhere has the same private address
    const dir2 = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-zk2-'));
    const e5 = new UmbraEngine(dir2, { autostart: false });
    await e5.init();
    e5.restore({ password: 'another passphrase here', words, sig: phrase.sig }); // one phrase in 256 fits both kinds of wallet
    assert.equal(e5.shieldedOverview().address, v.address);
    e5.stop();
    assert.equal(unpackIdx(Buffer.alloc(IDX)), null, 'an empty slot is not a record');
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(dir2, { recursive: true, force: true });
    ok(
      `the node's store of records (${total} payments here): what it holds hashes to what the chain holds; it is sent to light wallets with proofs and in pages; lost, cut short, damaged (a record or an encrypted note) or interrupted while being rebuilt, it is put right from the node's blocks; the wallet's own records are rebuilt from it, and the 24 words restore the same private address`,
    );
  }

  {
    /*
     * A light wallet holds no blocks: nodes send it the records of private payments, and it
     * accepts only what fits the state tree. Here against a made-up pool of 8,492 payments
     * (two full chunks and part of a third; no proofs are needed to test this) served by
     * the code full nodes run.
     */
    const { addShieldedNode } = require('../src/core/shielded-node');
    const { addLightShielded } = require('../src/light/shielded');
    const { addShieldedWallet } = require('../src/core/shielded-wallet');
    const { NoteLog, IDX, ENC } = require('../src/storage/notelog');
    const { LightClient } = require('../src/light/client');
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-zk-light-'));
    // the wallet's own waits don't hold a process open (an engine has its connections for that)
    const alive = setInterval(() => {}, 1000);
    const P = 2 * SH.CHUNK + 300;
    const seed = rnd(32);
    const wk = HD.shieldedKeys({ seed, alg: 'ml-dsa-65' });
    const wsk = Buffer.from(wk.spend);
    const wowner = T.ownerOf(wsk);
    // the wallet's notes in the pool (payment number -> UMB); the first is spent again by payment 5,000
    const mineAt = new Map([
      [10, 700],
      [SH.CHUNK + 5, 60],
      [2 * SH.CHUNK - 1, 5],
      [P - 1, 1],
    ]);
    const recs = [];
    let spendNf = null;
    for (let i = 0; i < P; i++) {
      // most payments could spend two notes; some one, and some none (those carry an anchor
      // in the nullifiers' place). Two of the wallet's notes come from the smaller kinds.
      const kind =
        i === 10 || i === 5000
          ? 2
          : i === SH.CHUNK + 5
            ? 0
            : i === 2 * SH.CHUNK - 1
              ? 1
              : [2, 2, 2, 0, 2, 2, 2, 1, 2, 4, 8][i % 11];
      const nf = Array.from({ length: kind }, () => rnd(32));
      if (i === 5000) nf[0] = spendNf;
      const r = { nf, h: 100 + i, id: rnd(32) };
      if (!kind) r.anchor = rnd(32);
      if (mineAt.has(i)) {
        const value = UMB(mineAt.get(i));
        const rho = kind ? T.rhoOf(nf, 1) : T.rho0Of(r.anchor, 1);
        const nr = rnd(32);
        const cm = T.commitmentOf(value, wowner, rho, nr);
        r.cm = [rnd(32), cm];
        r.enc = [rnd(SH.ENC_BYTES), sealNote(wk.kem.publicKey, cm, { value, r: nr, memo: 'note ' + i })];
        if (i === 10) spendNf = T.nullifierOf(wsk, rho);
      } else {
        r.cm = [rnd(32), rnd(32)];
        r.enc = [rnd(SH.ENC_BYTES), rnd(SH.ENC_BYTES)];
      }
      r.eh = r.enc.map((x) => Buffer.from(C.hash(x)));
      recs.push(r);
    }
    // the running hash after each record, as the chain would hold it
    const accAt = [];
    for (let i = 0, acc = null; i < P; i++) {
      if (i % SH.CHUNK === 0) acc = SH.chunkStart(i / SH.CHUNK);
      acc = SH.chunkNext(acc, recs[i]);
      accAt.push(hex(acc));
    }
    const log = new NoteLog(path.join(tmp, 'node'), 'made-up');
    log.append(recs);
    const roots = new Map(); // what the wallet's verified headers say: height -> state root
    const lc = {
      height: 0,
      headers: [{ timestamp: Date.now() }],
      rootAt: (h) => roots.get(h) || null,
      verifyProofs: LightClient.prototype.verifyProofs,
    };
    const base = testChain({ features: ['shielded'], stateTree: 2 });
    class FakeNode {
      constructor() {
        this.noteLog = log;
        this.chain = { state: null, featureOn: () => true };
        this._shFill = null;
      }
      /** The pool after its first p payments, as the state at a new height. */
      setTip(p, height) {
        const st = base.ch.state.clone();
        st.height = height;
        st.zk = p ? { count: 2 * p, sealed: 2 * p, pool: 1000 + p } : st.zk;
        for (let c = 0; c * SH.CHUNK < p; c++) st.chunks.set(String(c), accAt[Math.min(p, (c + 1) * SH.CHUNK) - 1]);
        this.chain.state = st;
        roots.set(height, st.root());
        return this;
      }
    }
    addShieldedNode(FakeNode);
    class FakeLight {
      constructor(name, { created = '2020-01-01T00:00:00.000Z', restored = false, meta = {} } = {}) {
        this.dir = path.join(tmp, name);
        this.genesis = { hash: 'ab'.repeat(32), params: {} };
        this.keystore = { publicInfo: () => ({ created, restored }) };
        this.hd = { seed, alg: 'ml-dsa-65' };
        this.meta = meta;
        this.running = true;
        this.light = true;
        this.upgradesLeaf = { shielded: 0 };
        this._treeV2 = true;
        this.pendingTx = new Map();
        this.account = { b: 0, n: 0, k: false };
        this.accountHeight = 1;
        this.wallet = { address: 'umb1' + '00'.repeat(20) };
        this.events = [];
        this.p2p = { peers: new Map(), gossip() {} };
        this.lc = lc;
        this._shInit();
        this._lsInit();
      }
      _log(kind, text) {
        this.events.push(text);
      }
      _wtSaveMeta() {}
    }
    addShieldedWallet(FakeLight);
    addLightShielded(FakeLight);
    const wire = (x) => JSON.parse(JSON.stringify(x));
    const stats = { recBytes: 0, encBytes: 0, asked: [] };
    const reset = () => Object.assign(stats, { recBytes: 0, encBytes: 0, asked: [] });
    /** Connect a wallet to a node. tamper(type, reply) may change what the node sends (null: nothing arrives). */
    const link = (light, node, id, tamper) => {
      const peer = {
        id,
        ready: true,
        caps: new Set(['notes1', 'absent1']),
        height: 1,
        closed: null,
        send(type, body) {
          stats.asked.push([id, type, body.chunk, body.from]);
          setImmediate(() => {
            if (peer.closed) return;
            const back = {
              send(t2, d) {
                let out = wire(d);
                if (tamper) out = tamper(t2, out);
                if (!out) return;
                stats.recBytes += Buffer.from(out.recs || '', 'base64').length;
                stats.encBytes += Buffer.from(out.enc || '', 'base64').length;
                if (t2 === 'notes') light._lsOnNotes(out, peer);
                else light._lsOnEnc(out, peer);
              },
            };
            node._shServe(type, wire(body), back);
          });
        },
        close(why) {
          peer.closed = why;
          light.p2p.peers.delete(id);
        },
      };
      light.p2p.peers.set(id, peer);
      return peer;
    };
    /** What the wallet's regular proofs show it: the pool's size at the node's height. */
    const see = (light, node) => {
      const st = node.chain.state;
      lc.height = st.height;
      light._lsSeen(st.height, st.zk.count ? { count: st.zk.count, pool: st.zk.pool } : null);
    };
    const until = async (cond, what, limit = 60000) => {
      const end = Date.now() + limit;
      while (!cond()) {
        if (Date.now() > end) throw new Error('timed out: ' + what);
        await new Promise((res) => {
          setTimeout(res, 3);
        });
      }
    };
    const synced = (light, what) =>
      until(() => {
        light._lsTick();
        return light._lsSynced();
      }, what);
    const ringOfRecs = (k, count) => {
      const b = Buffer.alloc(SH.RING * 32);
      for (let j = 0; j < count; j++) recs[(k * SH.STEP + j) >> 1].cm[(k * SH.STEP + j) & 1].copy(b, 32 * j);
      return b;
    };
    const flipRecs = (at) => (type, d) => {
      if (type !== 'notes' || !d.recs) return d;
      const raw = Buffer.from(d.recs, 'base64');
      raw[at < 0 ? raw.length + at : at] ^= 1;
      return { ...d, recs: raw.toString('base64') };
    };

    // 1. a wallet restored from its words reads the whole pool
    const node = new FakeNode().setTip(P, 50);
    const A = new FakeLight('a', { restored: true });
    link(A, node, 'n1');
    assert.equal(
      A.shieldedOverview().address,
      undefined,
      'no address is shown before the wallet knows where it starts',
    );
    see(A, node);
    await synced(A, 'a restored wallet to read the pool');
    let v = A.shieldedOverview();
    assert.deepEqual(
      [v.since, v.scanned, v.balance, v.pool.notes, v.synced, v.starting],
      [0, 2 * P, 66, 2 * P, true, false],
    );
    assert.deepEqual(
      v.notes.map((x) => [x.value, x.memo, x.height]),
      [
        [1, `note ${P - 1}`, 99 + P],
        [5, `note ${2 * SH.CHUNK - 1}`, 99 + 2 * SH.CHUNK],
        [60, `note ${SH.CHUNK + 5}`, 105 + SH.CHUNK],
      ],
    );
    assert.equal(A.meta.shielded.notes.find((x) => x.v === UMB(700)).spent, 5100, 'its note spent by payment 5,000');
    assert.deepEqual(
      Object.entries(A.meta.shielded.light.chunks).map(([c, x]) => [+c, x.n, x.acc]),
      [
        [0, SH.CHUNK, accAt[SH.CHUNK - 1]],
        [1, SH.CHUNK, accAt[2 * SH.CHUNK - 1]],
        [2, 300, accAt[P - 1]],
      ],
    );
    assert.deepEqual([stats.recBytes, stats.encBytes], [P * IDX, P * ENC]);
    assert.equal(stats.asked.filter((x) => x[1] === 'getnotes').length, 3, 'one question per chunk');
    // rings from what it verified are the rings full nodes check proofs against
    for (const [k, count] of [
      [0, SH.RING],
      [1, 2 * P - SH.STEP],
      [2, 600],
      [0, 22],
    ])
      assert.ok((await A._shxRing(k, count)).equals(ringOfRecs(k, count)), `ring ${k} with ${count} notes`);

    // 2. a wallet whose keys are new begins at the pool as it finds it, and reads on from there
    reset();
    node.setTip(5000, 51);
    const B = new FakeLight('b', { created: new Date().toISOString() });
    link(B, node, 'n1');
    see(B, node);
    await synced(B, 'a new wallet to start');
    v = B.shieldedOverview();
    assert.deepEqual([v.since, v.scanned, v.balance, B.meta.shielded.light.first], [5000, 10000, 0, 0]);
    assert.ok(v.address.startsWith('uz1'));
    // It began in chunk 1. A ring of a note there can reach back into chunk 0, so it fetches
    // that chunk's records (not its encrypted notes) once, now, and not when it comes to pay
    await until(() => {
      B._lsTick();
      return (B.meta.shielded.light.chunks[0] || {}).n === SH.CHUNK;
    }, 'the chunk before its first');
    assert.deepEqual([stats.recBytes, stats.encBytes], [SH.CHUNK * IDX, 0]);
    node.setTip(P, 52);
    see(B, node);
    await synced(B, 'the new wallet to read what came after it');
    v = B.shieldedOverview();
    assert.deepEqual([v.balance, v.notes.map((x) => x.value)], [6, [1, 5]]);
    // records from the start of the chunk it began in; encrypted notes only for what came after it
    assert.deepEqual([stats.recBytes, stats.encBytes], [P * IDX, (P - 5000) * ENC]);
    // the fuller ring of its note at the end of chunk 1 reaches into chunk 0: on hand already,
    // so building it asks no node anything
    const asked = stats.asked.length;
    assert.ok((await B._shxRing(0, SH.RING)).equals(ringOfRecs(0, SH.RING)));
    assert.ok((await B._shxRing(1, 2 * P - SH.STEP)).equals(ringOfRecs(1, 2 * P - SH.STEP)));
    assert.equal(stats.asked.length, asked);
    // a wallet that is old but was never restored (its keystore says so) reads everything too
    const old = new FakeLight('old', { created: new Date(Date.now() - 3 * 3600_000).toISOString() });
    old._lsStart({ total: 5000 });
    assert.deepEqual([old.meta.shielded.light.since, old.meta.shielded.light.first], [0, 0]);

    // 3. closed and opened again, it goes on where it was
    node.setTip(6000, 53);
    const C1 = new FakeLight('c', { restored: true });
    link(C1, node, 'n1');
    see(C1, node);
    await synced(C1, 'the first part');
    reset();
    node.setTip(P, 54);
    const C2 = new FakeLight('c', { restored: true, meta: wire(C1.meta) });
    link(C2, node, 'n1');
    see(C2, node);
    await synced(C2, 'the rest after a restart');
    assert.deepEqual([stats.recBytes, stats.encBytes], [(P - 6000) * IDX, (P - 6000) * ENC]);
    assert.equal(C2.shieldedOverview().balance, 66);
    assert.ok((await C2._shxRing(1, 2 * P - SH.STEP)).equals(ringOfRecs(1, 2 * P - SH.STEP)));
    // a wallet a full node had read up to payment 6,000 carries on from there in light mode
    reset();
    const fromFull = new FakeLight('f', {
      meta: { shielded: { chain: 'ab'.repeat(32), count: 12000, notes: [], log: [] } },
    });
    link(fromFull, node, 'n1');
    see(fromFull, node);
    await synced(fromFull, 'a wallet that was a full node before');
    assert.deepEqual([fromFull.meta.shielded.light.since, stats.encBytes], [6000, (P - 6000) * ENC]);
    assert.equal(fromFull.shieldedOverview().balance, 6);
    await until(() => {
      fromFull._lsTick();
      return (fromFull.meta.shielded.light.chunks[0] || {}).n === SH.CHUNK;
    }, 'the chunk before the one it carried on in');
    ok(
      `a light wallet reads the pool (${P.toLocaleString('en-US')} made-up payments in three chunks): a restored one from the start, a new one from where it finds the pool, one that was a full node from where that left off, and after a restart from where it stopped; it finds its notes and its spent note, keeps the chunk before its first so that paying asks no node anything, and builds the same rings as a full node`,
    );

    // 4. what it refuses. Each wallet here has read 6,000 payments honestly; the pool then grows
    const fresh = async (name) => {
      node.setTip(6000, 60);
      const w = new FakeLight(name, { restored: true });
      const honest = link(w, node, 'honest');
      see(w, node);
      await synced(w, 'the honest part');
      node.setTip(P, 61);
      return { w, honest };
    };
    const refusedBy = async (name, tamper, why) => {
      const { w, honest } = await fresh(name);
      w.p2p.peers.delete('honest');
      const liar = link(w, node, 'liar', tamper);
      see(w, node);
      await until(() => {
        w._lsTick();
        return liar.closed;
      }, `${name}: the node to be dropped`);
      assert.match(w.events.join('\n'), why);
      assert.equal(w.shieldedOverview().balance, 60, `${name}: nothing was credited from the false answer`);
      assert.ok(!w._lsSynced());
      // an honest node then gives it the rest
      w.p2p.peers.set('honest', honest);
      await synced(w, `${name}: the true records`);
      assert.equal(w.shieldedOverview().balance, 66);
    };
    await refusedBy('bit', flipRecs(-40), /do not hash to what the chain holds/);
    await refusedBy('first', flipRecs(45), /do not hash to what the chain holds/); // a nullifier of an early record
    await refusedBy(
      'short',
      (type, d) => {
        if (type !== 'notes' || !d.recs) return d;
        const raw = Buffer.from(d.recs, 'base64');
        return { ...d, recs: raw.subarray(0, raw.length - IDX).toString('base64') }; // the newest payment left out
      },
      /records where the chain has/,
    );
    await refusedBy(
      'swap',
      (type, d) => {
        if (type !== 'notes' || !d.recs) return d;
        const raw = Buffer.from(d.recs, 'base64');
        const a = Buffer.from(raw.subarray(0, IDX));
        raw.copy(raw, 0, IDX, 2 * IDX); // two payments in the other order
        a.copy(raw, IDX);
        return { ...d, recs: raw.toString('base64') };
      },
      /do not hash to what the chain holds/,
    );
    await refusedBy(
      'enc',
      (type, d) => {
        if (type !== 'noteenc') return d;
        const raw = Buffer.from(d.enc, 'base64');
        raw[raw.length - 7] ^= 1;
        return { ...d, enc: raw.toString('base64') };
      },
      /an encrypted note that is not the one in the block/,
    );
    await refusedBy(
      'pool',
      (type, d) => {
        if (type !== 'notes') return d;
        const it = d.items.find((x) => x.key === 'x:shielded');
        it.value = { ...it.value, count: it.value.count + 2 }; // one payment more than there is
        return d;
      },
      /proof for x:shielded is invalid/,
    );
    await refusedBy(
      'other',
      (type, d) => (type === 'notes' ? { ...d, chunk: d.chunk + 1 } : d),
      /an answer to another question/,
    );
    {
      // a node whose answer doesn't fit is found out even when another node supplies the true records
      const { w, honest } = await fresh('blame');
      let lied = false;
      const liar = link(w, node, 'liar', (type, d) => {
        if (type !== 'notes' || !d.recs) return d;
        lied = true;
        liar._noNotes = Date.now(); // the next question goes to the honest node
        honest._noNotes = 0;
        return flipRecs(-40)(type, d);
      });
      honest._noNotes = Date.now(); // the first question goes to the liar
      see(w, node);
      await synced(w, 'the true records from the honest node');
      assert.ok(lied && liar.closed && !honest.closed, 'the liar was dropped, the honest node kept');
      assert.equal(w.shieldedOverview().balance, 66);
      // and when the wallet's own records were what was wrong, the honest node is not blamed
      const again = await fresh('damaged');
      again.w.meta.shielded.light.chunks[1].acc = hex(rnd(32));
      see(again.w, node);
      await synced(again.w, 'a wallet with damaged records to read the chunk again');
      assert.ok(!again.honest.closed && again.w.shieldedOverview().balance === 66);
    }
    {
      // nodes that can't help are left alone for a while, not dropped
      const { w, honest } = await fresh('patient');
      w.p2p.peers.delete('honest');
      const behind = new FakeNode().setTip(6000, 60); // a node that hasn't heard of the new blocks
      const gap = new FakeNode().setTip(P, 61);
      gap._shFill = { from: 0, to: P }; // one that is still filling its store
      const unproven = link(w, node, 'unproven', (type, d) =>
        type === 'notes' ? { ...d, items: d.items.filter((x) => x.key !== 'r:1') } : d,
      );
      const p1 = link(w, behind, 'behind');
      const p2 = link(w, gap, 'gap');
      see(w, node);
      await until(() => {
        w._lsTick();
        return p1._noNotes && p2._noChunk && p2._noChunk.has(1) && unproven._noNotes;
      }, 'the unhelpful nodes to be set aside');
      assert.ok(!p1.closed && !p2.closed && !unproven.closed && !w._lsSynced());
      assert.ok(!p2._noNotes, 'a node without one chunk can still be asked for others');
      assert.match(w.shieldedOverview().waitingFor, /none of the connected nodes can send the records/);
      w._ls.idleMs = 250; // (a payment waits 8 seconds for the wallet to catch up before it gives the reason)
      await assert.rejects(async () => w.sendShielded({ to: bob.address, amount: 1 }), /none of the connected nodes/);
      w.p2p.peers.set('honest', honest);
      await synced(w, 'an honest node to help');
      // A new wallet also keeps the chunk before its first, for rings. A node that no longer
      // has that chunk is not asked for it again for a while, and nothing is wrong for the user
      const starter = new FakeLight('starter', { created: new Date().toISOString() });
      const g2 = link(starter, gap, 'gap');
      see(starter, gap);
      await until(() => {
        starter._lsTick();
        return g2._noChunk && g2._noChunk.has(1);
      }, 'the node to say it lacks the older chunk');
      const sv = starter.shieldedOverview();
      assert.deepEqual([sv.synced, sv.waitingFor, sv.since, starter.meta.shielded.light.first], [true, '', P, 1]);
      const quiet = stats.asked.length;
      for (let i = 0; i < 5; i++) starter._lsTick();
      assert.equal(stats.asked.length, quiet, 'and it does not keep asking');
      // answers nobody asked for change nothing
      const before = JSON.stringify(w.meta);
      w._lsOnNotes({ id: 999, chunk: 0, from: 0, height: 61, recs: '', items: [] }, honest);
      w._lsOnEnc({ id: 999, from: 0, enc: rnd(ENC).toString('base64') }, honest);
      assert.equal(JSON.stringify(w.meta), before);
      // a damaged or missing cache of commitments is noticed when a ring is built, and read again
      const file = path.join(w.dir, 'light-notes', 'ab'.repeat(8), 'commitments-1.bin');
      const raw = fs.readFileSync(file);
      assert.equal(raw.length, SH.CHUNK * 64);
      raw[12345] ^= 1;
      fs.writeFileSync(file, raw);
      reset();
      assert.ok((await w._shxRing(1, 2 * P - SH.STEP)).equals(ringOfRecs(1, 2 * P - SH.STEP)));
      assert.deepEqual([stats.recBytes, stats.encBytes], [SH.CHUNK * IDX, 0]);
      fs.rmSync(path.join(w.dir, 'light-notes', 'ab'.repeat(8), 'commitments-0.bin'));
      assert.ok((await w._shxRing(0, SH.RING)).equals(ringOfRecs(0, SH.RING)));
      // looking through everything again finds the same notes
      w.rescanShielded();
      assert.equal(w.shieldedOverview().balance, 0);
      await synced(w, 'a second look through the pool');
      assert.equal(w.shieldedOverview().balance, 66);
      // a node asked for too much says so; the wallet comes back to it
      const sender = { sent: [], send: (t2, d) => sender.sent.push(d) };
      for (let i = 0; i < 40; i++) node._shServe('getnotes', { id: i, chunk: 0, from: 0 }, sender);
      assert.ok(sender.sent[0].recs && sender.sent[39].busy && !sender.sent[39].recs);
    }
    clearInterval(alive);
    fs.rmSync(tmp, { recursive: true, force: true });
    ok(
      "what a light wallet refuses: a changed record (in the newest payment or an old one), a payment left out, two payments swapped, a false encrypted note, a pool size the proof does not carry, an answer to another question; each time the node is dropped and nothing is credited. A liar is found out even when an honest node supplies the true records; an honest node is not blamed when the wallet's own records were damaged; nodes that are behind, still filling their store or without proof are set aside, not dropped; a damaged or missing cache of commitments is noticed and read again",
    );
  }

  console.log(`\nAll ${n} zero-knowledge checks passed.`);
  finished = true;
  process.exit(0);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
