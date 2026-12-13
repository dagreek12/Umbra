// @ts-check
'use strict';
/**
 * GF(2^128) = F_2[X] / (X^128 + X^7 + X^2 + X + 1): the field the proof's tags live in.
 *
 * An element is four int32 words, little-endian (word 0 holds the coefficients of
 * X^0..X^31), at an offset inside an Int32Array. Adding two elements is XOR of their words.
 * Checked against a bit-by-bit reference in scripts/zktest.js.
 */

const T = new Int32Array(80); // scratch for mul: multiples 0..15 of one operand, 5 words each

/** R[ri..ri+3] = A[ai..] * B[bi..]. R may be the same place as A or B. */
function mul(A, ai, B, bi, R, ri) {
  const b0 = B[bi],
    b1 = B[bi + 1],
    b2 = B[bi + 2],
    b3 = B[bi + 3];
  T[5] = b0;
  T[6] = b1;
  T[7] = b2;
  T[8] = b3;
  T[9] = 0;
  for (let i = 2; i < 16; i += 2) {
    const h = (i >> 1) * 5,
      e = i * 5;
    const x0 = T[h],
      x1 = T[h + 1],
      x2 = T[h + 2],
      x3 = T[h + 3],
      x4 = T[h + 4];
    const y0 = x0 << 1,
      y1 = (x1 << 1) | (x0 >>> 31),
      y2 = (x2 << 1) | (x1 >>> 31),
      y3 = (x3 << 1) | (x2 >>> 31),
      y4 = (x4 << 1) | (x3 >>> 31);
    T[e] = y0;
    T[e + 1] = y1;
    T[e + 2] = y2;
    T[e + 3] = y3;
    T[e + 4] = y4;
    T[e + 5] = y0 ^ b0;
    T[e + 6] = y1 ^ b1;
    T[e + 7] = y2 ^ b2;
    T[e + 8] = y3 ^ b3;
    T[e + 9] = y4;
  }
  const a0 = A[ai],
    a1 = A[ai + 1],
    a2 = A[ai + 2],
    a3 = A[ai + 3];
  let z0 = 0,
    z1 = 0,
    z2 = 0,
    z3 = 0,
    z4 = 0,
    z5 = 0,
    z6 = 0,
    z7 = 0;
  for (let k = 28; k >= 0; k -= 4) {
    if (k !== 28) {
      z7 = (z7 << 4) | (z6 >>> 28);
      z6 = (z6 << 4) | (z5 >>> 28);
      z5 = (z5 << 4) | (z4 >>> 28);
      z4 = (z4 << 4) | (z3 >>> 28);
      z3 = (z3 << 4) | (z2 >>> 28);
      z2 = (z2 << 4) | (z1 >>> 28);
      z1 = (z1 << 4) | (z0 >>> 28);
      z0 <<= 4;
    }
    let t = ((a0 >>> k) & 15) * 5;
    z0 ^= T[t];
    z1 ^= T[t + 1];
    z2 ^= T[t + 2];
    z3 ^= T[t + 3];
    z4 ^= T[t + 4];
    t = ((a1 >>> k) & 15) * 5;
    z1 ^= T[t];
    z2 ^= T[t + 1];
    z3 ^= T[t + 2];
    z4 ^= T[t + 3];
    z5 ^= T[t + 4];
    t = ((a2 >>> k) & 15) * 5;
    z2 ^= T[t];
    z3 ^= T[t + 1];
    z4 ^= T[t + 2];
    z5 ^= T[t + 3];
    z6 ^= T[t + 4];
    t = ((a3 >>> k) & 15) * 5;
    z3 ^= T[t];
    z4 ^= T[t + 1];
    z5 ^= T[t + 2];
    z6 ^= T[t + 3];
    z7 ^= T[t + 4];
  }
  // reduce: X^128 = X^7 + X^2 + X + 1, top word first (z4 last: it receives bits from z7)
  z3 ^= z7 ^ (z7 << 1) ^ (z7 << 2) ^ (z7 << 7);
  z4 ^= (z7 >>> 31) ^ (z7 >>> 30) ^ (z7 >>> 25);
  z2 ^= z6 ^ (z6 << 1) ^ (z6 << 2) ^ (z6 << 7);
  z3 ^= (z6 >>> 31) ^ (z6 >>> 30) ^ (z6 >>> 25);
  z1 ^= z5 ^ (z5 << 1) ^ (z5 << 2) ^ (z5 << 7);
  z2 ^= (z5 >>> 31) ^ (z5 >>> 30) ^ (z5 >>> 25);
  z0 ^= z4 ^ (z4 << 1) ^ (z4 << 2) ^ (z4 << 7);
  z1 ^= (z4 >>> 31) ^ (z4 >>> 30) ^ (z4 >>> 25);
  R[ri] = z0;
  R[ri + 1] = z1;
  R[ri + 2] = z2;
  R[ri + 3] = z3;
}

/** A[ai..] *= X, in place. */
function mulX(A, ai) {
  const c = A[ai + 3] >> 31; // -1 if the X^127 coefficient is set
  A[ai + 3] = (A[ai + 3] << 1) | (A[ai + 2] >>> 31);
  A[ai + 2] = (A[ai + 2] << 1) | (A[ai + 1] >>> 31);
  A[ai + 1] = (A[ai + 1] << 1) | (A[ai] >>> 31);
  A[ai] = (A[ai] << 1) ^ (c & 0x87);
}

/** A table for multiplying by the fixed element C[ci..] (64 KB; worth it from a few hundred uses). */
function makeTable(C, ci) {
  const M = new Int32Array(16384);
  const b = Int32Array.of(C[ci], C[ci + 1], C[ci + 2], C[ci + 3]);
  const base = new Int32Array(512); // C * X^i
  for (let i = 0; i < 128; i++) {
    base.set(b, i * 4);
    mulX(b, 0);
  }
  for (let pos = 0; pos < 16; pos++)
    for (let v = 1; v < 256; v++) {
      const low = v & -v;
      const dst = ((pos << 8) | v) << 2,
        src = ((pos << 8) | (v ^ low)) << 2,
        bs = (pos * 8 + 31 - Math.clz32(low)) << 2;
      M[dst] = M[src] ^ base[bs];
      M[dst + 1] = M[src + 1] ^ base[bs + 1];
      M[dst + 2] = M[src + 2] ^ base[bs + 2];
      M[dst + 3] = M[src + 3] ^ base[bs + 3];
    }
  return M;
}

/** R[ri..] = A[ai..] * (the element table M was made for). R may be A. */
function mulTab(M, A, ai, R, ri) {
  let r0 = 0,
    r1 = 0,
    r2 = 0,
    r3 = 0;
  for (let w = 0; w < 4; w++) {
    const a = A[ai + w];
    const p = w << 12; // (4w << 8) << 2
    let o = p | ((a & 255) << 2);
    r0 ^= M[o];
    r1 ^= M[o + 1];
    r2 ^= M[o + 2];
    r3 ^= M[o + 3];
    o = p | 1024 | (((a >>> 8) & 255) << 2);
    r0 ^= M[o];
    r1 ^= M[o + 1];
    r2 ^= M[o + 2];
    r3 ^= M[o + 3];
    o = p | 2048 | (((a >>> 16) & 255) << 2);
    r0 ^= M[o];
    r1 ^= M[o + 1];
    r2 ^= M[o + 2];
    r3 ^= M[o + 3];
    o = p | 3072 | ((a >>> 24) << 2);
    r0 ^= M[o];
    r1 ^= M[o + 1];
    r2 ^= M[o + 2];
    r3 ^= M[o + 3];
  }
  R[ri] = r0;
  R[ri + 1] = r1;
  R[ri + 2] = r2;
  R[ri + 3] = r3;
}

/** R[ri..] = A[ai..]^-1 (A must not be zero): A^(2^128 - 2). */
function inv(A, ai, R, ri) {
  const x = Int32Array.of(A[ai], A[ai + 1], A[ai + 2], A[ai + 3]);
  const y = Int32Array.from(x);
  for (let i = 0; i < 126; i++) {
    mul(y, 0, y, 0, y, 0);
    mul(y, 0, x, 0, y, 0);
  }
  mul(y, 0, y, 0, y, 0);
  R[ri] = y[0];
  R[ri + 1] = y[1];
  R[ri + 2] = y[2];
  R[ri + 3] = y[3];
}

const isZero = (A, ai) => (A[ai] | A[ai + 1] | A[ai + 2] | A[ai + 3]) === 0;
const eq = (A, ai, B, bi) =>
  A[ai] === B[bi] && A[ai + 1] === B[bi + 1] && A[ai + 2] === B[bi + 2] && A[ai + 3] === B[bi + 3];
/** A[ai..] ^= B[bi..] */
function add(A, ai, B, bi) {
  A[ai] ^= B[bi];
  A[ai + 1] ^= B[bi + 1];
  A[ai + 2] ^= B[bi + 2];
  A[ai + 3] ^= B[bi + 3];
}
/** A field element from 16 bytes (little-endian). */
const fromBytes = (buf, off = 0) =>
  Int32Array.of(buf.readInt32LE(off), buf.readInt32LE(off + 4), buf.readInt32LE(off + 8), buf.readInt32LE(off + 12));

module.exports = { mul, mulX, makeTable, mulTab, inv, isZero, eq, add, fromBytes };
