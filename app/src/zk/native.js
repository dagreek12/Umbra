// @ts-check
'use strict';
/**
 * The native steps of checking a proof (native/zkfast.c), where they were built for this computer
 * and give the same answers as the JavaScript here: null otherwise, and proofs are checked as before.
 * UMBRA_ZK_NATIVE=0 leaves them out.
 */
const crypto = require('crypto');
const path = require('path');
const G = require('./gf128');

let native = null;
let why = 'not built';
function load() {
  if (process.env.UMBRA_ZK_NATIVE === '0') return void (why = 'switched off');
  let Z;
  for (const p of ['build/Release/zkfast.node', `prebuilt/${process.platform}-${process.arch}/zkfast.node`])
    try {
      Z = require(path.join(__dirname, 'native', p));
      break;
    } catch (_) {
      /* the next one */
    }
  if (!Z) return;
  if (!Z.usable) return void (why = 'this processor has no AES and carry-less multiplication');
  // the same answers as the reference, on inputs it has not seen
  const B = (a) => Buffer.from(a.buffer, a.byteOffset, a.byteLength);
  for (let i = 0; i < 64; i++) {
    const x = crypto.randomBytes(16),
      y = crypto.randomBytes(16);
    const X = new Int32Array(4),
      Y = new Int32Array(4),
      R = new Int32Array(4);
    B(X).set(x);
    B(Y).set(y);
    G.mul(X, 0, Y, 0, R, 0);
    if (!B(R).equals(Z.mul(x, y))) return void (why = 'it gave other answers');
  }
  native = Z;
  why = null;
}
load();

/**
 * The field kernel of field-wasm.js on the native code: the same interface (A, B, x, Y, F, rounds,
 * rings, foldRing, wipe), used by keccak.js fieldKernel() in its place where it agrees with the
 * JavaScript rounds on the same tests.
 */
class NativeFieldKernel {
  constructor(Z) {
    this.Z = Z;
    this.Ab = Buffer.alloc(25600);
    this.Bb = Buffer.alloc(25600);
    this.A = new Int32Array(this.Ab.buffer, this.Ab.byteOffset, 6400);
    this.B = new Int32Array(this.Bb.buffer, this.Bb.byteOffset, 6400);
    this.xb = Buffer.alloc(16);
    this.x = new Int32Array(this.xb.buffer, this.xb.byteOffset, 4);
    this.ringSize = 0;
    this.Y = [];
    this.F = new Int32Array(0);
  }
  rounds(from, to, only = 0) {
    return this.Z.rounds(this.Ab, this.Bb, from, to, only) ? this.B : this.A;
  }
  rings(size) {
    if (size === this.ringSize) return this;
    if (!Number.isInteger(size) || size < 2 || size > 1 << 20 || size & (size - 1)) throw new Error('bad ring size');
    this.ringSize = size;
    this.Yb = [Buffer.alloc(size * 16), Buffer.alloc(size * 16)];
    this.Y = this.Yb.map((b) => new Int32Array(b.buffer, b.byteOffset, size * 4));
    this.Fb = Buffer.alloc(size * 8);
    this.F = new Int32Array(this.Fb.buffer, this.Fb.byteOffset, size * 2);
    return this;
  }
  foldRing(i, first, len, X, xi) {
    for (let w = 0; w < 4; w++) this.x[w] = X[xi + w];
    this.Z.foldring(first ? this.Yb[i] : this.Fb, this.Fb, len, this.xb);
  }
  wipe() {
    for (const b of [this.Ab, this.Bb, this.xb, this.Fb, ...(this.Yb || [])]) if (b) b.fill(0);
  }
}
/** That kernel, if the native code is here and gives the JavaScript results; otherwise null. */
function fieldKernel(SRC0, SRC1, SRC2, RC_BITS, roundsField) {
  if (!native) return null;
  try {
    const src = Buffer.alloc(3 * 1600 * 4);
    [SRC0, SRC1, SRC2].forEach((t, k) => t.forEach((v, i) => src.writeInt32LE(v, 4 * (1600 * k + i))));
    const rc = Buffer.alloc(24 * 8 * 4);
    for (let r = 0; r < 24; r++)
      for (let j = 0; j < 8; j++) rc.writeInt32LE(j < RC_BITS[r].length ? RC_BITS[r][j] : -1, 4 * (8 * r + j));
    if (!native.tables(src, rc)) return null; // (its tables are built in: these must be the same)
    const k = new NativeFieldKernel(native);
    // every way rounds are called, on random states, against the JavaScript rounds
    const rnd = () => crypto.randomBytes(4).readInt32LE(0);
    for (const [from, to, only] of [
      [0, 4, 0],
      [4, 8, 0],
      [20, 24, 256],
      [0, 1, 0],
      [7, 10, 0],
      [23, 24, 64],
      [0, 24, 0],
    ]) {
      const S = new Int32Array(6400).map(rnd);
      k.A.set(S);
      k.B.fill(0x5a5a5a5a);
      const got = k.rounds(from, to, only);
      const want = roundsField(S, new Int32Array(6400), from, to, only);
      const n = only && to - from >= 1 ? only * 4 : 6400;
      for (let i = 0; i < n; i++) if (got[i] !== want[i]) return null;
    }
    // the ring step, from a table and in place
    k.rings(64);
    const y = new Int32Array(256).map(rnd),
      x = Int32Array.of(rnd(), rnd(), rnd(), rnd());
    k.Y[1].set(y);
    let src2 = y;
    const F = new Int32Array(128),
      t4 = new Int32Array(4);
    for (let len = 32, first = true; len >= 1; len >>= 1, first = false) {
      for (let j = 0; j < len; j++) {
        for (let w = 0; w < 4; w++) t4[w] = src2[8 * j + w] ^ src2[8 * j + 4 + w];
        G.mul(t4, 0, x, 0, t4, 0);
        for (let w = 0; w < 4; w++) F[4 * j + w] = src2[8 * j + w] ^ t4[w];
      }
      src2 = F;
      k.foldRing(1, first, len, x, 0);
      for (let i = 0; i < 4 * len; i++) if (k.F[i] !== F[i]) return null;
    }
    k.wipe();
    k.ringSize = 0;
    return k;
  } catch (_) {
    return null;
  }
}

module.exports = { native: () => native, why: () => why, fieldKernel };
