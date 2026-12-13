// @ts-check
'use strict';
/**
 * The proof system's field arithmetic, in WebAssembly.
 *
 * Evaluating a private payment's rules means running Keccak on GF(2^128) elements instead
 * of bits: 307,200 field multiplications for the smallest payment, once for the verifier
 * and seventeen times for the prover. In JavaScript a multiplication works on 32-bit
 * halves of halves and takes about 100 ns; with WebAssembly's 64-bit integers the same
 * method (a table of the 16 small multiples of one operand, the other read four bits at a
 * time) takes under 40.
 *
 *  - rounds(from, to, only): Keccak rounds on 1,600 field elements, as keccak.js
 *    roundsField does them. The state is the 25,600 bytes at S; the result is left at S or
 *    at T (the return value says which).
 *  - foldring(src, dst, len, x): one step of looking up a ring entry by its position bits:
 *    dst[j] = src[2j] + (src[2j] + src[2j+1]) * x.
 *  - mul(a, b, r): one multiplication (used by the tests).
 *
 * As with the other WebAssembly in this folder there is no binary file: the module is
 * assembled here from the tables keccak.js derives, and is used only after it has given
 * the JavaScript results on test inputs. Elements are 16 bytes, little-endian: the same
 * bytes as the four int32 words of gf128.js, so JavaScript reads and writes them through
 * typed-array views of the memory.
 */
const { uleb, sleb, section, name } = require('./keccak-wasm');

const TBL = 512, // 16 multiples of one operand, 24 bytes each (the first stays zero)
  XP = 896, // an operand passed in by JavaScript
  SP = 1024, // state: 1,600 elements
  TP = SP + 25600, // the other state buffer
  FC = TP + 25600, // column sums: 320 elements
  SRC = FC + 5120, // per output element: the offsets of its three inputs (3 x int32)
  RCB = SRC + 19200, // per round: up to 8 offsets of elements the round constant flips (-1: none)
  RING = 131072; // ring tables from here on
const PAGE = 65536;

function build(SRC0, SRC1, SRC2, RC_BITS) {
  const I32 = 0x7f,
    I64 = 0x7e,
    V128 = 0x7b;
  const get = (i) => [0x20, ...uleb(i)],
    set = (i) => [0x21, ...uleb(i)],
    tee = (i) => [0x22, ...uleb(i)];
  const i32c = (n) => [0x41, ...sleb(n)],
    i64c = (n) => [0x42, ...sleb(n)];
  const ld = (off) => [0x29, 0, ...uleb(off)], // i64.load
    st = (off) => [0x37, 0, ...uleb(off)],
    ld32 = (off) => [0x28, 0, ...uleb(off)];
  const simd = (op, ...rest) => [0xfd, ...uleb(op), ...rest];
  const vld = (off) => simd(0x00, 0, ...uleb(off)),
    vst = (off) => simd(0x0b, 0, ...uleb(off)),
    VXOR = simd(0x51);
  const XOR = 0x85,
    AND = 0x83,
    OR = 0x84,
    SHL = 0x86,
    SHRU = 0x88,
    WRAP = 0xa7,
    ADD = 0x6a,
    SUB = 0x6b,
    MUL = 0x6c,
    LT = 0x49,
    GES = 0x4e,
    EQ = 0x46,
    AND32 = 0x71;
  const LOOP = [0x03, 0x40],
    IF = [0x04, 0x40],
    END = 0x0b,
    brIf = (d) => [0x0d, d];

  /* The multiples 0..15 of (b0, b1), three 64-bit words each, into TBL. x0..x2 are scratch. */
  const table = (b0, b1, x0, x1, x2) => {
    const f = [];
    f.push(...i32c(TBL + 24), ...get(b0), ...st(0), ...i32c(TBL + 24), ...get(b1), ...st(8));
    f.push(...i32c(TBL + 24), ...i64c(0), ...st(16));
    for (let i = 1; i < 8; i++) {
      const src = TBL + 24 * i,
        e = TBL + 48 * i;
      f.push(
        ...i32c(src),
        ...ld(0),
        ...set(x0),
        ...i32c(src),
        ...ld(8),
        ...set(x1),
        ...i32c(src),
        ...ld(16),
        ...set(x2),
      );
      f.push(...get(x2), ...i64c(1), SHL, ...get(x1), ...i64c(63), SHRU, OR, ...set(x2)); // times X
      f.push(...get(x1), ...i64c(1), SHL, ...get(x0), ...i64c(63), SHRU, OR, ...set(x1));
      f.push(...get(x0), ...i64c(1), SHL, ...set(x0));
      f.push(...i32c(e), ...get(x0), ...st(0), ...i32c(e), ...get(x1), ...st(8), ...i32c(e), ...get(x2), ...st(16));
      f.push(...i32c(e + 24), ...get(x0), ...get(b0), XOR, ...st(0)); // and plus the operand
      f.push(...i32c(e + 24), ...get(x1), ...get(b1), XOR, ...st(8), ...i32c(e + 24), ...get(x2), ...st(16));
    }
    return f;
  };
  /* (z0, z1) = (a0, a1) * the operand TBL was made for. z2, z3 and t (i32) are scratch. */
  const comb = (a0, a1, z0, z1, z2, z3, t) => {
    const f = [];
    f.push(...i64c(0), ...set(z0), ...i64c(0), ...set(z1), ...i64c(0), ...set(z2), ...i64c(0), ...set(z3));
    for (let k = 60; k >= 0; k -= 4) {
      if (k !== 60) {
        f.push(...get(z3), ...i64c(4), SHL, ...get(z2), ...i64c(60), SHRU, OR, ...set(z3));
        f.push(...get(z2), ...i64c(4), SHL, ...get(z1), ...i64c(60), SHRU, OR, ...set(z2));
        f.push(...get(z1), ...i64c(4), SHL, ...get(z0), ...i64c(60), SHRU, OR, ...set(z1));
        f.push(...get(z0), ...i64c(4), SHL, ...set(z0));
      }
      f.push(...get(a0), ...i64c(k), SHRU, ...i64c(15), AND, WRAP, ...i32c(24), MUL, ...set(t));
      f.push(
        ...get(z0),
        ...get(t),
        ...ld(TBL),
        XOR,
        ...set(z0),
        ...get(z1),
        ...get(t),
        ...ld(TBL + 8),
        XOR,
        ...set(z1),
      );
      f.push(...get(z2), ...get(t), ...ld(TBL + 16), XOR, ...set(z2));
      f.push(...get(a1), ...i64c(k), SHRU, ...i64c(15), AND, WRAP, ...i32c(24), MUL, ...set(t));
      f.push(
        ...get(z1),
        ...get(t),
        ...ld(TBL),
        XOR,
        ...set(z1),
        ...get(z2),
        ...get(t),
        ...ld(TBL + 8),
        XOR,
        ...set(z2),
      );
      f.push(...get(z3), ...get(t), ...ld(TBL + 16), XOR, ...set(z3));
    }
    // reduce: X^128 = X^7 + X^2 + X + 1, the top word first (the next one receives bits from it)
    const fold = (hi, lo, mid) => {
      f.push(...get(lo), ...get(hi), XOR, ...get(hi), ...i64c(1), SHL, XOR, ...get(hi), ...i64c(2), SHL, XOR);
      f.push(...get(hi), ...i64c(7), SHL, XOR, ...set(lo));
      f.push(...get(mid), ...get(hi), ...i64c(63), SHRU, XOR, ...get(hi), ...i64c(62), SHRU, XOR);
      f.push(...get(hi), ...i64c(57), SHRU, XOR, ...set(mid));
    };
    fold(z3, z1, z2);
    fold(z2, z0, z1);
    return f;
  };

  /* mul(pa, pb, pr): params 0..2; locals 3 a0, 4 a1, 5 b0, 6 b1, 7..9 x, 10..13 z (i64), 14 t (i32) */
  const m = [];
  m.push(...get(0), ...ld(0), ...set(3), ...get(0), ...ld(8), ...set(4));
  m.push(...get(1), ...ld(0), ...set(5), ...get(1), ...ld(8), ...set(6));
  m.push(...table(5, 6, 7, 8, 9), ...comb(3, 4, 10, 11, 12, 13, 14));
  m.push(...get(2), ...get(10), ...st(0), ...get(2), ...get(11), ...st(8), END);
  const mBody = [2, 11, I64, 1, I32, ...m];

  /*
   * rounds(from, to, only) -> 0 if the result is at S, 1 if at T. params 0 rd, 1 to, 2 only.
   * locals: 3 s, 4 t (i32: the buffer read and the buffer written this round), 5 i, 6 p, 7 lim,
   * 8 z, 9 q, 10 off (i32); 11 a0, 12 a1, 13 b0, 14 b1, 15..17 x, 18..21 z (i64); 22 tw (i32);
   * 23 d (v128).
   */
  const r = [];
  const S = 3,
    T = 4,
    Ii = 5,
    Pp = 6,
    LIM = 7,
    Z = 8,
    Q = 9,
    OFF = 10,
    DV = 23;
  r.push(...i32c(SP), ...set(S), ...i32c(TP), ...set(T));
  r.push(...LOOP);
  // theta: the sum of each column (x, z) over its five rows
  r.push(...i32c(0), ...set(Ii), ...LOOP);
  r.push(...get(Ii), ...get(S), ...get(Ii), ADD, ...tee(OFF), ...vld(0));
  for (let y = 1; y < 5; y++) r.push(...get(OFF), ...vld(5120 * y), ...VXOR);
  r.push(...vst(FC));
  r.push(...get(Ii), ...i32c(16), ADD, ...tee(Ii), ...i32c(5120), LT, ...brIf(0), END);
  // ... and each element takes the sums of the columns beside it
  for (let x = 0; x < 5; x++) {
    const xa = 64 * ((x + 4) % 5),
      xb = 64 * ((x + 1) % 5);
    r.push(...i32c(0), ...set(Z), ...LOOP);
    r.push(...get(Z), ...i32c(4), 0x74, ...vld(FC + 16 * xa)); // FC[xa + z]
    r.push(
      ...get(Z),
      ...i32c(63),
      ADD,
      ...i32c(63),
      AND32,
      ...i32c(4),
      0x74,
      ...vld(FC + 16 * xb),
      ...VXOR,
      ...set(DV),
    );
    r.push(...get(S), ...get(Z), ...i32c(4), 0x74, ADD, ...set(OFF));
    for (let y = 0; y < 5; y++) {
      const o = 16 * 64 * x + 5120 * y;
      r.push(...get(OFF), ...get(OFF), ...vld(o), ...get(DV), ...VXOR, ...vst(o));
    }
    r.push(...get(Z), ...i32c(1), ADD, ...tee(Z), ...i32c(64), LT, ...brIf(0), END);
  }
  // rho, pi and chi in one step: out[i] = in[a] + (in[b] + 1) * in[c]
  // how many elements to compute: all of them, or just the first `only` on the last round
  r.push(...get(2), ...i32c(1600), ...get(0), ...get(1), ...i32c(1), SUB, EQ, 0x1b, ...set(LIM));
  r.push(...get(LIM), 0x45, ...IF, ...i32c(1600), ...set(LIM), END);
  r.push(...i32c(0), ...set(Ii), ...i32c(SRC), ...set(Pp), ...LOOP);
  r.push(...get(S), ...get(Pp), ...ld32(4), ADD, ...tee(OFF), ...ld(0), ...i64c(1), XOR, ...set(13));
  r.push(...get(OFF), ...ld(8), ...set(14));
  r.push(...get(S), ...get(Pp), ...ld32(8), ADD, ...tee(OFF), ...ld(0), ...set(11), ...get(OFF), ...ld(8), ...set(12));
  r.push(...table(13, 14, 15, 16, 17), ...comb(11, 12, 18, 19, 20, 21, 22));
  r.push(...get(S), ...get(Pp), ...ld32(0), ADD, ...set(OFF));
  r.push(...get(T), ...get(Ii), ADD, ...tee(Q), ...get(18), ...get(OFF), ...ld(0), XOR, ...st(0));
  r.push(...get(Q), ...get(19), ...get(OFF), ...ld(8), XOR, ...st(8));
  r.push(...get(Pp), ...i32c(12), ADD, ...set(Pp));
  r.push(...get(Ii), ...i32c(16), ADD, ...tee(Ii), ...get(LIM), ...i32c(4), 0x74, LT, ...brIf(0), END);
  // iota: the round constant flips a few elements of the first lane
  r.push(...i32c(0), ...set(Ii), ...LOOP);
  r.push(...get(0), ...i32c(5), 0x74, ...get(Ii), ADD, ...ld32(RCB), ...tee(OFF), ...i32c(0), GES, ...IF);
  r.push(...get(T), ...get(OFF), ADD, ...tee(Q), ...get(Q), ...ld(0), ...i64c(1), XOR, ...st(0), END);
  r.push(...get(Ii), ...i32c(4), ADD, ...tee(Ii), ...i32c(32), LT, ...brIf(0), END);
  // the buffer written becomes the one read
  r.push(...get(S), ...get(T), ...set(S), ...set(T));
  r.push(...get(0), ...i32c(1), ADD, ...tee(0), ...get(1), LT, ...brIf(0), END);
  r.push(...get(S), ...i32c(TP), EQ, END);
  const rBody = [4, 8, I32, 11, I64, 1, I32, 1, V128, ...r];

  /*
   * foldring(src, dst, len, px): params 0..3. dst[j] = src[2j] + (src[2j] + src[2j+1]) * x for
   * j < len; x is the 16 bytes at px. dst may be src. locals: 4 j (i32); 5 a0, 6 a1, 7 b0,
   * 8 b1, 9..11 x, 12..15 z (i64); 16 t, 17 e (i32).
   */
  const g = [];
  g.push(...get(3), ...ld(0), ...set(7), ...get(3), ...ld(8), ...set(8), ...table(7, 8, 9, 10, 11));
  g.push(...i32c(0), ...set(4), ...LOOP);
  g.push(...get(0), ...get(4), ...i32c(5), 0x74, ADD, ...tee(17), ...ld(0), ...get(17), ...ld(16), XOR, ...set(5));
  g.push(...get(17), ...ld(8), ...get(17), ...ld(24), XOR, ...set(6));
  g.push(...comb(5, 6, 12, 13, 14, 15, 16));
  // (read the pair before writing: dst[j] may be src[2j] when dst is src and j is 0)
  g.push(...get(12), ...get(17), ...ld(0), XOR, ...set(12), ...get(13), ...get(17), ...ld(8), XOR, ...set(13));
  g.push(
    ...get(1),
    ...get(4),
    ...i32c(4),
    0x74,
    ADD,
    ...tee(17),
    ...get(12),
    ...st(0),
    ...get(17),
    ...get(13),
    ...st(8),
  );
  g.push(...get(4), ...i32c(1), ADD, ...tee(4), ...get(2), LT, ...brIf(0), END, END);
  const gBody = [3, 1, I32, 11, I64, 2, I32, ...g];

  // data: where each output element's inputs are, and what each round constant flips
  const src = Buffer.alloc(19200);
  for (let i = 0; i < 1600; i++) {
    src.writeInt32LE(SRC0[i] * 16, 12 * i);
    src.writeInt32LE(SRC1[i] * 16, 12 * i + 4);
    src.writeInt32LE(SRC2[i] * 16, 12 * i + 8);
  }
  const rcb = Buffer.alloc(24 * 32);
  for (let rd = 0; rd < 24; rd++)
    for (let j = 0; j < 8; j++) rcb.writeInt32LE(j < RC_BITS[rd].length ? RC_BITS[rd][j] * 16 : -1, 32 * rd + 4 * j);
  const data = (off, bytes) => [0, ...i32c(off), END, ...uleb(bytes.length), ...bytes];
  const bytes = [
    ...[0, 0x61, 0x73, 0x6d, 1, 0, 0, 0],
    ...section(1, [
      3,
      ...[0x60, 3, I32, I32, I32, 0], // mul, and (below) rounds returns an i32
      ...[0x60, 3, I32, I32, I32, 1, I32],
      ...[0x60, 4, I32, I32, I32, I32, 0],
    ]),
    ...section(3, [3, 0, 1, 2]),
    ...section(5, [1, 0, 2]),
    ...section(7, [
      4,
      ...name('mem'),
      ...[2, 0],
      ...name('mul'),
      ...[0, 0],
      ...name('rounds'),
      ...[0, 1],
      ...name('foldring'),
      ...[0, 2],
    ]),
    ...section(10, [
      3,
      ...uleb(mBody.length),
      ...mBody,
      ...uleb(rBody.length),
      ...rBody,
      ...uleb(gBody.length),
      ...gBody,
    ]),
    ...section(11, [2, ...data(SRC, src), ...data(RCB, rcb)]),
  ];
  return Uint8Array.from(bytes);
}

const MAX_RINGS = 2; // ring tables that fit (the statement uses the first; the self-test, both)

class FieldKernel {
  constructor(SRC0, SRC1, SRC2, RC_BITS) {
    const inst = new WebAssembly.Instance(new WebAssembly.Module(build(SRC0, SRC1, SRC2, RC_BITS)));
    const ex =
      /** @type {{ mem: WebAssembly.Memory, mul: (a: number, b: number, r: number) => void, rounds: (from: number, to: number, only: number) => number, foldring: (src: number, dst: number, len: number, px: number) => void }} */ (
        /** @type {unknown} */ (inst.exports)
      );
    this.mem = ex.mem;
    this._mul = ex.mul;
    this._rounds = ex.rounds;
    this._foldring = ex.foldring;
    this.ringSize = 0;
    this._views();
  }
  /*
   * Views of the memory. They are replaced when the memory grows (rings()), so they are
   * read from this object each time they are used and never kept elsewhere.
   */
  _views() {
    const b = this.mem.buffer;
    const n = this.ringSize;
    /** The state the rounds start from, and the other buffer: 1,600 elements of four int32 each. */
    this.A = new Int32Array(b, SP, 6400);
    this.B = new Int32Array(b, TP, 6400);
    this.x = new Int32Array(b, XP, 4);
    /** Ring tables, `ringSize` elements each, and the scratch half the lookup works in. */
    this.Y = Array.from({ length: n ? MAX_RINGS : 0 }, (_, i) => new Int32Array(b, RING + i * n * 16, n * 4));
    this.FP = RING + MAX_RINGS * n * 16;
    this.F = new Int32Array(b, this.FP, n * 2);
  }
  /** Rounds [from, to) on the state in A; returns the view (A or B) that holds the result. */
  rounds(from, to, only = 0) {
    return this._rounds(from, to, only) ? this.B : this.A;
  }
  /** Room for ring tables of `size` elements (a power of two): this.Y[0], this.Y[1] and this.F afterwards. */
  rings(size) {
    if (size === this.ringSize) return this;
    if (!Number.isInteger(size) || size < 2 || size > 1 << 20 || size & (size - 1)) throw new Error('bad ring size');
    const end = RING + MAX_RINGS * size * 16 + size * 8;
    const have = this.mem.buffer.byteLength;
    if (end > have) this.mem.grow(Math.ceil((end - have) / PAGE));
    this.ringSize = size;
    this._views();
    return this;
  }
  /**
   * One step of the ring lookup for input i: halves `len` pairs with the field element at
   * X[xi..xi+3]. first: read from ring table i; otherwise from the scratch half, in place.
   */
  foldRing(i, first, len, X, xi) {
    const x = this.x;
    x[0] = X[xi];
    x[1] = X[xi + 1];
    x[2] = X[xi + 2];
    x[3] = X[xi + 3];
    this._foldring(first ? RING + i * this.ringSize * 16 : this.FP, this.FP, len, XP);
  }
  /** Leave no values of a proof behind (the prover's are secret). */
  wipe() {
    const m = new Uint8Array(this.mem.buffer);
    m.fill(0, TBL, SRC);
    m.fill(0, RING);
  }
}

/** The field kernel if this runtime can run it and it agrees with the JavaScript versions; otherwise null. */
function makeFieldKernel(SRC0, SRC1, SRC2, RC_BITS, G, roundsField) {
  if (typeof WebAssembly !== 'object') return null;
  const k = new FieldKernel(SRC0, SRC1, SRC2, RC_BITS);
  let seed = 0x9e3779b9;
  const rnd = () => {
    seed ^= seed << 13;
    seed ^= seed >>> 17;
    seed ^= seed << 5;
    return seed | 0;
  };
  // 1. rounds: every way they are called, against the JavaScript rounds
  for (const [from, to, only] of [
    [0, 4, 0],
    [4, 8, 0],
    [20, 24, 256],
    [0, 1, 0],
    [7, 10, 0],
    [23, 24, 64],
    [0, 24, 0],
  ]) {
    const S = new Int32Array(6400).map(rnd),
      T = new Int32Array(6400);
    k.A.set(S);
    k.B.fill(0x5a5a5a5a);
    const got = k.rounds(from, to, only);
    const want = roundsField(S, T, from, to, only);
    const n = only && to - from >= 1 ? only * 4 : 6400;
    for (let i = 0; i < n; i++) if (got[i] !== want[i]) return null;
  }
  // 2. single multiplications, the edge values included
  const m32 = new Int32Array(k.mem.buffer, RING - 64, 12);
  const want = new Int32Array(4);
  for (let t = 0; t < 300; t++) {
    for (let i = 0; i < 8; i++) m32[i] = t < 4 ? [0, -1, 1, 0x80000000 | 0][t] : rnd();
    if (t === 4) m32.fill(-1, 0, 8);
    G.mul(m32, 0, m32, 4, want, 0);
    k._mul(RING - 64, RING - 48, RING - 32);
    if (!G.eq(want, 0, m32, 8)) return null;
  }
  m32.fill(0);
  // 3. the ring step, from a table and in place
  k.rings(64);
  const y = new Int32Array(256).map(rnd),
    x = Int32Array.of(rnd(), rnd(), rnd(), rnd());
  k.Y[1].set(y);
  let src = y;
  const F = new Int32Array(128),
    t4 = new Int32Array(4);
  for (let len = 32, first = true; len >= 1; len >>= 1, first = false) {
    for (let j = 0; j < len; j++) {
      for (let w = 0; w < 4; w++) t4[w] = src[8 * j + w] ^ src[8 * j + 4 + w];
      G.mul(t4, 0, x, 0, t4, 0);
      for (let w = 0; w < 4; w++) F[4 * j + w] = src[8 * j + w] ^ t4[w];
    }
    src = F;
    k.foldRing(1, first, len, x, 0);
    for (let i = 0; i < 4 * len; i++) if (k.F[i] !== F[i]) return null;
  }
  for (let i = 0; i < 256; i++) if (k.Y[1][i] !== y[i]) return null; // the table itself is left as it was
  k.wipe();
  return k;
}

module.exports = { makeFieldKernel };
