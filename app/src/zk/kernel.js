// @ts-check
'use strict';
/**
 * The proof system's heaviest loop, in WebAssembly SIMD.
 *
 * Making or checking a proof stretches 4,096 seeds into long bit strings with SHAKE128
 * (36 MB for the smallest payment) and adds them up row by row. This module does both
 * inside one block of WebAssembly memory:
 *
 *  - xof2: two SHAKE128 computations side by side, one in each half of a 128-bit vector
 *    (Keccak-f[1600] on i64x2 lanes). Same function, same bytes as FIPS 202; about 1.5
 *    times OpenSSL's speed on one stream, and nothing is copied or allocated per seed.
 *  - fold: the row sums the proof needs (proof.js, fold), 16 bytes at a time.
 *
 * There is no binary file: the module is assembled below from the same rotation and
 * permutation tables as keccak.js, and it is only used after it has reproduced the
 * JavaScript sponge and the JavaScript fold on test inputs. Where it can't be built or
 * doesn't agree (a runtime without WebAssembly SIMD), proof.js uses its JavaScript path,
 * which gives the same proofs. UMBRA_ZK_KERNEL = off | on forces either (the tests run both).
 *
 * Memory (bytes): round constants at 0; the two input blocks at IN_A and IN_B; one tree's
 * nodes, leaves and leaf commitments; a scratch row; then 256 rows and 128 columns of
 * `nbytes` each, placed by layout().
 */
const { uleb, sleb, section, name } = require('./keccak-wasm');

const RATE = 168; // SHAKE128
const IN_A = 512,
  IN_B = 768,
  NODES = 1024, // 512 nodes of 16 bytes, heap order
  LEAF = NODES + 512 * 16, // 256 leaves: seed (16) and commitment (32)
  COM = LEAF + 256 * 48, // 256 commitments of 32 bytes, in a row
  SCR = 32768; // scratch row; the rows follow it
const PAGE = 65536;

function build(RHO, PI, rcBig) {
  const I32 = 0x7f,
    V128 = 0x7b;
  const get = (i) => [0x20, ...uleb(i)],
    set = (i) => [0x21, ...uleb(i)],
    tee = (i) => [0x22, ...uleb(i)];
  const i32c = (n) => [0x41, ...sleb(n)];
  const simd = (op, ...rest) => [0xfd, ...uleb(op), ...rest];
  const vload = (off) => simd(0x00, 0, ...uleb(off)),
    vstore = (off) => simd(0x0b, 0, ...uleb(off)),
    load64zero = (off) => simd(0x5d, 0, ...uleb(off));
  const i64load = (off) => [0x29, 0, ...uleb(off)],
    i64store = (off) => [0x37, 0, ...uleb(off)];
  const XOR = simd(0x51),
    ANDNOT = simd(0x4f), // a & ~b
    OR = simd(0x50),
    SHL = simd(0xcb), // i64x2.shl
    SHR = simd(0xcd), // i64x2.shr_u
    ADD64 = simd(0xce), // i64x2.add
    setHigh = simd(0x1e, 1), // i64x2.replace_lane 1
    lane = (l) => simd(0x1d, l); // i64x2.extract_lane
  const ADD = 0x6a,
    SUB = 0x6b,
    MUL = 0x6c,
    SHR32 = 0x76,
    LT = 0x49,
    EQZ = 0x45;
  const LOOP = [0x03, 0x40],
    BLOCK = [0x02, 0x40],
    END = 0x0b,
    brIf = (depth) => [0x0d, depth];

  /*
   * xof2(inA, inB, outA, outB, lanes): params 0..4. Each input is one padded block of 168
   * bytes; `lanes` 8-byte words of output go to each of outA and outB.
   * A vector holds the same lane of both states: stream A in its low half, B in its high half.
   * Locals (v128): the state a = 5..29, the state after a round e = 30..54, column sums
   * c = 55..59, d = 60..64, one row being worked on b = 65..69; and the round offset 70 (i32).
   * A round reads one state and writes the other, a row at a time, so two rounds bring the
   * result back to `a`.
   */
  const A = (i) => 5 + i,
    E = (i) => 30 + i,
    Cc = (x) => 55 + x,
    D = (x) => 60 + x,
    B = (x) => 65 + x,
    R = 70;
  const from = new Int32Array(25); // the lane that rho and pi move to place j
  for (let i = 0; i < 25; i++) from[PI[i]] = i;
  const f = [];
  for (let i = 0; i < RATE / 8; i++)
    f.push(...get(0), ...load64zero(8 * i), ...get(1), ...i64load(8 * i), ...setHigh, ...set(A(i)));
  const round = (S, O, rcOff) => {
    for (let x = 0; x < 5; x++) {
      f.push(...get(S(x)));
      for (let y = 1; y < 5; y++) f.push(...get(S(x + 5 * y)), ...XOR);
      f.push(...set(Cc(x)));
    }
    for (let x = 0; x < 5; x++) {
      const c1 = Cc((x + 1) % 5); // (rotated left by one: doubled, plus its top bit)
      f.push(...get(Cc((x + 4) % 5)), ...get(c1), ...get(c1), ...ADD64, ...get(c1), ...i32c(63), ...SHR, ...OR, ...XOR);
      f.push(...set(D(x)));
    }
    for (let y = 0; y < 25; y += 5) {
      for (let x = 0; x < 5; x++) {
        const i = from[y + x];
        f.push(...get(S(i)), ...get(D(i % 5)), ...XOR);
        if (RHO[i]) f.push(...tee(B(x)), ...i32c(RHO[i]), ...SHL, ...get(B(x)), ...i32c(64 - RHO[i]), ...SHR, ...OR);
        f.push(...set(B(x)));
      }
      for (let x = 0; x < 5; x++) {
        f.push(...get(B(x)), ...get(B((x + 2) % 5)), ...get(B((x + 1) % 5)), ...ANDNOT, ...XOR);
        if (y === 0 && x === 0) f.push(...get(R), ...vload(rcOff), ...XOR); // the round constant, in both halves
        f.push(...set(O(y + x)));
      }
    }
  };
  f.push(...LOOP); // one block of output per turn
  f.push(...i32c(0), ...set(R), ...LOOP); // 24 rounds, two per turn
  round(A, E, 0);
  round(E, A, 16);
  f.push(...get(R), ...i32c(32), ADD, ...tee(R), ...i32c(24 * 16), LT, ...brIf(0), END);
  f.push(...BLOCK); // write up to a block of lanes; leave when enough were written
  for (let i = 0; i < RATE / 8; i++) {
    f.push(...get(4), EQZ, ...brIf(0));
    f.push(...get(2), ...get(A(i)), ...lane(0), ...i64store(8 * i));
    f.push(...get(3), ...get(A(i)), ...lane(1), ...i64store(8 * i));
    f.push(...get(4), ...i32c(1), SUB, ...set(4));
  }
  f.push(END);
  f.push(...get(2), ...i32c(RATE), ADD, ...set(2), ...get(3), ...i32c(RATE), ADD, ...set(3));
  f.push(...get(4), ...brIf(0), END, END);
  const fBody = [2, 65, V128, 1, I32, ...f];

  /*
   * fold(buf, nbytes, cols): params 0..2. 256 rows of nbytes at buf, 8 columns of nbytes at
   * cols. For each bit b of the row number: column b += the rows whose number has bit b set
   * (among the rows left), and the rows are halved by adding neighbours. Row 0 ends as the
   * sum of all rows. Locals: 3 n, 4 b, 5 j, 6 even row, 7 odd row, 8 destination, 9 column,
   * 10 w (i32), 11 x (v128).
   */
  const g = [];
  g.push(...i32c(256), ...set(3), ...get(2), ...set(9), ...i32c(0), ...set(4));
  g.push(...LOOP);
  g.push(...i32c(0), ...set(5));
  g.push(...LOOP);
  g.push(...get(0), ...get(5), ...get(1), MUL, ADD, ...tee(6), ...get(1), ADD, ...set(7));
  g.push(...get(0), ...get(5), ...i32c(1), SHR32, ...get(1), MUL, ADD, ...set(8));
  g.push(...i32c(0), ...set(10));
  g.push(...LOOP);
  g.push(...get(7), ...get(10), ADD, ...vload(0), ...set(11));
  g.push(...get(9), ...get(10), ADD, ...get(9), ...get(10), ADD, ...vload(0), ...get(11), ...XOR, ...vstore(0));
  g.push(...get(8), ...get(10), ADD, ...get(6), ...get(10), ADD, ...vload(0), ...get(11), ...XOR, ...vstore(0));
  g.push(...get(10), ...i32c(16), ADD, ...tee(10), ...get(1), LT, ...brIf(0), END);
  g.push(...get(5), ...i32c(2), ADD, ...tee(5), ...get(3), LT, ...brIf(0), END);
  g.push(...get(3), ...i32c(1), SHR32, ...set(3), ...get(9), ...get(1), ADD, ...set(9));
  g.push(...get(4), ...i32c(1), ADD, ...tee(4), ...i32c(8), LT, ...brIf(0), END);
  g.push(END);
  const gBody = [2, 8, I32, 1, V128, ...g];

  const rc = [];
  for (const c of rcBig)
    for (let half = 0; half < 2; half++) for (let i = 0n; i < 8n; i++) rc.push(Number((c >> (8n * i)) & 255n));
  const bytes = [
    ...[0, 0x61, 0x73, 0x6d, 1, 0, 0, 0], // "\0asm", version 1
    ...section(1, [2, 0x60, 5, I32, I32, I32, I32, I32, 0, 0x60, 3, I32, I32, I32, 0]),
    ...section(3, [2, 0, 1]),
    ...section(5, [1, 0, 1]), // one page to start with; layout() grows it
    ...section(7, [3, ...name('mem'), 2, 0, ...name('xof2'), 0, 0, ...name('fold'), 0, 1]),
    ...section(10, [2, ...uleb(fBody.length), ...fBody, ...uleb(gBody.length), ...gBody]),
    ...section(11, [1, 0, ...i32c(0), END, ...uleb(rc.length), ...rc]),
  ];
  return Uint8Array.from(bytes);
}

/** The JavaScript fold of proof.js on bytes, to test the WebAssembly one against. */
function foldJs(buf, nbytes, cols) {
  for (let b = 0, n = 256; b < 8; b++, n >>= 1)
    for (let j = 0; j < n; j += 2)
      for (let w = 0; w < nbytes; w++) {
        const x = buf[(j + 1) * nbytes + w];
        cols[b * nbytes + w] ^= x;
        buf[(j >> 1) * nbytes + w] = buf[j * nbytes + w] ^ x;
      }
}

class Kernel {
  constructor(RHO, PI, rcBig) {
    const inst = new WebAssembly.Instance(new WebAssembly.Module(build(RHO, PI, rcBig)));
    const ex =
      /** @type {{ mem: WebAssembly.Memory, xof2: (a: number, b: number, oa: number, ob: number, lanes: number) => void, fold: (buf: number, nbytes: number, cols: number) => void }} */ (
        /** @type {unknown} */ (inst.exports)
      );
    this.mem = ex.mem;
    this.xof2 = ex.xof2;
    this.fold = ex.fold;
    this.m = new Uint8Array(0);
    this.nbytes = 0;
    this.BUF = 0;
    this.COLS = 0;
    this.end = 0;
    this.p = 0; // where the per-call part of a message starts in the input blocks
    this.used = false;
  }

  /**
   * Room for rows and columns of `nbytes` (a multiple of 16). Returns this, with m (the
   * memory as bytes), BUF (256 rows) and COLS (128 columns) set. The memory only grows, and
   * only here: views taken afterwards stay valid until the next call.
   */
  layout(nbytes) {
    if (!Number.isInteger(nbytes) || nbytes < 16 || nbytes % 16 || nbytes > 1 << 20) throw new Error('bad row size');
    const row = nbytes + 2 * RATE; // a scratch row takes whole blocks
    const BUF = (SCR + row + 15) & ~15;
    const end = BUF + (256 + 128) * nbytes;
    const have = this.mem.buffer.byteLength;
    if (end > have) this.mem.grow(Math.ceil((end - have) / PAGE));
    if (this.m.buffer !== this.mem.buffer) this.m = new Uint8Array(this.mem.buffer);
    this.nbytes = nbytes;
    this.BUF = BUF;
    this.COLS = BUF + 256 * nbytes;
    this.end = end;
    this.used = true;
    return this;
  }

  /** What every message of the next calls starts with: tag | prefix. Then come 2 bytes of index and 16 of seed. */
  template(tag, prefix) {
    const m = this.m;
    const p = tag.length + prefix.length;
    if (p + 18 >= RATE) throw new Error('message does not fit one block');
    for (const base of [IN_A, IN_B]) {
      m.fill(0, base, base + RATE);
      m.set(tag, base);
      m.set(prefix, base + tag.length);
      m[base + p + 18] = 0x1f; // SHAKE's suffix, right after the message
      m[base + RATE - 1] ^= 0x80;
    }
    this.p = p;
  }
  /** Two SHAKE128 calls at once: message i is template | index_i (16 bits) | the 16 bytes at src_i; lanes * 8 bytes to out_i. */
  pair(ia, srcA, outA, ib, srcB, outB, lanes) {
    const m = this.m,
      a = IN_A + this.p,
      b = IN_B + this.p;
    m[a] = ia & 255;
    m[a + 1] = ia >>> 8;
    m.copyWithin(a + 2, srcA, srcA + 16);
    m[b] = ib & 255;
    m[b + 1] = ib >>> 8;
    m.copyWithin(b + 2, srcB, srcB + 16);
    this.xof2(IN_A, IN_B, outA, outB, lanes);
  }
  /** One call (the other half of the vectors repeats it into the scratch row). */
  one(i, src, out, lanes) {
    this.pair(i, src, out, i, src, SCR, lanes);
  }

  /** Forget what a proof left behind (seeds and masks are secrets of the prover). */
  wipe() {
    if (this.used) this.m.fill(0, IN_A, this.end);
    this.used = false;
  }
}

/** The kernel if this runtime can run it and it agrees with the JavaScript versions; otherwise null. */
function makeKernel(RHO, PI, rcBig, spongeJs) {
  if (typeof WebAssembly !== 'object') return null;
  const k = new Kernel(RHO, PI, rcBig);
  // 1. two streams against the JavaScript sponge: short and long outputs, different in each half
  k.layout(1024);
  const tag = Buffer.from('umbra-zk1/kernel-test\0'),
    prefix = Buffer.alloc(17, 0x5a);
  k.template(tag, prefix);
  const m = k.m;
  for (const lanes of [4, 6, 21, 22, 128]) {
    const sa = k.BUF,
      sb = k.BUF + 16,
      oa = k.BUF + 1024,
      ob = k.BUF + 3072;
    for (let i = 0; i < 16; i++) {
      m[sa + i] = 17 * i + lanes;
      m[sb + i] = 255 - 3 * i;
    }
    m.fill(0xee, oa, ob + 2048);
    const want = (i, s) => {
      const idx = Buffer.from([i & 255, i >>> 8]);
      return spongeJs(RATE, 0x1f, [tag, prefix, idx, Buffer.from(m.subarray(s, s + 16))], lanes * 8);
    };
    const wa = want(0x1234, sa),
      wb = want(0x00ff, sb);
    k.pair(0x1234, sa, oa, 0x00ff, sb, ob, lanes);
    const got = (o) => Buffer.from(m.subarray(o, o + lanes * 8));
    // the right bytes, and nothing written past them
    if (!wa.equals(got(oa)) || !wb.equals(got(ob)) || m[oa + lanes * 8] !== 0xee || m[ob + lanes * 8] !== 0xee)
      return null;
  }
  // 2. the fold against the JavaScript one
  const nb = 48;
  k.layout(nb);
  const rows = Buffer.alloc(256 * nb),
    cols = Buffer.alloc(8 * nb);
  for (let i = 0; i < rows.length; i++) rows[i] = (i * 2654435761) >>> 24;
  for (let i = 0; i < cols.length; i++) cols[i] = (i * 40503) >>> 8;
  k.m.set(rows, k.BUF);
  k.m.set(cols, k.COLS);
  k.fold(k.BUF, nb, k.COLS);
  foldJs(rows, nb, cols);
  if (
    !rows.subarray(0, nb).equals(Buffer.from(k.m.subarray(k.BUF, k.BUF + nb))) ||
    !cols.equals(Buffer.from(k.m.subarray(k.COLS, k.COLS + 8 * nb)))
  )
    return null;
  k.wipe();
  return k;
}

module.exports = { makeKernel, IN_A, IN_B, NODES, LEAF, COM, SCR };
