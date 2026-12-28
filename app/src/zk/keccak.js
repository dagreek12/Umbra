// @ts-check
'use strict';
/**
 * Keccak-f[1600] (FIPS 202) three ways, all from the same tables:
 *
 *  - on lanes: SHA3-256 and SHAKE in plain JavaScript, used where Node's own (OpenSSL)
 *    SHA-3 is missing, such as in Electron;
 *  - on single bits: how the prover computes every wire of a hash inside a proof;
 *  - on GF(2^128) elements: how prover and verifier evaluate the same hash on tagged
 *    bits. XOR is field addition and AND is field multiplication, so rounds evaluated on
 *    elements that are 0 or 1 give exactly the bit version (checked in scripts/zktest.js).
 *
 * Bit i of the state is bit (i mod 64) of lane floor(i / 64), lane = x + 5y: the bit
 * order of FIPS 202, so byte p of a message is bits 8p..8p+7, lowest bit first.
 * The tables are derived (rotation offsets from the (t+1)(t+2)/2 rule, round constants from
 * the LFSR) rather than typed in, and the result is compared with OpenSSL in the tests.
 */
const nodeCrypto = require('crypto');
const G = require('./gf128');

const RHO = new Int32Array(25); // rotation of lane x + 5y
{
  let x = 1,
    y = 0;
  for (let t = 0; t < 24; t++) {
    RHO[x + 5 * y] = (((t + 1) * (t + 2)) / 2) % 64;
    const ny = (2 * x + 3 * y) % 5;
    x = y;
    y = ny;
  }
}
const RC_BITS = []; // per round: the bits of lane 0 the round constant flips
{
  let lfsr = 1;
  for (let r = 0; r < 24; r++) {
    const bits = [];
    for (let j = 0; j < 7; j++) {
      if (lfsr & 1) bits.push((1 << j) - 1);
      lfsr = lfsr & 0x80 ? ((lfsr << 1) ^ 0x71) & 0xff : lfsr << 1;
    }
    RC_BITS.push(bits);
  }
}
// After theta, bit i of the next state is  S[SRC0[i]] ^ (~S[SRC1[i]] & S[SRC2[i]])  (rho, pi and chi in one step)
const SRC0 = new Int32Array(1600),
  SRC1 = new Int32Array(1600),
  SRC2 = new Int32Array(1600);
{
  const srcOf = (X, Y, z) => {
    const x = (X + 3 * Y) % 5,
      y = X; // pi moves lane (x, y) to (y, 2x + 3y)
    return 64 * (x + 5 * y) + ((z - RHO[x + 5 * y] + 64) & 63);
  };
  for (let Y = 0; Y < 5; Y++)
    for (let X = 0; X < 5; X++)
      for (let z = 0; z < 64; z++) {
        const i = 64 * (X + 5 * Y) + z;
        SRC0[i] = srcOf(X, Y, z);
        SRC1[i] = srcOf((X + 1) % 5, Y, z);
        SRC2[i] = srcOf((X + 2) % 5, Y, z);
      }
}

/* ---------------- on bits ---------------- */
const BC = new Uint8Array(320),
  BT = new Uint8Array(1600);
/** Rounds [from, to) on a state of 1,600 bits (Uint8Array of 0/1), in place. */
function roundsBits(S, from, to) {
  for (let rd = from; rd < to; rd++) {
    for (let o = 0; o < 320; o++) BC[o] = S[o] ^ S[o + 320] ^ S[o + 640] ^ S[o + 960] ^ S[o + 1280];
    for (let x = 0; x < 5; x++)
      for (let z = 0; z < 64; z++)
        if (BC[64 * ((x + 4) % 5) + z] ^ BC[64 * ((x + 1) % 5) + ((z + 63) & 63)])
          for (let o = 64 * x + z; o < 1600; o += 320) S[o] ^= 1;
    for (let i = 0; i < 1600; i++) BT[i] = S[SRC0[i]] ^ ((S[SRC1[i]] ^ 1) & S[SRC2[i]]);
    for (const z of RC_BITS[rd]) BT[z] ^= 1;
    S.set(BT);
  }
}

/* ---------------- on field elements ---------------- */
const FC = new Int32Array(1280),
  FM = new Int32Array(4);
/**
 * Rounds [from, to) on 1,600 field elements (Int32Array(6400)). S is used as scratch, T
 * receives alternate rounds; returns whichever of the two holds the result. With `only`,
 * just the first `only` elements of the last round are computed (a hash's output).
 */
function roundsField(S, T, from, to, only = 0) {
  for (let rd = from; rd < to; rd++) {
    for (let o = 0; o < 1280; o++) FC[o] = S[o] ^ S[o + 1280] ^ S[o + 2560] ^ S[o + 3840] ^ S[o + 5120];
    for (let x = 0; x < 5; x++)
      for (let z = 0; z < 64; z++) {
        const a = (64 * ((x + 4) % 5) + z) << 2,
          b = (64 * ((x + 1) % 5) + ((z + 63) & 63)) << 2;
        const d0 = FC[a] ^ FC[b],
          d1 = FC[a + 1] ^ FC[b + 1],
          d2 = FC[a + 2] ^ FC[b + 2],
          d3 = FC[a + 3] ^ FC[b + 3];
        for (let o = (64 * x + z) << 2; o < 6400; o += 1280) {
          S[o] ^= d0;
          S[o + 1] ^= d1;
          S[o + 2] ^= d2;
          S[o + 3] ^= d3;
        }
      }
    const lim = only && rd === to - 1 ? only : 1600;
    for (let i = 0; i < lim; i++) {
      const o = i << 2,
        a = SRC0[i] << 2,
        b = SRC1[i] << 2;
      FM[0] = S[b] ^ 1; // NOT: add the field's 1
      FM[1] = S[b + 1];
      FM[2] = S[b + 2];
      FM[3] = S[b + 3];
      G.mul(FM, 0, S, SRC2[i] << 2, T, o);
      T[o] ^= S[a];
      T[o + 1] ^= S[a + 1];
      T[o + 2] ^= S[a + 2];
      T[o + 3] ^= S[a + 3];
    }
    for (const z of RC_BITS[rd]) T[z << 2] ^= 1;
    const t = S;
    S = T;
    T = t;
  }
  return S;
}

/* ---------------- on lanes: the sponge in JavaScript ---------------- */
const RCL = new Int32Array(24),
  RCH = new Int32Array(24),
  PI = new Int32Array(25),
  LB = new Int32Array(50),
  CL = new Int32Array(5),
  CH = new Int32Array(5);
RC_BITS.forEach((bits, r) => bits.forEach((z) => (z < 32 ? (RCL[r] |= 1 << z) : (RCH[r] |= 1 << (z - 32)))));
for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) PI[x + 5 * y] = y + 5 * ((2 * x + 3 * y) % 5);
/** The permutation on 25 lanes held as 50 int32 (low word, then high word). */
function keccakF(s) {
  for (let r = 0; r < 24; r++) {
    for (let x = 0; x < 5; x++) {
      const i = 2 * x;
      CL[x] = s[i] ^ s[i + 10] ^ s[i + 20] ^ s[i + 30] ^ s[i + 40];
      CH[x] = s[i + 1] ^ s[i + 11] ^ s[i + 21] ^ s[i + 31] ^ s[i + 41];
    }
    for (let x = 0; x < 5; x++) {
      const a = (x + 4) % 5,
        b = (x + 1) % 5;
      const dl = CL[a] ^ ((CL[b] << 1) | (CH[b] >>> 31)),
        dh = CH[a] ^ ((CH[b] << 1) | (CL[b] >>> 31));
      for (let i = 2 * x; i < 50; i += 10) {
        s[i] ^= dl;
        s[i + 1] ^= dh;
      }
    }
    for (let i = 0; i < 25; i++) {
      const n = RHO[i],
        lo = s[2 * i],
        hi = s[2 * i + 1],
        j = 2 * PI[i];
      if (n === 0) {
        LB[j] = lo;
        LB[j + 1] = hi;
      } else if (n < 32) {
        LB[j] = (lo << n) | (hi >>> (32 - n));
        LB[j + 1] = (hi << n) | (lo >>> (32 - n));
      } else if (n === 32) {
        LB[j] = hi;
        LB[j + 1] = lo;
      } else {
        LB[j] = (hi << (n - 32)) | (lo >>> (64 - n));
        LB[j + 1] = (lo << (n - 32)) | (hi >>> (64 - n));
      }
    }
    for (let y = 0; y < 50; y += 10)
      for (let x = 0; x < 10; x++) s[y + x] = LB[y + x] ^ (~LB[y + ((x + 2) % 10)] & LB[y + ((x + 4) % 10)]);
    s[0] ^= RCL[r];
    s[1] ^= RCH[r];
  }
}
if (new Uint8Array(Int32Array.of(1).buffer)[0] !== 1) throw new Error('umbra zk needs a little-endian machine');
function spongeJs(rate, suffix, parts, outLen) {
  const s = new Int32Array(50),
    sb = new Uint8Array(s.buffer);
  let pos = 0;
  for (const p of parts)
    for (let i = 0; i < p.length; i++) {
      sb[pos++] ^= p[i];
      if (pos === rate) {
        keccakF(s);
        pos = 0;
      }
    }
  sb[pos] ^= suffix;
  sb[rate - 1] ^= 0x80;
  keccakF(s);
  const out = Buffer.allocUnsafe(outLen);
  for (let o = 0; o < outLen; ) {
    const n = Math.min(rate, outLen - o);
    out.set(sb.subarray(0, n), o);
    o += n;
    if (o < outLen) keccakF(s);
  }
  return out;
}

/* ---------------- SHA3-256 and SHAKE: the fastest correct one this runtime has ---------------- */
/*
 * OpenSSL's (Node), else the WebAssembly permutation (Electron, whose crypto library has no
 * SHA-3), else the JavaScript sponge above. Whichever is picked has first reproduced the
 * JavaScript sponge's output here, for inputs and outputs that span several blocks.
 * UMBRA_ZK_HASH = native | wasm | js forces one (the tests run all three).
 */
const T1 = Buffer.from('umbra'),
  T2 = Buffer.alloc(500, 0xa5);
const agrees = (sp) =>
  sp(168, 0x1f, [T1], 400).equals(spongeJs(168, 0x1f, [T1], 400)) &&
  sp(136, 0x1f, [T1, T2], 300).equals(spongeJs(136, 0x1f, [T1, T2], 300)) &&
  sp(136, 6, [T2, T1], 32).equals(spongeJs(136, 6, [T2, T1], 32));
const nativeSponge = (rate, suffix, parts, outLen) => {
  const h =
    suffix === 6
      ? nodeCrypto.createHash('sha3-256')
      : nodeCrypto.createHash(rate === 168 ? 'shake128' : 'shake256', { outputLength: outLen });
  for (const p of parts) h.update(p);
  return h.digest();
};
let sponge = spongeJs,
  mode = 'js';
const want = process.env.UMBRA_ZK_HASH || (process.env.UMBRA_ZK_JS === '1' ? 'js' : '');
const rcBig = () => RC_BITS.map((bits) => bits.reduce((a, z) => a | (1n << BigInt(z)), 0n));
for (const c of [
  { name: 'native', make: () => nativeSponge },
  { name: 'wasm', make: () => require('./keccak-wasm').makeSponge(RHO, PI, rcBig()) },
]) {
  if (want && want !== c.name) continue;
  try {
    const sp = c.make();
    if (sp && agrees(sp)) {
      sponge = sp;
      mode = c.name;
      break;
    }
  } catch (_) {
    /* not in this runtime: try the next */
  }
}
/*
 * The WebAssembly SIMD kernel (kernel.js) for the proof system's long SHAKE128 strings:
 * built on first use, and only handed out once it has reproduced the JavaScript sponge.
 * UMBRA_ZK_KERNEL = off never uses it; = on fails loudly where it can't be used.
 */
let kern; // undefined until tried; null when this runtime can't run it
function kernel() {
  if (kern !== undefined) return kern;
  kern = null;
  const pref = process.env.UMBRA_ZK_KERNEL || '';
  if (pref === 'off') return kern;
  try {
    kern = require('./kernel').makeKernel(RHO, PI, rcBig(), spongeJs);
  } catch (_) {
    kern = null;
  }
  if (!kern && pref === 'on') throw new Error('the WebAssembly proof kernel cannot run here');
  return kern;
}
/* The same for the field arithmetic (field-wasm.js): Keccak rounds on field elements, and the ring lookup. */
let fkern;
function fieldKernel() {
  if (fkern !== undefined) return fkern;
  fkern = null;
  const pref = process.env.UMBRA_ZK_KERNEL || '';
  if (pref === 'off') return fkern;
  try {
    // (the native code first, where it is here and agrees: native.js)
    if (pref !== 'wasm') fkern = require('./native').fieldKernel(SRC0, SRC1, SRC2, RC_BITS, roundsField);
    if (!fkern) fkern = require('./field-wasm').makeFieldKernel(SRC0, SRC1, SRC2, RC_BITS, G, roundsField);
  } catch (_) {
    fkern = null;
  }
  if (!fkern && pref === 'on') throw new Error('the WebAssembly field kernel cannot run here');
  return fkern;
}
/** SHAKE128 (bits = 128) or SHAKE256 over the concatenation of `parts`. */
const xof = (bits, parts, outLen) => sponge(bits === 128 ? 168 : 136, 0x1f, parts, outLen);
const sha3 = (parts) => sponge(136, 6, parts, 32);

module.exports = {
  roundsBits,
  roundsField,
  keccakF,
  spongeJs,
  xof,
  sha3,
  hashMode: () => mode,
  kernel,
  fieldKernel,
  kernelMode: () => (kernel() ? (fieldKernel() ? 'simd' : 'simd, hashing only') : fieldKernel() ? 'field only' : 'off'),
  RC_BITS,
};
