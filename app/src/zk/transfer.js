// @ts-check
'use strict';
/**
 * The statement behind a private payment: a few notes in (two, by default), two notes out.
 * A payment can also spend one note, or none (coins that only come in from a public
 * balance); those are the same statement with fewer notes, and shorter proofs.
 *
 * A note is (value, owner, rho, r). The chain only ever sees its commitment
 *     cm = SHA3-256("umbra.zk1.cm...." | value (8 bytes LE) | owner | rho | r)
 * where owner = SHA3-256("umbra.zk1.pk...." | sk) is the recipient's key tag. Spending a
 * note publishes its nullifier
 *     nf = SHA3-256("umbra.zk1.nf...." | sk | rho)
 * which the chain refuses to see twice. The rho of a new note is public and unique:
 *     rho_j = SHA3-256("umbra.zk1.rho..." | nf_1 | ... | nf_n | j)   (every nullifier of the payment).
 * A payment that spends no note has no nullifier to make its notes' rho unique. Its rho
 * comes from an "anchor" instead, 32 public bytes that whoever checks the proof must know
 * to be different for every such payment (the chain derives it from the sender's address
 * and transaction number, which it accepts once: core/shielded.js):
 *     rho_j = SHA3-256("umbra.zk1.rho0.." | anchor | j)
 * These are ordinary SHA3-256 hashes of short byte strings, so any wallet can compute them.
 *
 * The proof shows, hiding everything else, that for each input note i the prover knows
 * sk, value, rho, r and a position in a public list (the "ring") of 2^ringBits commitments
 * such that
 *   - owner = H(sk), cm = H(value, owner, rho, r), and the published nf_i = H(sk, rho);
 *   - cm is the commitment at that position of the ring, OR the input is switched off
 *     (enable bit 0), in which case its value must be 0 (a dummy input);
 * that each published output commitment is H(value', owner', rho_j, r') for values the
 * prover knows, and that
 *   - value_1 + ... + value_n + publicIn = value'_1 + value'_2 + publicOut,  all below 2^52.
 *
 * A payment that spends n notes uses the statement with nIn = n: the same rules per note,
 * a longer proof. Nothing about a two-note payment depends on the other shapes existing.
 *
 * Each SHA3-256 call is one Keccak-f[1600] permutation (every message fits one block). The
 * prover commits to the whole state every `seg` rounds, which makes each constraint a
 * polynomial of degree 2^seg in committed bits; ring membership is the multilinear
 * extension of the ring in the position's bits (degree ringBits, times the enable bit).
 */
const nodeCrypto = require('crypto');
const G = require('./gf128');
const K = require('./keccak');
const { prove, verify, shape } = require('./proof');

const VALUE_BITS = 52; // values and public amounts are below 2^52 micro-UMB (the whole supply is below 2^50)
const tag16 = (s) => Buffer.from(s.padEnd(16, '.'));
const TAG = {
  pk: tag16('umbra.zk1.pk'),
  nf: tag16('umbra.zk1.nf'),
  cm: tag16('umbra.zk1.cm'),
  rho: tag16('umbra.zk1.rho'),
  rho0: tag16('umbra.zk1.rho0'),
};

function valueBytes(v) {
  if (!Number.isSafeInteger(v) || v < 0 || v >= 2 ** VALUE_BITS) throw new Error('note value out of range');
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(v));
  return b;
}
const need32 = (b, what) => {
  if (!Buffer.isBuffer(b) || b.length !== 32) throw new Error(`${what} must be 32 bytes`);
  return b;
};
/** owner tag of a spending key */
const ownerOf = (sk) => K.sha3([TAG.pk, need32(sk, 'spending key')]);
const nullifierOf = (sk, rho) => K.sha3([TAG.nf, need32(sk, 'spending key'), need32(rho, 'rho')]);
const commitmentOf = (value, owner, rho, r) =>
  K.sha3([TAG.cm, valueBytes(value), need32(owner, 'owner'), need32(rho, 'rho'), need32(r, 'r')]);
/** rho of output j of the payment that publishes these nullifiers (all of them, in order; at least one). */
const rhoOf = (nfs, j) => {
  if (!nfs.length) throw new Error('a payment without nullifiers takes its rho from an anchor');
  return K.sha3([TAG.rho, ...nfs, Buffer.from([j])]);
};
/** rho of output j of a payment that spends no note, from its anchor (see the top of this file). */
const rho0Of = (anchor, j) => K.sha3([TAG.rho0, need32(anchor, 'anchor'), Buffer.from([j])]);

/* wires of a hash input or output: >= 0 a committed bit, -1 constant 0, -2 constant 1, <= -3 public bit (-3 - k) */
const range = (o, n) => Array.from({ length: n }, (_, i) => o + i);
const constBits = (buf) => Array.from({ length: buf.length * 8 }, (_, i) => ((buf[i >> 3] >> (i & 7)) & 1 ? -2 : -1));
const setBits = (bits, off, buf) => {
  for (let i = 0; i < buf.length * 8; i++) bits[off + i] = (buf[i >> 3] >> (i & 7)) & 1;
};
/** One SHA3-256 call of a message of whole bytes that fits one block (at most 135 bytes). */
function hashGadget(msgWires, mids, out) {
  const len = msgWires.length / 8;
  if (!Number.isInteger(len) || len > 135) throw new Error('message must be whole bytes, at most 135');
  const inw = new Int32Array(1600).fill(-1);
  inw.set(msgWires);
  inw[8 * len + 1] = -2; // the 0x06 suffix of SHA-3 ...
  inw[8 * len + 2] = -2;
  inw[1087] = -2; // ... and the final bit of the padding
  return { inw, mids, out: Int32Array.from(out) };
}

class Transfer {
  /**
   * seg: Keccak rounds between committed states (a divisor of 24). ringBits: log2 of the
   * ring size. nIn: notes a payment can spend (0 to 8). The network's parameters are seg 4,
   * ringBits 14, and nIn 0, 1, 2, 4 or 8. noKernel: evaluate the rules in JavaScript even where
   * the WebAssembly field kernel is available (the results are the same; the tests compare).
   * form: the form of proof (zk/proof.js), 1 or 2; the rules proved are the same.
   */
  constructor({ seg = 4, ringBits = 14, nIn = 2, noKernel = false, form = 1 } = {}) {
    if (form !== 1 && form !== 2) throw new Error('form must be 1 or 2');
    this.proofForm = form;
    if (24 % seg !== 0 || seg < 1 || seg > 8) throw new Error('seg must divide 24 and be at most 8');
    if (!Number.isInteger(ringBits) || ringBits < 1 || ringBits > 20) throw new Error('ringBits must be 1-20');
    if (!Number.isInteger(nIn) || nIn < 0 || nIn > 8) throw new Error('nIn must be 0-8');
    this.nIn = nIn;
    this.seg = seg;
    this.ringBits = ringBits;
    this.ringSize = 1 << ringBits;
    this.degree = Math.max(1 << seg, ringBits + 1);
    const nMid = 24 / seg - 1;
    let n = 0,
      pn = 0;
    const alloc = (k) => {
      n += k;
      return n - k;
    };
    const palloc = (k) => {
      pn += k;
      return pn - k;
    };
    const pubWires = (o, k) => range(o, k).map((i) => -3 - i);
    const mids = () => Array.from({ length: nMid }, () => alloc(1600));
    const zeros = (k) => new Array(k).fill(-1);
    this.pub = {
      nf: range(0, nIn).map(() => palloc(256)),
      cm: [palloc(256), palloc(256)],
      rho: [palloc(256), palloc(256)],
      pin: palloc(VALUE_BITS + 1),
      pout: palloc(VALUE_BITS + 1),
    };
    this.npub = pn;
    this.ins = range(0, nIn).map((i) => {
      const o = { sk: alloc(256), val: alloc(VALUE_BITS), rho: alloc(256), r: alloc(256), e: alloc(1) };
      o.idx = alloc(ringBits);
      o.pk = alloc(256);
      o.cm = alloc(256);
      o.hpk = hashGadget([...constBits(TAG.pk), ...range(o.sk, 256)], mids(), range(o.pk, 256));
      o.hcm = hashGadget(
        [
          ...constBits(TAG.cm),
          ...range(o.val, VALUE_BITS),
          ...zeros(64 - VALUE_BITS),
          ...range(o.pk, 256),
          ...range(o.rho, 256),
          ...range(o.r, 256),
        ],
        mids(),
        range(o.cm, 256),
      );
      o.hnf = hashGadget(
        [...constBits(TAG.nf), ...range(o.sk, 256), ...range(o.rho, 256)],
        mids(),
        pubWires(this.pub.nf[i], 256),
      );
      return o;
    });
    this.outs = [0, 1].map((j) => {
      const o = { val: alloc(VALUE_BITS), pk: alloc(256), r: alloc(256) };
      o.hcm = hashGadget(
        [
          ...constBits(TAG.cm),
          ...range(o.val, VALUE_BITS),
          ...zeros(64 - VALUE_BITS),
          ...range(o.pk, 256),
          ...pubWires(this.pub.rho[j], 256),
          ...range(o.r, 256),
        ],
        mids(),
        pubWires(this.pub.cm[j], 256),
      );
      return o;
    });
    // carries of the sums. Inputs are added one after another (the running total grows a
    // bit each time), then the public amount in; the two outputs, then the public amount out.
    // (With no input the left side is the public amount in alone: nothing to carry.)
    const s = [];
    for (let i = 1; i < nIn; i++) s.push(alloc(VALUE_BITS + i - 1));
    const u = nIn ? alloc(VALUE_BITS + nIn - 1) : -1;
    this.car = { s, u, t: alloc(VALUE_BITS), v: alloc(VALUE_BITS + 1) };
    this.L = n;
    // the two-note statement keeps the name it had before other shapes existed
    this.id = Buffer.from(`umbra-zk${form}/transfer/seg=${seg}/ring=${ringBits}${nIn === 2 ? '' : `/in=${nIn}`}`);
    // scratch: in the WebAssembly field kernel's memory where there is one (zk/field-wasm.js)
    this._fk = noKernel ? null : K.fieldKernel();
    this._A = this._fk ? null : new Int32Array(6400);
    this._B = this._fk ? null : new Int32Array(6400);
    this._F = this._fk ? null : new Int32Array(this.ringSize * 2);
    this._x = new Int32Array(16);
    const sumBits = VALUE_BITS + Math.max(nIn, 1) + 1; // (the outputs' side always has VALUE_BITS + 2)
    this._sum = [new Int32Array(sumBits * 4), new Int32Array(sumBits * 4)];
  }

  /** Bytes of the proof for this statement. */
  get proofBytes() {
    return shape(this).size;
  }

  /** What the proof is bound to: every public input, the rings by their hash. */
  digest(pub) {
    const amt = Buffer.alloc(16);
    amt.writeBigUInt64LE(BigInt(pub.pin), 0);
    amt.writeBigUInt64LE(BigInt(pub.pout), 8);
    // inputs often share a ring: hash each distinct buffer once
    const seen = new Map();
    const ringHash = (r) => seen.get(r) || (seen.set(r, K.sha3([r])), seen.get(r));
    // (no notes in: the anchor stands where the rings and nullifiers would)
    const head = this.nIn ? [...pub.rings.map(ringHash), ...pub.nf] : [pub.anchor];
    return K.xof(256, [...head, ...pub.cm, amt], 64);
  }

  _check(pub) {
    for (const k of ['pin', 'pout'])
      if (!Number.isSafeInteger(pub[k]) || pub[k] < 0 || pub[k] >= 2 ** VALUE_BITS)
        throw new Error('public amount out of range');
    if (
      !Array.isArray(pub.rings) ||
      pub.rings.length !== this.nIn ||
      !Array.isArray(pub.nf) ||
      pub.nf.length !== this.nIn
    )
      throw new Error(`this statement is for ${this.nIn} notes in`);
    if (!Array.isArray(pub.cm) || pub.cm.length !== 2) throw new Error('a payment makes two notes');
    for (let i = 0; i < this.nIn; i++) {
      if (!Buffer.isBuffer(pub.rings[i]) || pub.rings[i].length !== this.ringSize * 32)
        throw new Error('ring has the wrong size');
      need32(pub.nf[i], 'nullifier');
    }
    for (let j = 0; j < 2; j++) need32(pub.cm[j], 'commitment');
    if (this.nIn === 0) need32(pub.anchor, 'anchor');
  }

  /** Per-proof public data: public bits, and each ring folded with two challenge coefficients. */
  prepare(pub, coef, Z = null) {
    this._check(pub);
    const pb = this._pubBits(pub);
    const N = this.ringSize;
    const gam = [],
      Y = [];
    const t = new Int32Array(8);
    for (let i = 0; i < this.nIn; i++) {
      const g0 = coef(),
        g1 = coef();
      if (Z) {
        // (the same on the native code: src/zk/native.js)
        const yb = Z.pairs(
          pub.rings[i],
          Buffer.from(g0.buffer, g0.byteOffset, 16),
          Buffer.from(g1.buffer, g1.byteOffset, 16),
        );
        const y = new Int32Array(N * 4);
        Buffer.from(y.buffer).set(yb);
        gam.push([g0, g1]);
        Y.push(y);
        continue;
      }
      const t0 = G.makeTable(g0, 0),
        t1 = G.makeTable(g1, 0);
      const ring = new Int32Array(N * 8);
      Buffer.from(ring.buffer).set(pub.rings[i]);
      const y = new Int32Array(N * 4); // Y_j = g0 * (low half of cm_j) + g1 * (high half)
      for (let j = 0; j < N; j++) {
        G.mulTab(t0, ring, 8 * j, t, 0);
        G.mulTab(t1, ring, 8 * j + 4, t, 4);
        y[4 * j] = t[0] ^ t[4];
        y[4 * j + 1] = t[1] ^ t[5];
        y[4 * j + 2] = t[2] ^ t[6];
        y[4 * j + 3] = t[3] ^ t[7];
      }
      gam.push([g0, g1]);
      Y.push(y);
    }
    return { pb, gam, Y };
  }
  /** The public input as bits, in the order the constraints read them. */
  _pubBits(pub) {
    const pb = new Uint8Array(this.npub);
    for (let i = 0; i < this.nIn; i++) setBits(pb, this.pub.nf[i], pub.nf[i]);
    for (let j = 0; j < 2; j++) {
      setBits(pb, this.pub.cm[j], pub.cm[j]);
      setBits(pb, this.pub.rho[j], this.nIn ? rhoOf(pub.nf, j) : rho0Of(pub.anchor, j));
    }
    const vin = valueBytes(pub.pin),
      vout = valueBytes(pub.pout);
    for (let b = 0; b <= VALUE_BITS; b++) {
      pb[this.pub.pin + b] = (vin[b >> 3] >> (b & 7)) & 1;
      pb[this.pub.pout + b] = (vout[b >> 3] >> (b & 7)) & 1;
    }
    return pb;
  }

  /** Value of a wire as a field element, written to X[xo..]. */
  _wire(c, N, pb, X, xo) {
    if (c >= 0) {
      X[xo] = N[4 * c];
      X[xo + 1] = N[4 * c + 1];
      X[xo + 2] = N[4 * c + 2];
      X[xo + 3] = N[4 * c + 3];
    } else {
      X[xo] = c === -1 ? 0 : c === -2 ? 1 : pb[-3 - c];
      X[xo + 1] = X[xo + 2] = X[xo + 3] = 0;
    }
  }

  _hash(g, N, pb, b) {
    const fk = this._fk;
    const A = fk ? fk.A : this._A, // (the kernel's views are read here each time: they change when its memory grows)
      B = this._B,
      x = this._x;
    for (let i = 0; i < 1600; i++) this._wire(g.inw[i], N, pb, A, 4 * i);
    const nseg = 24 / this.seg;
    for (let k = 0; k < nseg; k++) {
      const last = k === nseg - 1;
      const from = k * this.seg,
        only = last ? 256 : 0;
      const R = fk ? fk.rounds(from, from + this.seg, only) : K.roundsField(A, B, from, from + this.seg, only);
      if (last) {
        for (let t = 0; t < 256; t++) {
          this._wire(g.out[t], N, pb, x, 0);
          G.add(x, 0, R, 4 * t);
          b.bit(x, 0);
        }
      } else {
        const m = g.mids[k] * 4;
        for (let i = 0; i < 6400; i += 4) {
          x[0] = R[i] ^ N[m + i];
          x[1] = R[i + 1] ^ N[m + i + 1];
          x[2] = R[i + 2] ^ N[m + i + 2];
          x[3] = R[i + 3] ^ N[m + i + 3];
          b.bit(x, 0);
        }
        A.set(N.subarray(m, m + 6400)); // go on from the committed state
      }
    }
  }

  /**
   * acc += a committed value. `acc` holds a running total as w field values (one per bit,
   * each a linear combination of committed bits); `bo` is where the value's VALUE_BITS
   * committed bits start, `c` where the w committed carries start. One rule per bit:
   *     carry_i = acc_i b_i + carry_(i-1) (acc_i + b_i)
   * and the total becomes w + 1 values: acc_i + b_i + carry_(i-1), then the last carry.
   */
  _add(N, acc, w, bo, c, b) {
    const x = this._x;
    for (let i = 0; i < w; i++) {
      const ai = 4 * i,
        ci = 4 * (c + i);
      if (i < VALUE_BITS) {
        const bi = 4 * (bo + i);
        for (let k = 0; k < 4; k++) x[k] = acc[ai + k] ^ N[bi + k]; // acc_i + b_i
        G.mul(acc, ai, N, bi, x, 4); // acc_i b_i
        for (let k = 0; k < 4; k++) x[8 + k] = N[ci + k] ^ x[4 + k]; // carry out + acc_i b_i ...
      } else {
        // above the value's top bit there is only the total and the carry
        for (let k = 0; k < 4; k++) {
          x[k] = acc[ai + k];
          x[8 + k] = N[ci + k];
        }
      }
      if (i > 0) {
        G.mul(N, ci - 4, x, 0, x, 4); // ... + carry in * (acc_i + b_i)
        G.add(x, 8, x, 4);
        G.add(x, 0, N, ci - 4);
      }
      b.bit(x, 8);
      acc.set(x.subarray(0, 4), ai);
    }
    acc.set(N.subarray(4 * (c + w - 1), 4 * (c + w)), 4 * w);
  }
  /** acc += a public amount (bits pb[p..], VALUE_BITS + 1 of them), in the same way. */
  _addPub(N, acc, w, p, pb, c, b) {
    const x = this._x;
    for (let i = 0; i < w; i++) {
      const bit = i <= VALUE_BITS ? pb[p + i] : 0;
      const ai = 4 * i,
        ci = 4 * (c + i);
      for (let k = 0; k < 4; k++) {
        x[k] = acc[ai + k]; // acc_i + p_i
        x[8 + k] = N[ci + k] ^ (bit ? acc[ai + k] : 0); // carry out + p_i acc_i ...
      }
      x[0] ^= bit;
      if (i > 0) {
        G.mul(N, ci - 4, x, 0, x, 4); // ... + carry in * (acc_i + p_i)
        G.add(x, 8, x, 4);
        G.add(x, 0, N, ci - 4);
      }
      b.bit(x, 8);
      acc.set(x.subarray(0, 4), ai);
    }
    acc.set(N.subarray(4 * (c + w - 1), 4 * (c + w)), 4 * w);
  }

  /** Feed every constraint, evaluated on the values N (4 words per committed bit), to the batch. */
  eval(N, prep, b) {
    const { pb, gam, Y } = prep;
    const fk = this._fk;
    if (fk) fk.rings(this.ringSize);
    const x = this._x,
      F = fk ? fk.F : this._F,
      m = this.ringBits,
      n = this.ringSize;
    for (let i = 0; i < this.nIn; i++) {
      const o = this.ins[i];
      this._hash(o.hpk, N, pb, b);
      this._hash(o.hcm, N, pb, b);
      this._hash(o.hnf, N, pb, b);
      // a switched-off input carries no value: (1 + e) * value_bit = 0
      this._wire(o.e, N, pb, x, 12);
      x[12] ^= 1;
      for (let k = 0; k < VALUE_BITS; k++) {
        G.mul(x, 12, N, 4 * (o.val + k), x, 0);
        b.bit(x, 0);
      }
      // the ring's entry at the committed position: fold the table by one position bit at a time
      if (fk) {
        fk.Y[0].set(Y[i]);
        for (let k = 0, len = n >> 1; k < m; k++, len >>= 1) fk.foldRing(0, k === 0, len, N, 4 * (o.idx + k));
      }
      for (let k = fk ? m : 0, len = n >> 1, src = Y[i]; k < m; k++, len >>= 1, src = F) {
        const nk = 4 * (o.idx + k);
        for (let j = 0; j < len; j++) {
          const e = 8 * j,
            d = 4 * j;
          x[0] = src[e] ^ src[e + 4];
          x[1] = src[e + 1] ^ src[e + 5];
          x[2] = src[e + 2] ^ src[e + 6];
          x[3] = src[e + 3] ^ src[e + 7];
          G.mul(x, 0, N, nk, x, 0);
          F[d] = src[e] ^ x[0];
          F[d + 1] = src[e + 1] ^ x[1];
          F[d + 2] = src[e + 2] ^ x[2];
          F[d + 3] = src[e + 3] ^ x[3];
        }
      }
      // e * (g0 * cm_low + g1 * cm_high + ring entry) = 0
      for (let h = 0; h < 2; h++) {
        x[0] = x[1] = x[2] = x[3] = 0;
        for (let t = 127; t >= 0; t--) {
          G.mulX(x, 0);
          G.add(x, 0, N, 4 * (o.cm + 128 * h + t));
        }
        G.mul(x, 0, gam[i][h], 0, x, 4 + 4 * h);
      }
      for (let w = 0; w < 4; w++) x[w] = x[4 + w] ^ x[8 + w] ^ F[w];
      G.mul(x, 0, N, 4 * o.e, x, 0);
      b.field(x, 0);
    }
    for (let j = 0; j < 2; j++) this._hash(this.outs[j].hcm, N, pb, b);
    // inputs + publicIn = outputs + publicOut, bit by bit
    const [su, sv] = this._sum;
    const bitsAt = (off) => N.subarray(4 * off, 4 * (off + VALUE_BITS));
    let wl = VALUE_BITS;
    if (this.nIn === 0) {
      // nothing is spent: the left side is the public amount in as it stands (public bits)
      su.fill(0);
      for (let i = 0; i <= VALUE_BITS; i++) su[4 * i] = pb[this.pub.pin + i];
      wl = VALUE_BITS + 1;
    } else {
      su.set(bitsAt(this.ins[0].val));
      for (let i = 1; i < this.nIn; i++, wl++) this._add(N, su, wl, this.ins[i].val, this.car.s[i - 1], b);
      this._addPub(N, su, wl++, this.pub.pin, pb, this.car.u, b);
    }
    sv.set(bitsAt(this.outs[0].val));
    this._add(N, sv, VALUE_BITS, this.outs[1].val, this.car.t, b);
    this._addPub(N, sv, VALUE_BITS + 1, this.pub.pout, pb, this.car.v, b);
    // Every bit of both totals is in one rule: where both sides have the bit they must be
    // equal, and a bit only one side has must be 0. The outputs' total has VALUE_BITS + 2
    // bits; the inputs' has more with three notes or more, and fewer with one or none.
    const wr = VALUE_BITS + 2;
    for (let i = 0; i < wl || i < wr; i++) {
      const o = 4 * i;
      if (i < wl && i < wr) {
        x[0] = su[o] ^ sv[o];
        x[1] = su[o + 1] ^ sv[o + 1];
        x[2] = su[o + 2] ^ sv[o + 2];
        x[3] = su[o + 3] ^ sv[o + 3];
        b.bit(x, 0);
      } else b.bit(i < wl ? su : sv, o);
    }
  }

  /** Forget the values of the last evaluation (the prover's are secret). */
  wipe() {
    if (this._fk) this._fk.wipe();
    else {
      this._A.fill(0);
      this._B.fill(0);
      this._F.fill(0);
    }
    this._x.fill(0);
    for (const a of this._sum) a.fill(0);
  }

  /**
   * The committed bits for secrets
   *   ins:  [{ sk, value, rho, r, enable, index }, one per input]     outs: [{ value, owner, r }, x2]
   * and the public input they belong to. Does not check them: prove() does.
   */
  witness(sec, pub) {
    this._check(pub);
    const w = new Uint8Array(this.L);
    const pb = this._pubBits(pub);
    const S = new Uint8Array(1600);
    const run = (g) => {
      for (let i = 0; i < 1600; i++) {
        const c = g.inw[i];
        S[i] = c >= 0 ? w[c] : c === -1 ? 0 : c === -2 ? 1 : pb[-3 - c];
      }
      const nseg = 24 / this.seg;
      for (let k = 0; k < nseg; k++) {
        K.roundsBits(S, k * this.seg, (k + 1) * this.seg);
        if (k < nseg - 1) w.set(S, g.mids[k]);
      }
      for (let t = 0; t < 256; t++) if (g.out[t] >= 0) w[g.out[t]] = S[t];
    };
    sec.ins.forEach((s, i) => {
      const o = this.ins[i];
      setBits(w, o.sk, need32(s.sk, 'sk'));
      const vb = valueBytes(s.value);
      for (let k = 0; k < VALUE_BITS; k++) w[o.val + k] = (vb[k >> 3] >> (k & 7)) & 1;
      setBits(w, o.rho, need32(s.rho, 'rho'));
      setBits(w, o.r, need32(s.r, 'r'));
      w[o.e] = s.enable ? 1 : 0;
      for (let k = 0; k < this.ringBits; k++) w[o.idx + k] = (s.index >> k) & 1;
      run(o.hpk);
      run(o.hcm);
      run(o.hnf);
    });
    sec.outs.forEach((s, j) => {
      const o = this.outs[j];
      const vb = valueBytes(s.value);
      for (let k = 0; k < VALUE_BITS; k++) w[o.val + k] = (vb[k >> 3] >> (k & 7)) & 1;
      setBits(w, o.pk, need32(s.owner, 'owner'));
      setBits(w, o.r, need32(s.r, 'r'));
      run(o.hcm);
    });
    if (sec.ins.length !== this.nIn || sec.outs.length !== 2)
      throw new Error('wrong number of notes for this statement');
    // carries: the same additions as eval(), on plain bits
    const bitsAt = (src, off, len) => Array.from({ length: len }, (_, i) => src[off + i]);
    const add = (acc, bits, c) => {
      const out = [];
      let cin = 0;
      for (let i = 0; i < acc.length; i++) {
        const bb = i < bits.length ? bits[i] : 0;
        out.push(acc[i] ^ bb ^ cin);
        cin = (acc[i] & bb) ^ (cin & (acc[i] ^ bb));
        w[c + i] = cin;
      }
      out.push(cin);
      return out;
    };
    if (this.nIn) {
      let left = bitsAt(w, this.ins[0].val, VALUE_BITS);
      for (let i = 1; i < this.nIn; i++) left = add(left, bitsAt(w, this.ins[i].val, VALUE_BITS), this.car.s[i - 1]);
      add(left, bitsAt(pb, this.pub.pin, VALUE_BITS + 1), this.car.u);
    }
    const right = add(bitsAt(w, this.outs[0].val, VALUE_BITS), bitsAt(w, this.outs[1].val, VALUE_BITS), this.car.t);
    add(right, bitsAt(pb, this.pub.pout, VALUE_BITS + 1), this.car.v);
    return w;
  }
}

/** What fills a ring's unused places: no note can have this commitment (it would be a SHA3-256 preimage of zero). */
const PAD = Buffer.alloc(32);
/** A ring from `count` commitments (32-byte buffers) followed by padding. */
function ringOf(stmt, cms) {
  if (cms.length > stmt.ringSize) throw new Error('too many commitments for one ring');
  const b = Buffer.alloc(stmt.ringSize * 32);
  cms.forEach((c, i) => need32(c, 'commitment').copy(b, 32 * i));
  return b;
}

/**
 * Fill in a payment and work out its public parts.
 *   inputs:  up to nIn { sk, value, rho, r, index } (index: the note's place in its ring)
 *   outputs: up to two { value, owner, r? }
 *   nIn:     how many notes the statement spends (2 unless said)
 *   anchor:  for nIn 0 only: the 32 bytes the new notes' rho comes from
 * An unused input becomes a switched-off note nobody owns (it only adds a random
 * nullifier); an unused output a zero-value note nobody owns. Returns
 *   { ins, outs }   the same, completed: pass them to proveTransfer unchanged
 *   nf, cm          the nullifiers (one per input) and the two new commitments
 *   notes           the new notes in full: { value, owner, rho, r, cm }
 * Planning a plan again changes nothing, so a proof can be made later, or elsewhere.
 */
function planTransfer({ inputs = [], outputs = [], nIn = 2, anchor = undefined }) {
  const rnd = (n) => nodeCrypto.randomBytes(n);
  if (inputs.length > nIn || outputs.length > 2) throw new Error('too many notes for this payment');
  if (nIn === 0) need32(anchor, 'anchor');
  const ins = range(0, nIn).map((i) =>
    inputs[i]
      ? { ...inputs[i], enable: inputs[i].enable ?? 1 }
      : { sk: rnd(32), rho: rnd(32), r: rnd(32), value: 0, enable: 0, index: 0 },
  );
  const nf = ins.map((s) => nullifierOf(s.sk, s.rho));
  const outs = [0, 1].map((j) => {
    const o = outputs[j] || { value: 0, owner: rnd(32) };
    return { value: o.value, owner: o.owner, r: o.r || rnd(32) };
  });
  const notes = outs.map((o, j) => {
    const rho = nIn ? rhoOf(nf, j) : rho0Of(anchor, j);
    return { value: o.value, owner: o.owner, rho, r: o.r, cm: commitmentOf(o.value, o.owner, rho, o.r) };
  });
  return { ins, outs, nf, cm: notes.map((x) => x.cm), notes };
}

/**
 * Prove a private payment.
 *   inputs, outputs: as for planTransfer (or a plan's ins and outs)
 *   rings:   one buffer of ringSize 32-byte commitments per input (rings[i] holds input i's note)
 *   pin, pout: public amounts entering and leaving;   message: what the proof is bound to
 *   anchor:  for a statement that spends no note: see planTransfer
 * Returns { proof, nf: [one per input], cm: [2], notes: [the two output notes] }.
 */
function proveTransfer(
  stmt,
  { inputs, outputs, rings = [], pin = 0, pout = 0, anchor = undefined, message, entropy, unsafe, noKernel = false },
) {
  const { ins, outs, nf, cm, notes } = planTransfer({ inputs, outputs, nIn: stmt.nIn, anchor });
  const pub = { rings, nf, cm, pin, pout, anchor };
  const w = stmt.witness({ ins, outs }, pub);
  return { proof: prove(stmt, pub, w, message, { entropy, unsafe, noKernel }), nf, cm, notes };
}

/** Check a private payment's proof against its public parts. */
const verifyTransfer = (stmt, { rings, nf, cm, pin, pout, anchor = undefined, message, proof, noKernel = false }) =>
  verify(stmt, { rings, nf, cm, pin, pout, anchor }, proof, message, { noKernel });

module.exports = {
  Transfer,
  planTransfer,
  proveTransfer,
  verifyTransfer,
  ownerOf,
  nullifierOf,
  commitmentOf,
  rhoOf,
  rho0Of,
  ringOf,
  PAD,
  VALUE_BITS,
};
