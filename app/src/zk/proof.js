// @ts-check
'use strict';
/**
 * Zero-knowledge proofs from hash functions only: VOLE-in-the-head with a QuickSilver
 * check, instantiated with SHAKE.
 *
 * What is proved: "I know bits w such that every constraint C_j(w) = 0", where the C_j are
 * polynomials over F_2 of degree at most d (core/zk/transfer.js builds them for a
 * private payment). The proof shows nothing else about w.
 *
 * How, in three steps (the papers are named in PRIVACY-DESIGN.md):
 *
 *  1. Commit. The prover builds TAU = 16 hash trees of 256 secret seeds each (GGM trees),
 *     and stretches every seed into a long bit string with SHAKE128. From those it gets a
 *     random mask u and, for every bit i it will commit to, a 128-bit tag v_i. It sends
 *     the tree commitments and d = w XOR u.
 *  2. Prove. A challenge Delta (128 bits, from the transcript hash) later opens all seeds
 *     but one per tree. With those, anyone can compute q_i = v_i + w_i * Delta in
 *     GF(2^128) for every committed bit, without learning w_i: the tag works as a one-time
 *     MAC on the bit. Before Delta is known, the prover evaluates the constraints on the
 *     values w_i + v_i * beta at d public points beta, and sends the (masked) results.
 *  3. Verify. The verifier evaluates the same constraints once, on q_i / Delta = w_i +
 *     v_i / Delta, and checks that this agrees with the polynomial the prover sent. If any
 *     constraint is not satisfied, the two agree for at most d of the 2^128 values of
 *     Delta.
 *
 * Everything is a hash: trees, stretching and challenges are SHAKE128/256. The prover
 * and the verifier run the very same constraint code (step 2 at public points, step 3 at
 * the secret one), so there is one implementation of each rule.
 *
 * Security level: 128 bits classically, NIST category 1 against quantum attacks
 * (the parameters of FAEST-128f: 16 trees of 2^8 leaves, 128-bit seeds).
 */
const nodeCrypto = require('crypto');
const G = require('./gf128');
const K = require('./keccak');

const TAU = 16; // trees (repetitions) of the first form
const NLEAF = 256; // leaves of the largest tree
const SEED = 16; // seed bytes
const COM = 32; // commitment bytes
const PDECOM = 8 * SEED + COM; // an opening of a tree of 256 leaves: 8 sibling seeds and the hidden leaf's commitment

/*
 * Two forms of proof. Both are VOLE-in-the-head with the QuickSilver check; they differ in
 * how the 128 bits of the challenge Delta are spread over trees, and in how a seed is
 * stretched:
 *   - form 1 ("UZK1", from 0.6.0): FAEST-128f version 1. 16 trees of 256 leaves, one byte
 *     of Delta each; seeds stretched with SHAKE128.
 *   - form 2 ("UZK2", 1.1): FAEST-128f version 3 (2025). 17 trees, one of 256 leaves and
 *     16 of 128, which give 120 bits of Delta; the last 8 bits must come out zero, which
 *     the prover arranges by trying counters ("grinding": 256 hashes on average), so a
 *     forger pays for those 8 bits in work. Seeds are stretched with AES-128 in counter
 *     mode, FAEST's own generator, where a seed's string is 4 KB or longer (SHAKE128 below
 *     that, see AES_MIN). A verifier stretches 2,287 seeds instead of 4,080, the longer
 *     strings about three times as fast.
 * Tree nodes, leaves, commitments and every challenge are SHAKE in both forms.
 */
function scheme(v, ks, grind, aes) {
  const tag = (s) => Buffer.from(`umbra-zk${v}/${s}\0`);
  const base = [];
  let b = 0;
  for (const k of ks) {
    base.push(b);
    b += k;
  }
  if (b + grind !== 128) throw new Error('internal: Delta has 128 bits');
  return Object.freeze({
    v,
    magic: Buffer.from(`UZK${v}`),
    ks: Object.freeze(ks.slice()),
    base: Object.freeze(base),
    tau: ks.length,
    grind,
    aes,
    openBytes: ks.reduce((n, k) => n + k * SEED + COM, 0), // every tree's opening
    T_ROOT: tag('root'),
    T_NODE: tag('node'),
    T_LEAF: tag('leaf'),
    T_PRG: tag('prg'),
    T_TREE: tag('tree'),
    T_HCOM: tag('hcom'),
    T_MU: tag('mu'),
    T_RND: tag('rnd'),
    T_C1: tag('chall1'),
    T_HV: tag('hv'),
    T_C2: tag('chall2'),
    T_C3: tag('chall3'),
    T_COEF: tag('coef'),
  });
}
const SCHEMES = Object.freeze({
  1: scheme(1, Array(16).fill(8), 0, false),
  2: scheme(2, [8, ...Array(16).fill(7)], 8, true),
});
/** The form of proof a statement uses (stmt.proofForm, 1 unless it says 2). */
const schemeOf = (stmt) => SCHEMES[stmt.proofForm === 2 ? 2 : 1];
/** Where tree t's opening starts, from the start of all openings. */
const openAt = (S, t) => {
  let o = 0;
  for (let i = 0; i < t; i++) o += S.ks[i] * SEED + COM;
  return o;
};
/** Tree t's hidden leaf: bits base_t .. base_t + k_t - 1 of the challenge. */
const deltaOf = (S, chall3, t) => {
  let d = 0;
  for (let b = 0; b < S.ks[t]; b++) {
    const c = S.base[t] + b;
    d |= ((chall3[c >> 3] >> (c & 7)) & 1) << b;
  }
  return d;
};

const bytesOf = (a) => Buffer.from(a.buffer, a.byteOffset, a.byteLength);
/** n int32 words copied out of a buffer (into aligned memory). */
function wordsOf(buf, off, n) {
  const a = new Int32Array(n);
  bytesOf(a).set(buf.subarray(off, off + 4 * n));
  return a;
}

/* ---------------- GGM trees: commit to 2^k seeds, later open all but one ---------------- */
function treeNodes(S, nleaf, prefix, idx, root) {
  const nodes = Buffer.alloc(2 * nleaf * SEED); // heap order: node 1 is the root
  root.copy(nodes, SEED);
  for (let i = 1; i < nleaf; i++) {
    idx.writeUInt16LE(i);
    K.xof(128, [S.T_NODE, prefix, idx, nodes.subarray(i * SEED, (i + 1) * SEED)], 2 * SEED).copy(nodes, 2 * i * SEED);
  }
  return nodes;
}
/** Leaf j of a tree: its seed (16 bytes) and commitment (32 bytes) from its tree node. */
function leafOf(S, prefix, idx, j, node) {
  idx.writeUInt16LE(j);
  return K.xof(128, [S.T_LEAF, prefix, idx, node], SEED + COM);
}
const ZERO = Buffer.alloc(1 << 20);
/*
 * Form 2 stretches a seed with AES when its string is at least AES_MIN bytes, and with
 * SHAKE128 below that. Setting up an AES key costs about as much as 3 KB of SHAKE output on
 * the WebAssembly kernel; past that AES is three times as fast. The length follows from the
 * statement alone, so prover and verifier always pick the same: in Umbra's private payments
 * coins moved in (2.4 KB strings) use SHAKE, every payment that spends notes (5.6 KB and up)
 * uses AES.
 */
const AES_MIN = 4096;
const useAes = (S, nbytes) => S.aes && nbytes >= AES_MIN;
/**
 * Form 2's generator: AES-128 in counter mode keyed by the seed, from the block that is the
 * proof's iv with the tree and leaf added to its third word (FAEST's tweak), the last word
 * counting blocks. No string here reaches 2^32 blocks, so the count never runs into the tweak.
 */
function aesStretch(iv, t, j, sd, n) {
  const ctr = Buffer.from(iv.subarray(0, 16));
  ctr.writeUInt32LE((ctr.readUInt32LE(8) ^ ((t << 16) | j)) >>> 0, 8);
  ctr.writeUInt32BE(0, 12);
  if (n > ZERO.length) throw new Error('internal: leaf string too long');
  return nodeCrypto.createCipheriv('aes-128-ctr', sd, ctr).update(ZERO.subarray(0, n));
}
/** The long bit string of leaf j of tree t, from its seed. */
function stretch(S, iv, t, prefix, idx, j, sd, n) {
  if (useAes(S, n)) return aesStretch(iv, t, j, sd, n);
  idx.writeUInt16LE(j);
  return K.xof(128, [S.T_PRG, prefix, idx, sd], n);
}

/**
 * 256 rows of W words -> the XOR of all rows (left in row 0) and, for each bit b of the
 * row number, the XOR of the rows whose number has bit b set (added into cols).
 */
function fold(buf, W, cols, colBase, k = 8) {
  let n = 1 << k;
  for (let b = 0; b < k; b++, n >>= 1) {
    const col = (colBase + b) * W;
    for (let j = 0; j < n; j += 2) {
      const e = j * W,
        o = e + W,
        dst = (j >> 1) * W;
      for (let w = 0; w < W; w++) {
        const x = buf[o + w];
        cols[col + w] ^= x;
        buf[dst + w] = buf[e + w] ^ x;
      }
    }
  }
}

/** Prover: all trees. cols holds the 128 tag columns (W words each), us the mask of each tree. */
function commit(S, iv, rootSeed, W) {
  const nbytes = W * 4;
  const cols = new Int32Array(128 * W);
  const buf = new Int32Array(NLEAF * W),
    bytes = bytesOf(buf);
  const idx = Buffer.alloc(2);
  const us = [],
    trees = [],
    coms = [],
    hs = [];
  for (let t = 0; t < S.tau; t++) {
    const k = S.ks[t],
      nleaf = 1 << k;
    const prefix = Buffer.concat([iv, Buffer.from([t])]);
    const nodes = treeNodes(S, nleaf, prefix, idx, K.xof(128, [S.T_ROOT, prefix, rootSeed], SEED));
    const com = Buffer.alloc(nleaf * COM);
    for (let j = 0; j < nleaf; j++) {
      const lf = leafOf(S, prefix, idx, j, nodes.subarray((nleaf + j) * SEED, (nleaf + j + 1) * SEED));
      lf.copy(com, j * COM, SEED);
      bytes.set(stretch(S, iv, t, prefix, idx, j, lf.subarray(0, SEED), nbytes), j * nbytes);
    }
    hs.push(K.xof(256, [S.T_TREE, com], COM));
    fold(buf, W, cols, S.base[t], k);
    us.push(buf.slice(0, W));
    trees.push(nodes);
    coms.push(com);
  }
  return { cols, us, trees, coms, hcom: K.xof(256, [S.T_HCOM, ...hs], COM) };
}

/*
 * The same two steps on the WebAssembly kernel (kernel.js): every seed is stretched, two at
 * a time, straight into the rows it is folded from. Same bytes as commit() and reconstruct()
 * above; the tests make every proof both ways.
 */
const KN = require('./kernel');
const NATIVE = require('./native');
/** Expand tree nodes level by level: every known node of a level, two at a time. */
function nodesK(kn, known, nleaf = NLEAF) {
  const todo = [];
  for (let lo = 1; lo < nleaf; lo <<= 1) {
    todo.length = 0;
    for (let i = lo; i < 2 * lo; i++) if (!known || known[i]) todo.push(i);
    for (let k = 0; k < todo.length; k += 2) {
      const a = todo[k],
        b = todo[k + 1];
      if (b === undefined) kn.one(a, KN.NODES + a * SEED, KN.NODES + 2 * a * SEED, 4);
      else kn.pair(a, KN.NODES + a * SEED, KN.NODES + 2 * a * SEED, b, KN.NODES + b * SEED, KN.NODES + 2 * b * SEED, 4);
      if (known) known[2 * a] = known[2 * a + 1] = 1;
      if (known && b !== undefined) known[2 * b] = known[2 * b + 1] = 1;
    }
  }
}
/** Leaves `js` of a tree: seed and commitment from each leaf's node, then each seed's long string into its row. */
function leavesK(S, kn, iv, t, prefix, js, rowOf, lanes, nleaf = NLEAF) {
  const m = kn.m,
    nbytes = kn.nbytes;
  const node = (j) => KN.NODES + (nleaf + j) * SEED,
    leaf = (j) => KN.LEAF + j * (SEED + COM);
  kn.template(S.T_LEAF, prefix);
  for (let k = 0; k < js.length; k += 2) {
    const a = js[k],
      b = js[k + 1];
    if (b === undefined) kn.one(a, node(a), leaf(a), 6);
    else kn.pair(a, node(a), leaf(a), b, node(b), leaf(b), 6);
  }
  for (const j of js) m.copyWithin(KN.COM + j * COM, leaf(j) + SEED, leaf(j) + SEED + COM);
  if (useAes(S, nbytes)) {
    for (const j of js)
      m.set(aesStretch(iv, t, j, m.subarray(leaf(j), leaf(j) + SEED), nbytes), kn.BUF + rowOf(j) * nbytes);
    return;
  }
  kn.template(S.T_PRG, prefix);
  for (let k = 0; k < js.length; k += 2) {
    const a = js[k],
      b = js[k + 1];
    if (b === undefined) kn.one(a, leaf(a), kn.BUF + rowOf(a) * nbytes, lanes);
    else kn.pair(a, leaf(a), kn.BUF + rowOf(a) * nbytes, b, leaf(b), kn.BUF + rowOf(b) * nbytes, lanes);
  }
}
const ALL_LEAVES = Array.from({ length: NLEAF }, (_, j) => j);

/**
 * The kernel with room for rows of W words, or null when the JavaScript path is to be used:
 * no kernel in this runtime, rows it wasn't made for, or no memory for them right now. (A
 * proof is never refused because the kernel couldn't be used.)
 */
function kernelFor(W, opts) {
  if (opts && opts.noKernel) return null;
  const kn = K.kernel();
  if (!kn || W % 4 !== 0 || W < 4 || W > 1 << 18) return null;
  try {
    kn.layout(W * 4);
    return kn;
  } catch (_) {
    return null;
  }
}

/*
 * The kernel's fold takes 256 rows. A tree of 128 leaves leaves rows 128 to 255 zero: its
 * eighth column then comes out zero, and adding zero to the next tree's first column (or
 * to column 120 after the last tree, which Delta's zero bits leave unused) changes nothing.
 */
function foldK(kn, nbytes, nleaf, colBase) {
  if (nleaf < NLEAF) kn.m.fill(0, kn.BUF + nleaf * nbytes, kn.BUF + NLEAF * nbytes);
  kn.fold(kn.BUF, nbytes, kn.COLS + colBase * nbytes);
}

function commitK(S, kn, iv, rootSeed, W) {
  const nbytes = W * 4;
  const m = kn.m;
  m.fill(0, kn.COLS, kn.COLS + 128 * nbytes);
  const us = [],
    trees = [],
    coms = [],
    hs = [];
  for (let t = 0; t < S.tau; t++) {
    const nleaf = 1 << S.ks[t];
    const prefix = Buffer.concat([iv, Buffer.from([t])]);
    m.set(K.xof(128, [S.T_ROOT, prefix, rootSeed], SEED), KN.NODES + SEED);
    kn.template(S.T_NODE, prefix);
    nodesK(kn, null, nleaf);
    leavesK(S, kn, iv, t, prefix, ALL_LEAVES.slice(0, nleaf), (j) => j, nbytes >> 3, nleaf);
    const com = Buffer.from(m.subarray(KN.COM, KN.COM + nleaf * COM)); // (a copy)
    hs.push(K.xof(256, [S.T_TREE, com], COM));
    foldK(kn, nbytes, nleaf, S.base[t]);
    us.push(new Int32Array(m.buffer.slice(kn.BUF, kn.BUF + nbytes)));
    trees.push(Buffer.from(m.subarray(KN.NODES, KN.NODES + 2 * nleaf * SEED)));
    coms.push(com);
  }
  return {
    cols: new Int32Array(m.buffer, kn.COLS, 128 * W),
    us,
    trees,
    coms,
    hcom: K.xof(256, [S.T_HCOM, ...hs], COM),
  };
}

function reconstructK(S, kn, iv, chall3, proof, pdOff, corr, W) {
  const nbytes = W * 4;
  const m = kn.m;
  m.fill(0, kn.COLS, kn.COLS + 128 * nbytes);
  const cols = new Int32Array(m.buffer, kn.COLS, 128 * W);
  const known = new Uint8Array(2 * NLEAF);
  const hs = [];
  const js = [];
  for (let t = 0; t < S.tau; t++) {
    const k = S.ks[t],
      nleaf = 1 << k;
    const prefix = Buffer.concat([iv, Buffer.from([t])]);
    const delta = deltaOf(S, chall3, t),
      pd = pdOff + openAt(S, t);
    known.fill(0);
    for (let i = 0; i < k; i++) {
      const p = ((nleaf + delta) >> i) ^ 1;
      m.set(proof.subarray(pd + i * SEED, pd + (i + 1) * SEED), KN.NODES + p * SEED);
      known[p] = 1;
    }
    kn.template(S.T_NODE, prefix);
    nodesK(kn, known, nleaf);
    js.length = 0;
    for (let j = 0; j < nleaf; j++) {
      if (j === delta) continue;
      if (!known[nleaf + j]) throw new Error('opening does not cover a leaf');
      js.push(j);
    }
    m.fill(0, kn.BUF, kn.BUF + nbytes); // the hidden leaf lands on row 0: unknown, counted as zero
    leavesK(S, kn, iv, t, prefix, js, (j) => j ^ delta, nbytes >> 3, nleaf);
    m.set(proof.subarray(pd + k * SEED, pd + k * SEED + COM), KN.COM + delta * COM);
    hs.push(K.xof(256, [S.T_TREE, m.subarray(KN.COM, KN.COM + nleaf * COM)], COM));
    foldK(kn, nbytes, nleaf, S.base[t]);
    if (t > 0)
      for (let b = 0; b < k; b++)
        if ((delta >> b) & 1) {
          const col = (S.base[t] + b) * W,
            c = (t - 1) * W;
          for (let w = 0; w < W; w++) cols[col + w] ^= corr[c + w];
        }
  }
  return { cols, hcom: K.xof(256, [S.T_HCOM, ...hs], COM) };
}

/** The same on the native code (native/zkfast.c), which also keeps the columns as bytes. */
const u32 = (a) => Buffer.from(Uint32Array.from(a).buffer);
function reconstructN(Z, S, iv, chall3, proof, pdOff, corrB, W) {
  const deltas = [],
    opens = [];
  for (let t = 0; t < S.tau; t++) {
    deltas.push(deltaOf(S, chall3, t));
    opens.push(pdOff + openAt(S, t));
  }
  const tags = Buffer.concat([S.T_NODE, S.T_LEAF, S.T_PRG, S.T_TREE, S.T_HCOM]);
  const [colsB, hcom] = Z.reconstruct(
    proof,
    Buffer.from(iv),
    W * 4,
    useAes(S, W * 4) ? 1 : 0,
    u32(S.ks),
    u32(S.base),
    u32(deltas),
    u32(opens),
    Buffer.from(corrB),
    tags,
  );
  return { cols: wordsOf(colsB, 0, 128 * W), colsB, hcom };
}

/** The opening of tree t for hidden leaf delta: the 8 sibling seeds on its path, and its commitment. */
function open(c, t, delta, k = 8) {
  const nleaf = 1 << k;
  const out = Buffer.alloc(k * SEED + COM);
  for (let i = 0; i < k; i++) {
    const p = ((nleaf + delta) >> i) ^ 1;
    c.trees[t].copy(out, i * SEED, p * SEED, (p + 1) * SEED);
  }
  c.coms[t].copy(out, k * SEED, delta * COM, (delta + 1) * COM);
  return out;
}

/**
 * Verifier: rebuild every leaf but the hidden one from the openings; the columns that come
 * out are Q = V + u * Delta (after the corrections that make every tree use the same u).
 */
function reconstruct(S, iv, chall3, proof, pdOff, corr, W) {
  const nbytes = W * 4;
  const cols = new Int32Array(128 * W);
  const buf = new Int32Array(NLEAF * W),
    bytes = bytesOf(buf);
  const idx = Buffer.alloc(2);
  const nodes = Buffer.alloc(2 * NLEAF * SEED),
    known = new Uint8Array(2 * NLEAF);
  const hs = [];
  for (let t = 0; t < S.tau; t++) {
    const k = S.ks[t],
      nleaf = 1 << k;
    const com = Buffer.alloc(nleaf * COM);
    const prefix = Buffer.concat([iv, Buffer.from([t])]);
    const delta = deltaOf(S, chall3, t),
      pd = pdOff + openAt(S, t);
    known.fill(0);
    for (let i = 0; i < k; i++) {
      const p = ((nleaf + delta) >> i) ^ 1;
      proof.copy(nodes, p * SEED, pd + i * SEED, pd + (i + 1) * SEED);
      known[p] = 1;
    }
    for (let i = 1; i < nleaf; i++)
      if (known[i]) {
        idx.writeUInt16LE(i);
        K.xof(128, [S.T_NODE, prefix, idx, nodes.subarray(i * SEED, (i + 1) * SEED)], 2 * SEED).copy(
          nodes,
          2 * i * SEED,
        );
        known[2 * i] = known[2 * i + 1] = 1;
      }
    buf.fill(0, 0, W); // the hidden leaf lands on row 0: unknown, counted as zero
    for (let j = 0; j < nleaf; j++) {
      if (j === delta) {
        proof.copy(com, j * COM, pd + k * SEED, pd + k * SEED + COM);
        continue;
      }
      if (!known[nleaf + j]) throw new Error('opening does not cover a leaf');
      const lf = leafOf(S, prefix, idx, j, nodes.subarray((nleaf + j) * SEED, (nleaf + j + 1) * SEED));
      lf.copy(com, j * COM, SEED);
      bytes.set(stretch(S, iv, t, prefix, idx, j, lf.subarray(0, SEED), nbytes), (j ^ delta) * nbytes);
    }
    hs.push(K.xof(256, [S.T_TREE, com], COM));
    fold(buf, W, cols, S.base[t], k);
    if (t > 0)
      for (let b = 0; b < k; b++)
        if ((delta >> b) & 1) {
          const col = (S.base[t] + b) * W,
            c = (t - 1) * W;
          for (let w = 0; w < W; w++) cols[col + w] ^= corr[c + w];
        }
  }
  return { cols, hcom: K.xof(256, [S.T_HCOM, ...hs], COM) };
}

/* ---------------- the consistency check's universal hash ---------------- */
/**
 * A linear hash of a W-word bit string to 256 bits: its last 256 bits are added to two
 * polynomial evaluations (at r and r2, over GF(2^128)) of the blocks before them. Two
 * different strings collide with probability at most (blocks / 2^128)^2 over r, r2.
 */
const UH = new Int32Array(8);
function uhash(tr, tr2, X, xo, W, out, oo) {
  const nb = (W >> 2) - 2;
  let a0 = 0,
    a1 = 0,
    a2 = 0,
    a3 = 0,
    b0 = 0,
    b1 = 0,
    b2 = 0,
    b3 = 0;
  const s = UH;
  for (let i = 0, o = xo; i < nb; i++, o += 4) {
    s[0] = a0 ^ X[o];
    s[1] = a1 ^ X[o + 1];
    s[2] = a2 ^ X[o + 2];
    s[3] = a3 ^ X[o + 3];
    s[4] = b0 ^ X[o];
    s[5] = b1 ^ X[o + 1];
    s[6] = b2 ^ X[o + 2];
    s[7] = b3 ^ X[o + 3];
    G.mulTab(tr, s, 0, s, 0);
    G.mulTab(tr2, s, 4, s, 4);
    a0 = s[0];
    a1 = s[1];
    a2 = s[2];
    a3 = s[3];
    b0 = s[4];
    b1 = s[5];
    b2 = s[6];
    b3 = s[7];
  }
  const o = xo + 4 * nb;
  out[oo] = a0 ^ X[o];
  out[oo + 1] = a1 ^ X[o + 1];
  out[oo + 2] = a2 ^ X[o + 2];
  out[oo + 3] = a3 ^ X[o + 3];
  out[oo + 4] = b0 ^ X[o + 4];
  out[oo + 5] = b1 ^ X[o + 5];
  out[oo + 6] = b2 ^ X[o + 6];
  out[oo + 7] = b3 ^ X[o + 7];
}

/* ---------------- columns to rows ---------------- */
/** In place: afterwards bit j of A[i] is what bit i of A[j] was (32 words). */
function transpose32(A) {
  let m = 0xffff0000 | 0;
  for (let j = 16; j !== 0; j >>= 1, m ^= m >>> j)
    for (let k = 0; k < 32; k = (k + j + 1) & ~j) {
      const t = (A[k] ^ (A[k + j] << j)) & m;
      A[k] ^= t;
      A[k + j] ^= t >>> j;
    }
}
const TA = new Int32Array(32);
/** The first nRows rows (a 128-bit tag each, 4 words) of 128 bit columns of W words. */
function rowsFromCols(cols, W, nRows) {
  const rows = new Int32Array(nRows * 4);
  for (let wi = 0; wi < nRows >> 5; wi++)
    for (let g = 0; g < 4; g++) {
      for (let j = 0; j < 32; j++) TA[j] = cols[(32 * g + j) * W + wi];
      transpose32(TA);
      for (let r = 0; r < 32; r++) rows[((wi << 5) + r) * 4 + g] = TA[r];
    }
  return rows;
}

/* ---------------- collecting constraints into one value ---------------- */
/**
 * Constraints are fed in one by one and combined with challenge coefficients, the same
 * way by prover and verifier. Constraints that are polynomials over F_2 ("bit"
 * constraints) are first packed 128 to a field element with the fixed weights X^0..X^127,
 * which loses nothing: the packed constant term is zero only if all 128 are. Packed
 * elements and field-valued constraints are then combined as r0 * P(s) + r1 * P(t), P
 * being the polynomial with the constraints as coefficients: a violated constraint
 * survives with probability about 2^-128 over (s, t, r0, r1).
 */
class Batch {
  constructor(keys) {
    this.s = keys[0];
    this.t = keys[1];
    this.r0 = keys[2];
    this.r1 = keys[3];
    this.a = new Int32Array(8);
    this.p = new Int32Array(4);
    this.n = 0;
  }
  bit(X, xi) {
    const p = this.p;
    G.mulX(p, 0);
    p[0] ^= X[xi];
    p[1] ^= X[xi + 1];
    p[2] ^= X[xi + 2];
    p[3] ^= X[xi + 3];
    if (++this.n === 128) this.flush();
  }
  flush() {
    if (!this.n) return;
    this.n = 0;
    this.field(this.p, 0);
    this.p.fill(0);
  }
  field(X, xi) {
    const a = this.a;
    G.mul(a, 0, this.s, 0, a, 0);
    G.mul(a, 4, this.t, 0, a, 4);
    for (let w = 0; w < 4; w++) {
      a[w] ^= X[xi + w];
      a[4 + w] ^= X[xi + w];
    }
  }
  done() {
    this.flush();
    const a = this.a,
      out = new Int32Array(4);
    G.mul(a, 0, this.r0, 0, a, 0);
    G.mul(a, 4, this.r1, 0, a, 4);
    for (let w = 0; w < 4; w++) out[w] = a[w] ^ a[4 + w];
    return out;
  }
}

/** Field elements derived from a challenge, in order. */
function coefStream(S, seed) {
  let ctr = 0,
    buf = null,
    pos = 0;
  const c = Buffer.alloc(4);
  return () => {
    if (!buf || pos === buf.length) {
      c.writeUInt32LE(ctr++);
      buf = K.xof(256, [S.T_COEF, seed, c], 1024);
      pos = 0;
    }
    pos += 16;
    return G.fromBytes(buf, pos - 16);
  };
}

/** Sizes that follow from a statement: witness bits padded to 128, tag rows, words per leaf string. */
function shape(stmt) {
  const d = stmt.degree;
  if (!Number.isInteger(d) || d < 2 || d > 256) throw new Error('statement degree must be 2-256');
  const Lpad = (stmt.L + 127) & ~127; // committed bits
  const rowsN = Lpad + (d - 1) * 128; // plus d-1 masking elements of 128 bits
  const W = (rowsN + 256) >> 5; // plus 256 bits that mask the consistency hash
  const S = schemeOf(stmt);
  // magic, iv, corrections, hash of u, masked witness, the polynomial, openings, challenge (and the grinding counter)
  const size = 4 + SEED + (S.tau - 1) * W * 4 + 32 + Lpad / 8 + d * 16 + S.openBytes + SEED + (S.grind ? 4 : 0);
  return { d, Lpad, rowsN, W, size, S };
}

/** sum over t < 128 of X^t * (row base + t): 128 tagged bits as one tagged field element. */
function packRows(rows, base, out, oo) {
  const a = new Int32Array(4);
  for (let t = 127; t >= 0; t--) {
    G.mulX(a, 0);
    G.add(a, 0, rows, (base + t) * 4);
  }
  out.set(a, oo);
}

function evalAll(stmt, N, prep, keys) {
  const b = new Batch(keys);
  stmt.eval(N, prep, b);
  return b.done();
}

const muOf = (S, stmt, pub, msg) => {
  const len = Buffer.alloc(4);
  len.writeUInt32LE(msg.length);
  return K.xof(256, [S.T_MU, stmt.id, Buffer.from([0]), stmt.digest(pub), len, msg], 64);
};
/**
 * The challenge that picks the hidden leaves. Form 2 asks for one whose last `grind` bits
 * are zero: the prover counts until it finds one (and Delta is not zero), the verifier
 * checks the counter it was given.
 */
const chall3Of = (S, chall2, SB, ctr) => {
  if (!S.grind) return K.xof(256, [S.T_C3, chall2, SB], SEED);
  const c = Buffer.alloc(4);
  c.writeUInt32LE(ctr >>> 0);
  return K.xof(256, [S.T_C3, chall2, SB, c], SEED);
};
const grindOk = (S, chall3) => {
  for (let b = 128 - S.grind; b < 128; b++) if ((chall3[b >> 3] >> (b & 7)) & 1) return false;
  return !G.isZero(G.fromBytes(chall3, 0), 0);
};

/**
 * Prove that `wbits` (a Uint8Array of 0/1, stmt.L long) satisfies the statement for public
 * input `pub`, bound to `msg`. Returns the proof bytes. Throws if the witness doesn't
 * satisfy the statement (opts.unsafe skips that, for tests of the verifier; opts.noKernel
 * makes the proof without the WebAssembly kernel, which gives the same bytes).
 */
function prove(stmt, pub, wbits, msg, opts = {}) {
  try {
    return proveInner(stmt, pub, wbits, msg, opts);
  } finally {
    // whatever happened: nothing of the witness stays in the kernels' memory or the statement's scratch
    const kn = opts.noKernel ? null : K.kernel();
    if (kn) kn.wipe();
    if (typeof stmt.wipe === 'function') stmt.wipe();
  }
}
function proveInner(stmt, pub, wbits, msg, opts) {
  const { d, Lpad, rowsN, W, size, S } = shape(stmt);
  const TAU = S.tau;
  const wW = new Int32Array(Lpad >> 5);
  for (let i = 0; i < stmt.L; i++) if (wbits[i]) wW[i >> 5] |= 1 << (i & 31);
  const mu = muOf(S, stmt, pub, msg);
  // fresh seeds for every proof; hashing in the statement and witness keeps two different
  // proofs apart even if the random source repeats
  const rnd = K.xof(256, [S.T_RND, opts.entropy || nodeCrypto.randomBytes(32), mu, bytesOf(wW)], 2 * SEED);
  const iv = rnd.subarray(0, SEED);
  const kn = kernelFor(W, opts);
  const c = kn ? commitK(S, kn, iv, rnd.subarray(SEED), W) : commit(S, iv, rnd.subarray(SEED), W);
  const u = c.us[0];
  const corr = new Int32Array((TAU - 1) * W); // every other tree's mask, as a difference from tree 0's
  for (let t = 1; t < TAU; t++) for (let w = 0; w < W; w++) corr[(t - 1) * W + w] = u[w] ^ c.us[t][w];
  const chall1 = K.xof(256, [S.T_C1, mu, c.hcom, bytesOf(corr), iv], 32);
  const tr = G.makeTable(G.fromBytes(chall1, 0), 0),
    tr2 = G.makeTable(G.fromBytes(chall1, 16), 0);
  const ut = new Int32Array(8),
    vt = new Int32Array(128 * 8);
  uhash(tr, tr2, u, 0, W, ut, 0);
  for (let col = 0; col < 128; col++) uhash(tr, tr2, c.cols, col * W, W, vt, col * 8);
  const hv = K.xof(256, [S.T_HV, bytesOf(vt)], 32);
  const dW = new Int32Array(Lpad >> 5);
  for (let w = 0; w < dW.length; w++) dW[w] = wW[w] ^ u[w];
  const chall2 = K.xof(256, [S.T_C2, chall1, bytesOf(ut), hv, bytesOf(dW)], 32);

  const rows = rowsFromCols(c.cols, W, rowsN); // v_i
  if (kn) kn.wipe(); // the seeds and masks are in rows, us and trees now: nothing secret stays in the kernel's memory
  const coef = coefStream(S, chall2);
  const keys = [coef(), coef(), coef(), coef()];
  const prep = stmt.prepare(pub, coef);
  const N = new Int32Array(Lpad * 4);
  if (!opts.unsafe) {
    for (let i = 0; i < Lpad; i++) N[4 * i] = (wW[i >> 5] >>> (i & 31)) & 1;
    if (!G.isZero(evalAll(stmt, N, prep, keys), 0)) throw new Error('the witness does not satisfy the statement');
  }
  // masking elements: u*_k is 128 mask bits read as a field element, v*_k their packed tags
  const vstar = new Int32Array((d - 1) * 4);
  for (let k = 0; k < d - 1; k++) packRows(rows, Lpad + 128 * k, vstar, 4 * k);
  const ustar = u.subarray(Lpad >> 5, (Lpad >> 5) + 4 * (d - 1));

  // R(beta) = sum of chi_j * C_j(w + v * beta) at beta = X^0 .. X^(d-1). R has no constant
  // term when the witness is valid; S(beta) = R(beta) / beta + M(beta) is sent.
  const VX = rows.slice(0, Lpad * 4); // v_i * beta
  const beta = Int32Array.of(1, 0, 0, 0),
    t1 = new Int32Array(4),
    acc = new Int32Array(4);
  const SP = new Int32Array(d * 4);
  for (let p = 0; p < d; p++) {
    if (p > 0) {
      for (let o = 0; o < Lpad * 4; o += 4) G.mulX(VX, o);
      G.mulX(beta, 0);
    }
    N.set(VX);
    for (let i = 0; i < Lpad; i++) N[4 * i] ^= (wW[i >> 5] >>> (i & 31)) & 1;
    const R = evalAll(stmt, N, prep, keys);
    G.inv(beta, 0, t1, 0);
    G.mul(R, 0, t1, 0, SP, 4 * p);
    acc.fill(0); // M(beta) = sum_k beta^k (u*_k + v*_k beta)
    for (let k = d - 2; k >= 0; k--) {
      G.mul(acc, 0, beta, 0, acc, 0);
      G.mul(vstar, 4 * k, beta, 0, t1, 0);
      G.add(acc, 0, t1, 0);
      G.add(acc, 0, ustar, 4 * k);
    }
    G.add(SP, 4 * p, acc, 0);
  }
  let ctr = 0,
    chall3 = chall3Of(S, chall2, bytesOf(SP), 0);
  if (S.grind) while (!grindOk(S, chall3)) chall3 = chall3Of(S, chall2, bytesOf(SP), ++ctr);
  const parts = [S.magic, iv, bytesOf(corr), bytesOf(ut), bytesOf(dW), bytesOf(SP)];
  for (let t = 0; t < TAU; t++) parts.push(open(c, t, deltaOf(S, chall3, t), S.ks[t]));
  parts.push(chall3);
  if (S.grind) {
    const cb = Buffer.alloc(4);
    cb.writeUInt32LE(ctr);
    parts.push(cb);
  }
  const proof = Buffer.concat(parts);
  if (proof.length !== size) throw new Error('internal: proof size');
  return proof;
}

/** The value at `x` of the polynomial of degree < d that takes the values S at X^0..X^(d-1). */
function lagrangeAt(S, d, x) {
  const pts = new Int32Array(d * 4);
  pts[0] = 1;
  for (let p = 1; p < d; p++) {
    pts.copyWithin(4 * p, 4 * (p - 1), 4 * p);
    G.mulX(pts, 4 * p);
  }
  const out = new Int32Array(4),
    num = new Int32Array(4),
    den = new Int32Array(4),
    t = new Int32Array(4);
  for (let p = 0; p < d; p++) {
    num.set([1, 0, 0, 0]);
    den.set([1, 0, 0, 0]);
    for (let j = 0; j < d; j++) {
      if (j === p) continue;
      for (let w = 0; w < 4; w++) t[w] = x[w] ^ pts[4 * j + w];
      G.mul(num, 0, t, 0, num, 0);
      for (let w = 0; w < 4; w++) t[w] = pts[4 * p + w] ^ pts[4 * j + w];
      G.mul(den, 0, t, 0, den, 0);
    }
    G.inv(den, 0, den, 0);
    G.mul(num, 0, den, 0, num, 0);
    G.mul(num, 0, S, 4 * p, num, 0);
    G.add(out, 0, num, 0);
  }
  return out;
}

function verifyInner(stmt, pub, proof, msg, opts = {}) {
  const { d, Lpad, rowsN, W, size, S } = shape(stmt);
  const TAU = S.tau;
  if (!Buffer.isBuffer(proof) || proof.length !== size || !proof.subarray(0, 4).equals(S.magic)) return false;
  let o = 4;
  const iv = proof.subarray(o, (o += SEED));
  const corrB = proof.subarray(o, (o += (TAU - 1) * W * 4));
  const utB = proof.subarray(o, (o += 32));
  const dB = proof.subarray(o, (o += Lpad / 8));
  const SB = proof.subarray(o, (o += d * 16));
  const pdOff = o;
  o += S.openBytes;
  const chall3 = proof.subarray(o, (o += SEED));
  const ctr = S.grind ? proof.readUInt32LE(o) : 0;
  const Delta = G.fromBytes(chall3, 0);
  if (G.isZero(Delta, 0)) return false;
  if (S.grind && !grindOk(S, chall3)) return false; // (checked again below, by hashing)
  const corr = wordsOf(corrB, 0, (TAU - 1) * W);
  const mu = muOf(S, stmt, pub, msg);
  const Z = !opts.noKernel && !opts.noNative && NATIVE.native();
  const kn = !Z && kernelFor(W, opts);
  const r = Z
    ? reconstructN(Z, S, iv, chall3, proof, pdOff, corrB, W)
    : kn
      ? reconstructK(S, kn, iv, chall3, proof, pdOff, corr, W)
      : reconstruct(S, iv, chall3, proof, pdOff, corr, W);
  // the same hashes the prover made, from what the verifier can compute
  const chall1 = K.xof(256, [S.T_C1, mu, r.hcom, corrB, iv], 32);
  const tr = G.makeTable(G.fromBytes(chall1, 0), 0),
    tr2 = G.makeTable(G.fromBytes(chall1, 16), 0);
  const ut = wordsOf(utB, 0, 8),
    vt = new Int32Array(128 * 8);
  if (Z) bytesOf(vt).set(Z.uhash(r.colsB, W * 4, chall1.subarray(0, 16), chall1.subarray(16, 32)));
  for (let col = 0; col < 128; col++) {
    if (!Z) uhash(tr, tr2, r.cols, col * W, W, vt, col * 8); // hash(Q col) = hash(V col) + Delta_col * hash(u)
    if ((Delta[col >> 5] >>> (col & 31)) & 1) for (let w = 0; w < 8; w++) vt[col * 8 + w] ^= ut[w];
  }
  const hv = K.xof(256, [S.T_HV, bytesOf(vt)], 32);
  const chall2 = K.xof(256, [S.T_C2, chall1, utB, hv, dB], 32);
  if (!chall3Of(S, chall2, SB, ctr).equals(chall3)) return false;

  const eps = new Int32Array(4);
  G.inv(Delta, 0, eps, 0);
  let rows, N;
  if (Z) {
    const [rb, nb] = Z.rows(r.colsB, W * 4, rowsN, Buffer.from(dB), bytesOf(Delta), bytesOf(eps));
    rows = wordsOf(rb, 0, rowsN * 4);
    N = wordsOf(nb, 0, Lpad * 4);
  } else {
    rows = rowsFromCols(r.cols, W, rowsN); // q_i = v_i + u_i Delta
    const dW = wordsOf(dB, 0, Lpad >> 5);
    for (let i = 0; i < Lpad; i++) if ((dW[i >> 5] >>> (i & 31)) & 1) G.add(rows, 4 * i, Delta, 0); // now v_i + w_i Delta
    const te = G.makeTable(eps, 0);
    N = new Int32Array(Lpad * 4); // q_i / Delta = w_i + v_i * eps
    for (let i = 0; i < Lpad * 4; i += 4) G.mulTab(te, rows, i, N, i);
  }
  const coef = coefStream(S, chall2);
  const keys = [coef(), coef(), coef(), coef()];
  const prep = stmt.prepare(pub, coef, Z || null);
  const R = evalAll(stmt, N, prep, keys);
  // expected S(eps) = R(eps) / eps + M(eps), with M(eps) = sum_k q*_k eps^(k+1)
  const want = new Int32Array(4),
    q = new Int32Array(4);
  for (let k = d - 2; k >= 0; k--) {
    packRows(rows, Lpad + 128 * k, q, 0);
    G.add(want, 0, q, 0);
    G.mul(want, 0, eps, 0, want, 0);
  }
  G.mul(R, 0, Delta, 0, R, 0);
  G.add(want, 0, R, 0);
  return G.eq(lagrangeAt(wordsOf(SB, 0, d * 4), d, eps), 0, want, 0);
}

/** Whether `proof` shows the statement for `pub`, bound to `msg`. Never throws. (opts.noKernel: check it in JavaScript alone.) */
function verify(stmt, pub, proof, msg, opts) {
  try {
    return verifyInner(stmt, pub, proof, msg, opts);
  } catch (_) {
    return false;
  }
}

module.exports = {
  prove,
  verify,
  shape,
  Batch,
  TAU,
  NLEAF,
  SCHEMES,
  _internals: {
    commit,
    reconstruct,
    commitK,
    reconstructK,
    rowsFromCols,
    transpose32,
    uhash,
    open,
    PDECOM,
    deltaOf,
    openAt,
  },
};
