// @ts-check
'use strict';
/**
 * Incremental state tree (genesis.params.stateTree = 2).
 *
 * The state is split into buckets by the first bits of SHA3-256(key): 65,536 of them (16
 * bits) unless the genesis says otherwise (params.stateTreeBits, 16 to 24). Each bucket is
 * a small Merkle tree of its leaves (sorted by key); the bucket roots are the leaves of a
 * fixed, full tree, one level per bit, whose top is the state root.
 *
 * A block only changes a few thousand keys, so only those buckets and their paths are
 * rehashed: the cost of a new state root depends on the size of the block, not on how
 * many accounts exist. The legacy tree rehashed every account.
 *
 * Why the number of buckets is a setting: a key that comes or goes moves its neighbours,
 * so its bucket's tree is made anew, and proving that a key is absent means sending its
 * whole bucket. Both grow with the leaves per bucket: with 65,536 buckets that is 30 at a
 * million accounts and 300 at ten million (where a block of 25,000 payments to new accounts
 * costs seconds, and anybody can send one). More buckets push that point out, sixteen times
 * for every four bits, at the price of a larger fixed tree above them (64 MB of memory for
 * a million buckets once most are in use) and more hashing per block while the network is
 * small. The number is part of how the root is worked out, so a network keeps the one its
 * genesis gives it; light wallets read it there too, never from a proof (see verifyAbsence).
 *
 * Proofs keep the same shape as before: a list of [side, siblingHash] steps from the
 * leaf (inside its bucket) up to the state root, checked by merkle.verify unchanged.
 *
 * How it is kept (none of this shows in a root or a proof):
 *   - Hashes are kept as bytes, 32 each, in one-byte texts: a JavaScript string whose
 *     characters are the bytes. Such a text is made and thrown away as cheaply as any small
 *     object (a buffer of its own outside the heap costs two microseconds to make, as much
 *     as three hashes), it cannot be changed once made, and it takes the bytes it holds
 *     plus a 16-byte head. (Until 1.0.0 every hash was a 64-character hex text of its own:
 *     about 350 bytes of memory per leaf all told, now about 150.)
 *   - A bucket is its sorted keys and one such text with all levels of its tree, leaves
 *     first. A leaf that changes value costs the hashes on its way up the bucket and no
 *     more, and a proof reads its steps off without hashing anything.
 *   - The tree above the buckets is cut into blocks of four levels: sixteen neighbouring
 *     nodes and everything above them up to (not including) their common ancestor, which
 *     is one of the sixteen of a block in the next tier. A change rewrites one block per
 *     tier on its way to the root.
 *   - Buckets and blocks are held 256 to a page. A new tree copies only the lists of pages
 *     and, before it writes, the page it writes to, so the tree it was made from stays as it
 *     was: proofs may still be served from it, and a block that is not committed leaves
 *     nothing behind.
 *   - An empty block takes no memory.
 */
const C = require('./crypto');
const M = require('./merkle');

const DEFAULT_BITS = 16;
const MIN_BITS = 16;
const MAX_BITS = 24;
const H = 32; // bytes in a hash
const TIER = 4; // levels of the upper tree in one block
const PAGE_BITS = 8;
const PAGE = 1 << PAGE_BITS; // buckets, or blocks, to a page
const PAGE_MASK = PAGE - 1;

// the hash of an empty subtree at each level, as hex and as bytes (computed once crypto is ready)
let EMPTY_HEX = null;
let EMPTY_BUF = null;
function empties() {
  if (!EMPTY_HEX) {
    const hex = [M.EMPTY];
    for (let i = 1; i <= MAX_BITS; i++) hex[i] = M.nodeHash(hex[i - 1], hex[i - 1]);
    EMPTY_BUF = hex.map((x) => Buffer.from(x, 'hex'));
    EMPTY_HEX = hex;
  }
  return EMPTY_HEX;
}
const emptyAt = (d) => empties()[d];

/** The bucket a key falls in: the first `bits` bits of SHA3-256(key) (read off the hash's hex form: no buffer per key). */
const bucketOf = (key, bits = DEFAULT_BITS) => parseInt(C.hashHex(key).substring(0, 6), 16) >>> (24 - bits);

/** Where `key` is, or would go, in a sorted list. */
function sortedIndex(arr, key) {
  let lo = 0,
    hi = arr.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (arr[mid] < key) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}
/** Where `key` is in a sorted list, or -1. */
function indexIn(arr, key) {
  const i = sortedIndex(arr, key);
  return i < arr.length && arr[i] === key ? i : -1;
}

/**
 * How the tree of a bucket with n leaves lies in its text: level 0 (the n leaf hashes)
 * first, then each level above it, half as long (rounded up), down to the one root.
 * at[k]: the first node of level k; size[k]: its length; total: nodes in all; root: the last.
 */
const LAYOUTS = [];
function layoutOf(n) {
  let L = n < 4096 ? LAYOUTS[n] : undefined;
  if (!L) {
    const at = [0];
    const size = [n];
    let total = n;
    for (let s = n; s > 1; ) {
      s = (s + 1) >> 1;
      at.push(total);
      size.push(s);
      total += s;
    }
    L = { at, size, total, root: at[at.length - 1] };
    if (n < 4096) LAYOUTS[n] = L;
  }
  return L;
}

/**
 * A block of the upper tree with g levels (four, or fewer at the very top): 2^g nodes of
 * its lowest level, then 2^(g-1), ... down to 2. FIRST[g][k]: the first node of its level k.
 */
const FIRST = [];
for (let g = 0; g <= TIER; g++) {
  FIRST[g] = [];
  for (let k = 0; k < g; k++) FIRST[g][k] = (1 << (g + 1)) - (1 << (g - k + 1));
}
const blockBytes = (g) => ((1 << (g + 1)) - 2) * H;
/** The block of g levels starting at level `base` in which every subtree is empty. */
const EMPTY_BLOCKS = new Map();
function emptyBlock(base, g) {
  const id = base * 8 + g;
  let s = EMPTY_BLOCKS.get(id);
  if (s === undefined) {
    empties();
    const b = Buffer.alloc(blockBytes(g));
    for (let k = 0; k < g; k++)
      for (let i = 0; i < 1 << (g - k); i++) EMPTY_BUF[base + k].copy(b, (FIRST[g][k] + i) * H);
    s = b.toString('latin1');
    EMPTY_BLOCKS.set(id, s);
  }
  return s;
}

// Work is done in buffers that are reused (trees are built one at a time): a bucket or a
// block is written into one, changed there, and read out as a new text.
let WORK = Buffer.alloc(1 << 16); // the bucket being made
let PREV = Buffer.alloc(1 << 16); // the bucket it is made from
const BLOCK = Buffer.alloc(blockBytes(TIER));
let ROOTS_A = Buffer.alloc(1 << 16); // the hashes that changed at one tier, in the order of their places...
let ROOTS_B = Buffer.alloc(1 << 16); // ...and what they give at the tier above
const room = (buf, n) => (buf.length >= n ? buf : Buffer.alloc(Math.max(n, 2 * buf.length)));
const HEX = Buffer.alloc(H);
const TMP = Buffer.alloc(H);
/** The hash at byte `o` of a text of hashes, as hex. */
function hexAt(text, o) {
  HEX.write(text.substring(o, o + H), 0, 'latin1');
  return HEX.toString('hex');
}
/** Write a leaf hash (64 hex characters, as the state hands them over) as bytes. */
function writeHex(buf, hex, off) {
  if (typeof hex !== 'string' || hex.length !== 2 * H || buf.write(hex, off, 'hex') !== H)
    throw new Error('a leaf hash is 64 hex characters');
}
// A node's hash is SHA3-256(0x01 | left | right), as merkle.nodeHash has it: the two children,
// which lie side by side, are copied into one reused buffer and the result written where it belongs.
const SCR = Buffer.alloc(1 + 2 * H);
SCR[0] = 1;
function hashPair(src, so, dst, doff) {
  src.copy(SCR, 1, so, so + 2 * H);
  C.hashInto(SCR, dst, doff);
}

/** Level k+1 of the bucket tree in `buf` from its level k: every node of it. */
function fillLevel(buf, L, k) {
  const src = L.at[k] * H;
  const dst = L.at[k + 1] * H;
  const sz = L.size[k];
  for (let j = 0; 2 * j < sz; j++) {
    const a = src + 2 * j * H;
    if (2 * j + 1 < sz) hashPair(buf, a, buf, dst + j * H);
    else buf.copy(buf, dst + j * H, a, a + H); // an odd node at the end of a level is carried up unchanged (merkle.js)
  }
}
/** The same for the parents of the places in `dirty` (sorted) only; returns those parents' places. */
function bubble(buf, L, k, dirty) {
  const src = L.at[k] * H;
  const dst = L.at[k + 1] * H;
  const sz = L.size[k];
  const up = [];
  let last = -1;
  for (const i of dirty) {
    const j = i >> 1;
    if (j === last) continue; // (sorted: the two children of a node come one after the other)
    last = j;
    const a = src + 2 * j * H;
    if (2 * j + 1 < sz) hashPair(buf, a, buf, dst + j * H);
    else buf.copy(buf, dst + j * H, a, a + H);
    up.push(j);
  }
  return up;
}

// what updateBucket leaves for its caller (one bucket at a time: no object per bucket)
let outKeys;
let outTree;
/**
 * One bucket after a list of changes. keys: its sorted keys, tree: its text of hashes (both
 * undefined for an empty bucket). list: flat pairs [key, leaf hash (hex) or null (remove),
 * ...], each key once. Returns false if the bucket stays as it is. Otherwise true, with the
 * bucket's new keys and text in outKeys and outTree (undefined: empty now) and its new
 * root written into `out` at `off`.
 */
function updateBucket(keys, tree, list, out, off) {
  if (keys) {
    // The usual case: new values for keys that are there. Their places stay, so only the
    // hashes above each change are worked out again. (A key that is not there cannot be
    // removed: nothing to do. The state asks for that every block, for each of the few
    // leaves that exist once for the whole network and mostly don't.)
    const at = [];
    let inPlace = true;
    for (let k = 0; k < list.length && inPlace; k += 2) {
      const i = indexIn(keys, list[k]);
      if (list[k + 1] === null) inPlace = i < 0;
      else if (i < 0) inPlace = false;
      else at.push(i, list[k + 1]);
    }
    if (inPlace) {
      if (!at.length) return false;
      const L = layoutOf(keys.length);
      WORK = room(WORK, L.total * H);
      WORK.write(tree, 0, 'latin1');
      let dirty = [];
      for (let k = 0; k < at.length; k += 2) {
        writeHex(TMP, at[k + 1], 0);
        const o = at[k] * H;
        if (TMP.compare(WORK, o, o + H) === 0) continue; // set to what it was
        TMP.copy(WORK, o);
        dirty.push(at[k]);
      }
      if (!dirty.length) return false;
      if (dirty.length > 1) dirty.sort((a, b) => a - b);
      for (let k = 0; k + 1 < L.at.length; k++) dirty = bubble(WORK, L, k, dirty);
      WORK.copy(out, off, L.root * H, L.root * H + H);
      outKeys = keys;
      outTree = WORK.toString('latin1', 0, L.total * H);
      return true;
    }
  }
  // Keys come or go: every leaf after them moves one place, so the bucket's tree is made anew.
  const next = keys ? keys.slice() : [];
  const src = keys ? keys.map((_, i) => i) : []; // each leaf's hash: its place in the bucket as it was, or the new hash
  let changed = false;
  for (let k = 0; k < list.length; k += 2) {
    const key = list[k];
    const h = list[k + 1];
    const i = sortedIndex(next, key);
    const had = i < next.length && next[i] === key;
    if (h === null) {
      if (!had) continue;
      next.splice(i, 1);
      src.splice(i, 1);
    } else if (had) src[i] = h;
    else {
      next.splice(i, 0, key);
      src.splice(i, 0, h);
    }
    changed = true;
  }
  if (!changed) return false;
  if (!next.length) {
    EMPTY_BUF[0].copy(out, off);
    outKeys = undefined;
    outTree = undefined;
    return true;
  }
  const L = layoutOf(next.length);
  WORK = room(WORK, L.total * H);
  if (tree) {
    PREV = room(PREV, tree.length);
    PREV.write(tree, 0, 'latin1');
  }
  for (let i = 0; i < next.length; i++) {
    const a = src[i];
    if (typeof a === 'number') PREV.copy(WORK, i * H, a * H, a * H + H);
    else writeHex(WORK, a, i * H);
  }
  for (let k = 0; k + 1 < L.at.length; k++) fillLevel(WORK, L, k);
  WORK.copy(out, off, L.root * H, L.root * H + H);
  // (a copy of exactly its length: a list that grew by insertion keeps room for seventeen
  // keys, which for a million buckets of two keys each is more memory than their hashes)
  outKeys = next.slice();
  outTree = WORK.toString('latin1', 0, L.total * H);
  return true;
}

class Tree {
  /** A new tree: empty, with 2^bits buckets, or holding what `from` holds (which stays as it is). */
  constructor(from, bits = DEFAULT_BITS) {
    if (from) {
      this.bits = from.bits;
      this.levels = from.levels; // (how many levels a block has at each tier: the same for every tree of these bits)
      this.keys = from.keys.slice();
      this.trees = from.trees.slice();
      this.tiers = from.tiers.map((a) => a.slice());
      this._root = from._root;
    } else {
      if (!Number.isInteger(bits) || bits < MIN_BITS || bits > MAX_BITS)
        throw new Error(`a state tree has 2^${MIN_BITS} to 2^${MAX_BITS} buckets`);
      this.bits = bits;
      this.levels = [];
      for (let d = 0; d < bits; d += TIER) this.levels.push(Math.min(TIER, bits - d));
      // per page of 256 buckets: their keys (sorted lists) and their trees (texts); a hole: all empty
      this.keys = new Array(1 << (bits - PAGE_BITS));
      this.trees = new Array(1 << (bits - PAGE_BITS));
      // tiers[t]: pages of 256 blocks of tier t; a hole in a page, or a missing page: empty subtrees
      this.tiers = this.levels.map((g, t) => new Array(Math.max(1, (1 << (bits - TIER * t - g)) >> PAGE_BITS)));
      this._root = undefined; // hex; undefined: nothing in the tree
    }
  }
  get root() {
    return this._root === undefined ? emptyAt(this.bits) : this._root;
  }
  /** The block of tier t with number bi, as a text of hashes. */
  _block(t, bi) {
    const page = this.tiers[t][bi >> PAGE_BITS];
    const s = page ? page[bi & PAGE_MASK] : undefined;
    return s === undefined ? emptyBlock(TIER * t, this.levels[t]) : s;
  }
  /** The hash of node i at level d (level 0: the bucket roots; level `bits`: the root), as hex. */
  node(d, i) {
    if (d >= this.bits) return this.root;
    const t = Math.floor(d / TIER);
    const g = this.levels[t];
    const k = d - TIER * t;
    return hexAt(this._block(t, i >> (g - k)), (FIRST[g][k] + (i & ((1 << (g - k)) - 1))) * H);
  }

  /** changes: Map key -> leafHash, or null to remove. */
  apply(changes) {
    const bits = this.bits;
    empties();
    const by = new Map(); // bucket -> flat pairs [key, hash or null, ...]
    for (const [key, h] of changes) {
      const b = bucketOf(key, bits);
      const l = by.get(b);
      if (l) l.push(key, h);
      else by.set(b, [key, h]);
    }
    // In the order of the buckets: pages are met one after the other, so each is copied once,
    // when it is first written, and the buckets under one block of the tree come together.
    const idx = [...by.keys()];
    if (idx.length > 1) idx.sort((a, b) => a - b);
    let cur = (ROOTS_A = room(ROOTS_A, idx.length * H));
    let next = (ROOTS_B = room(ROOTS_B, idx.length * H));
    let n = 0;
    let at = -1;
    let kp = null;
    let tp = null;
    for (let x = 0; x < idx.length; x++) {
      const b = idx[x];
      const pi = b >> PAGE_BITS;
      const i = b & PAGE_MASK;
      const hadKeys = this.keys[pi];
      const keys = hadKeys ? hadKeys[i] : undefined;
      // nothing changed here (leaves set to what they were, missing ones removed): on to the next
      if (!updateBucket(keys, keys ? this.trees[pi][i] : undefined, by.get(b), cur, n * H)) continue;
      if (pi !== at) {
        kp = hadKeys ? hadKeys.slice() : new Array(PAGE);
        tp = hadKeys ? this.trees[pi].slice() : new Array(PAGE);
        this.keys[pi] = kp;
        this.trees[pi] = tp;
        at = pi;
      }
      kp[i] = outKeys;
      tp[i] = outTree;
      idx[n++] = b;
    }
    if (!n) return;
    // Up the tiers: idx[0..n) are the nodes that changed at a tier's lowest level, `cur` their hashes.
    for (let t = 0; t < this.levels.length; t++) {
      const g = this.levels[t];
      const mask = (1 << g) - 1;
      const size = blockBytes(g);
      const empty = emptyBlock(TIER * t, g);
      const pages = this.tiers[t];
      let m = 0;
      let pageAt = -1;
      let page = null;
      for (let x = 0; x < n; ) {
        const bi = idx[x] >> g;
        const pi = bi >> PAGE_BITS;
        const had = pages[pi];
        const old = had ? had[bi & PAGE_MASK] : undefined;
        BLOCK.write(old === undefined ? empty : old, 0, 'latin1');
        let dirty = [];
        for (; x < n && idx[x] >> g === bi; x++) {
          const pos = idx[x] & mask;
          cur.copy(BLOCK, pos * H, x * H, x * H + H);
          dirty.push(pos);
        }
        for (let k = 0; k + 1 < g; k++) {
          const src = FIRST[g][k] * H;
          const dst = FIRST[g][k + 1] * H;
          const up = [];
          let last = -1;
          for (const p of dirty) {
            const j = p >> 1;
            if (j === last) continue;
            last = j;
            hashPair(BLOCK, src + 2 * j * H, BLOCK, dst + j * H);
            up.push(j);
          }
          dirty = up;
        }
        // the two nodes at the top of the block give the node above it: a place in the next tier, or the root
        hashPair(BLOCK, FIRST[g][g - 1] * H, next, m * H);
        const text = BLOCK.toString('latin1', 0, size);
        if (pi !== pageAt) {
          page = had ? had.slice() : new Array(PAGE);
          pages[pi] = page;
          pageAt = pi;
        }
        page[bi & PAGE_MASK] = text === empty ? undefined : text;
        idx[m++] = bi;
      }
      n = m;
      const swap = cur;
      cur = next;
      next = swap;
    }
    this._root = cur.toString('hex', 0, H);
  }

  /** The steps from bucket b's root up to the state root, added to `path`. */
  _upper(b, path) {
    let idx = b;
    for (let t = 0; t < this.levels.length; t++) {
      const g = this.levels[t];
      BLOCK.write(this._block(t, idx >> g), 0, 'latin1');
      let pos = idx & ((1 << g) - 1);
      for (let k = 0; k < g; k++) {
        const o = (FIRST[g][k] + (pos ^ 1)) * H;
        path.push([pos % 2 ? 'L' : 'R', BLOCK.toString('hex', o, o + H)]);
        pos >>= 1;
      }
      idx >>= g;
    }
    return path;
  }

  proof(key) {
    const b = bucketOf(key, this.bits);
    const page = this.keys[b >> PAGE_BITS];
    const keys = page ? page[b & PAGE_MASK] : undefined;
    const i = keys ? indexIn(keys, key) : -1;
    if (i < 0) return null;
    const L = layoutOf(keys.length);
    const path = [];
    if (L.total > 1) {
      WORK = room(WORK, L.total * H);
      WORK.write(this.trees[b >> PAGE_BITS][b & PAGE_MASK], 0, 'latin1');
      let idx = i;
      for (let k = 0; k + 1 < L.at.length; k++) {
        const sib = idx ^ 1;
        if (sib < L.size[k]) {
          const o = (L.at[k] + sib) * H;
          path.push([idx % 2 ? 'L' : 'R', WORK.toString('hex', o, o + H)]);
        }
        idx >>= 1;
      }
    }
    return this._upper(b, path);
  }

  /**
   * For proving a key is absent: the keys of its bucket (sorted) and the path from the
   * bucket's root to the state root. Whoever has the bucket's [key, value] pairs can
   * recompute its root and see the key isn't among them.
   */
  bucketProof(key) {
    const b = bucketOf(key, this.bits);
    const page = this.keys[b >> PAGE_BITS];
    const keys = page ? page[b & PAGE_MASK] : undefined;
    return { bucket: b, keys: keys ? keys.slice() : [], path: this._upper(b, []) };
  }
}

/**
 * Check an absence proof: `entries` must be every [key, value] of the bucket the key falls
 * in (sorted, each really in that bucket), their Merkle root plus `path` must give
 * `stateRoot`, and the key must not be among them. True only if all of that holds.
 *
 * bits: the network's number of bucket bits, from its genesis. Never taken from the proof:
 * a path one step longer, starting from one half of a two-leaf bucket, hashes up to the same
 * root, and would "prove" the leaf in the other half absent whenever the hashes' next bit
 * happens to fit.
 */
function verifyAbsence(stateRoot, key, entries, path, canonical, bits = DEFAULT_BITS) {
  if (!Number.isInteger(bits) || bits < MIN_BITS || bits > MAX_BITS) return false;
  if (typeof key !== 'string' || !Array.isArray(entries) || !Array.isArray(path) || path.length !== bits) return false;
  if (entries.length > 100_000) return false;
  const b = bucketOf(key, bits);
  let prev = null;
  const hashes = [];
  for (const e of entries) {
    if (!Array.isArray(e) || e.length !== 2 || typeof e[0] !== 'string' || e[1] === undefined || e[1] === null)
      return false;
    if (prev !== null && !(prev < e[0])) return false; // strictly sorted, so no key twice
    if (e[0] === key || bucketOf(e[0], bits) !== b) return false;
    prev = e[0];
    hashes.push(M.leafHash(canonical(e)));
  }
  // the path's sides must be the ones bucket b's position gives, or it would prove another bucket
  let idx = b;
  for (const step of path) {
    if (!Array.isArray(step) || step[0] !== (idx % 2 ? 'L' : 'R')) return false;
    idx >>= 1;
  }
  return M.verify(hashes.length ? M.root(hashes) : M.EMPTY, path, stateRoot);
}

module.exports = { Tree, bucketOf, emptyAt, verifyAbsence, DEFAULT_BITS, MIN_BITS, MAX_BITS };
