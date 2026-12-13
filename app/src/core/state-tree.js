// @ts-check
'use strict';
/**
 * Incremental state tree (genesis.params.stateTree = 2).
 *
 * The state is split into 65,536 buckets by the first 16 bits of SHA3-256(key).
 * Each bucket is a small Merkle tree of its leaves (sorted by key); the bucket roots
 * are the leaves of a fixed, full 16-level tree whose top is the state root.
 *
 * A block only changes a few thousand keys, so only those buckets and their 16-step
 * paths are rehashed: the cost of a new state root depends on the size of the
 * block, not on how many accounts exist. The legacy tree rehashed every account.
 *
 * Proofs keep the same shape as before: a list of [side, siblingHash] steps from the
 * leaf (inside its bucket) up to the state root, checked by merkle.verify unchanged.
 */
const C = require('./crypto');
const M = require('./merkle');
const { LayerMap } = require('./layer-map');

const MAX_LAYERS = 8; // a new tree is a layer over the last; every 8th is flattened

const BITS = 16;
let EMPTY_AT = null; // hash of an empty subtree at each level (computed once crypto is ready)
function emptyAt(d) {
  if (!EMPTY_AT) {
    EMPTY_AT = [M.EMPTY];
    for (let i = 1; i <= BITS; i++) EMPTY_AT[i] = M.nodeHash(EMPTY_AT[i - 1], EMPTY_AT[i - 1]);
  }
  return EMPTY_AT[d];
}

const bucketOf = (key) => {
  const h = C.hash(key);
  return (h[0] << 8) | h[1];
};
const nodeKey = (d, i) => d * 65536 + i;

class Tree {
  /**
   * Copy-on-write: a new tree is a layer over `from` (core/layer-map.js), so making one
   * costs nothing up front; every MAX_LAYERS-th is flattened into a plain copy to keep
   * lookups short. Older trees stay valid either way (proofs may still be served from them).
   */
  constructor(from) {
    const layer = (m) => (m.depth >= MAX_LAYERS ? new LayerMap(null, null, false, m.entries()) : m.fork());
    this.buckets = from ? layer(from.buckets) : new LayerMap(); // bucket -> {keys: sorted [], hashes: Map key->leafHash}
    this.nodes = from ? layer(from.nodes) : new LayerMap(); // level*65536+index -> hash (missing = empty)
  }
  node(d, i) {
    const h = this.nodes.get(nodeKey(d, i));
    return h === undefined ? emptyAt(d) : h;
  }
  get root() {
    return this.node(BITS, 0);
  }

  /** changes: Map key -> leafHash, or null to remove. */
  apply(changes) {
    const touched = new Map(); // bucket -> new bucket object
    for (const [key, h] of changes) {
      const b = bucketOf(key);
      let nb = touched.get(b);
      if (!nb) {
        const old = this.buckets.get(b);
        nb = old ? { keys: old.keys.slice(), hashes: new Map(old.hashes) } : { keys: [], hashes: new Map() };
        touched.set(b, nb);
      }
      const had = nb.hashes.has(key);
      if (h === null) {
        if (had) {
          nb.hashes.delete(key);
          nb.keys.splice(sortedIndex(nb.keys, key), 1);
        }
      } else {
        if (!had) nb.keys.splice(sortedIndex(nb.keys, key), 0, key);
        nb.hashes.set(key, h);
      }
    }
    let dirty = new Set();
    for (const [b, nb] of touched) {
      if (nb.keys.length) this.buckets.set(b, nb);
      else this.buckets.delete(b);
      const r = nb.keys.length ? M.root(nb.keys.map((k) => nb.hashes.get(k))) : M.EMPTY;
      if (r === M.EMPTY) this.nodes.delete(nodeKey(0, b));
      else this.nodes.set(nodeKey(0, b), r);
      dirty.add(b);
    }
    for (let d = 1; d <= BITS; d++) {
      const up = new Set();
      for (const i of dirty) up.add(i >> 1);
      for (const i of up) {
        const h = M.nodeHash(this.node(d - 1, 2 * i), this.node(d - 1, 2 * i + 1));
        if (h === emptyAt(d)) this.nodes.delete(nodeKey(d, i));
        else this.nodes.set(nodeKey(d, i), h);
      }
      dirty = up;
    }
  }

  proof(key) {
    const b = bucketOf(key);
    const bk = this.buckets.get(b);
    if (!bk || !bk.hashes.has(key)) return null;
    const i = sortedIndex(bk.keys, key);
    const path = M.proofAt(M.levels(bk.keys.map((k) => bk.hashes.get(k))), i);
    let idx = b;
    for (let d = 0; d < BITS; d++) {
      path.push([idx % 2 ? 'L' : 'R', this.node(d, idx ^ 1)]);
      idx >>= 1;
    }
    return path;
  }

  /**
   * For proving a key is absent: the keys of its bucket (sorted) and the 16-step path from
   * the bucket's root to the state root. Whoever has the bucket's [key, value] pairs can
   * recompute its root and see the key isn't among them.
   */
  bucketProof(key) {
    const b = bucketOf(key);
    const bk = this.buckets.get(b);
    const path = [];
    let idx = b;
    for (let d = 0; d < BITS; d++) {
      path.push([idx % 2 ? 'L' : 'R', this.node(d, idx ^ 1)]);
      idx >>= 1;
    }
    return { bucket: b, keys: bk ? bk.keys.slice() : [], path };
  }
}

/**
 * Check an absence proof: `entries` must be every [key, value] of the bucket the key falls
 * in (sorted, each really in that bucket), their Merkle root plus `path` must give
 * `stateRoot`, and the key must not be among them. True only if all of that holds.
 */
function verifyAbsence(stateRoot, key, entries, path, canonical) {
  if (typeof key !== 'string' || !Array.isArray(entries) || !Array.isArray(path) || path.length !== BITS) return false;
  if (entries.length > 100_000) return false;
  const b = bucketOf(key);
  let prev = null;
  const hashes = [];
  for (const e of entries) {
    if (!Array.isArray(e) || e.length !== 2 || typeof e[0] !== 'string' || e[1] === undefined || e[1] === null)
      return false;
    if (prev !== null && !(prev < e[0])) return false; // strictly sorted, so no key twice
    if (e[0] === key || bucketOf(e[0]) !== b) return false;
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

module.exports = { Tree, bucketOf, emptyAt, verifyAbsence };
