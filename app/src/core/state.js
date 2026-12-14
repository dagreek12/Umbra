'use strict';
/**
 * The ledger's state: balances, stakes, validators, webhosts, shared accounts, the pay
 * ledger, private-payment notes, the proposer rotation and upgrade bookkeeping, with its
 * Merkle tree (roots, proofs, absence proofs).
 * core/chain.js holds the rules that change it.
 */
const C = require('./crypto');
const M = require('./merkle');
const { Tree, verifyAbsence: verifyAbsenceIn } = require('./state-tree');
const { LayerMap } = require('./layer-map');
const U = require('./upgrades');
const R = require('./rotation');
const { canonical } = require('./canonical');
const { PARAMS } = require('./params');

/* ------------------------------------------------------------------ state */
const ACCOUNT_MAPS = ['balances', 'stakes', 'nonces', 'pubkeys', 'proposed', 'missed', 'jailed'];
// shared: core/shared.js; notes, nullifiers and chunks (records of private payments): core/shielded.js
const KEYED_MAPS = {
  webhosts: 'w:',
  sites: 's:',
  locks: 'l:',
  shared: 'm:',
  notes: 'c:',
  nullifiers: 'n:',
  chunks: 'r:',
};
const STATE_MAPS = [...ACCOUNT_MAPS, ...Object.keys(KEYED_MAPS)];
const SUM_MAPS = new Set(['balances', 'stakes']); // running totals for the supply check
const leafPrefix = (k) => KEYED_MAPS[k] || 'a:';
const SINGLE_LEAVES = ['x:unbonding', 'x:slashed', 'x:service', 'x:shielded', 'x:rotation'];
const NO_NOTES = Object.freeze({ count: 0, sealed: 0, pool: 0 });

/**
 * The ledger state. Its maps are copy-on-write layers (core/layer-map.js): a block runs on
 * a fork of the committed state (O(1) to make), and committing it merges the fork's
 * changes back (O(changes)). Values in the maps are never changed in place, only
 * replaced, so a fork and its base can share them.
 */
class State {
  constructor(empty = true) {
    if (empty) for (const k of STATE_MAPS) this[k] = new LayerMap(null, null, SUM_MAPS.has(k));
    // balances, stakes, nonces: address -> amount / count
    // pubkeys: address -> ML-DSA public key hex     proposed: address -> blocks proposed
    // missed: address -> blocks missed this liveness window     jailed: address -> unjail height
    // webhosts: address -> {endpoint, kemPub, since, wg?}     sites: url -> {addedBy, height}
    // locks: address -> {amount, endHeight}: linear vesting set at genesis
    // notes: position -> note commitment (hex), in the order they were made
    // nullifiers: nullifier (hex) -> 1 for every note that has been spent
    // chunks: number -> running hash over the records of 4,096 private payments (for light wallets)
    this.unbonding = []; // {address, amount, release}
    this.slashed = new Set(); // "validator:height:round:type" already punished
    this.service = {}; // epoch -> {pool, clients: {addr: [hosts]}, sids: {sid: 1}}
    this.upgrades = { active: {}, pending: {}, counts: {}, foreign: {} }; // see core/upgrades.js
    // private payments (core/shielded.js): notes made so far, how many of them existed before
    // the block being run (only those can be spent in it), and the coins the notes hold.
    // Never changed in place: a change replaces the object, so copies can share it.
    this.zk = NO_NOTES;
    // whose turn it is to propose (core/rotation.js); null while the network draws proposers
    // the older way. Replaced after every block, never changed in place.
    this.rot = null;
    // what this node has already worked out about private payments (checked proofs, rings
    // built from the notes): shared by every copy of this state, and no part of the state itself
    this._zkc = { ok: new Map(), bad: new Map(), rings: new Map(), full: new Map() };
    this.height = -1;
    this.lastHash = '0'.repeat(64);
    this.treeV2 = false; // genesis.params.stateTree === 2: incremental bucketed tree
    this._t = null; // incremental tree, correct except for keys in _dirty
    this._dirty = new Set();
    if (empty) this._track(); // otherwise the caller sets the maps, then tracks them
  }

  /** Record which leaves change, so the incremental tree only rehashes those. */
  _track() {
    const dirty = this._dirty;
    for (const k of STATE_MAPS) {
      const p = leafPrefix(k);
      this[k].onWrite = (key) => dirty.add(p + key);
    }
  }

  /**
   * A copy to run a block on: O(1) for the maps (layers), small copies of the rest.
   * track: false for copies whose state root is never needed (the mempool's pending view):
   * they skip recording which leaves changed.
   */
  clone({ track = true } = {}) {
    const s = new State(false);
    for (const k of STATE_MAPS) s[k] = this[k].fork();
    s.unbonding = this.unbonding.map((u) => ({ ...u }));
    s.slashed = new Set(this.slashed);
    // the pay ledger: each epoch's object is new, its (possibly large) client and receipt
    // lists are shared until this copy changes them (serviceEpochForWrite)
    s.service = {};
    for (const ep of Object.keys(this.service)) {
      const L = this.service[ep];
      s.service[ep] = { pool: L.pool, clients: L.clients, sids: L.sids };
    }
    s._svcOwn = new Set();
    s.upgrades = U.copy(this.upgrades);
    s.zk = this.zk;
    s.rot = this.rot;
    s._zkc = this._zkc;
    s.height = this.height;
    s.lastHash = this.lastHash;
    s.treeV2 = this.treeV2;
    s._t = this._t; // trees are never changed in place, so sharing is safe
    s._dirty = new Set(this._dirty);
    if (track) s._track();
    else for (const k of STATE_MAPS) s[k].onWrite = null;
    return s;
  }

  /**
   * Make this copy (a clone of the committed state) the committed state: its changes are
   * merged into the shared maps. The state it was cloned from, and any other clone of it,
   * are out of date afterwards; the chain discards them.
   */
  commitFork() {
    for (const k of STATE_MAPS) if (this[k].base) this[k] = this[k].mergeIntoBase();
    this._track();
  }

  toJSON() {
    const o = {};
    for (const k of STATE_MAPS) o[k] = [...this[k]];
    return {
      ...o,
      unbonding: this.unbonding,
      slashed: [...this.slashed],
      service: this.service,
      upgrades: this.upgrades,
      zk: this.zk.count || this.zk.pool ? { count: this.zk.count, pool: this.zk.pool } : undefined,
      rot: this.rot || undefined,
      height: this.height,
      lastHash: this.lastHash,
    };
  }

  static fromJSON(o, treeV2 = false) {
    const s = new State(false);
    for (const k of STATE_MAPS) s[k] = new LayerMap(null, null, SUM_MAPS.has(k), o[k] || []);
    s.unbonding = o.unbonding || [];
    s.slashed = new Set(o.slashed || []);
    s.service = o.service || {};
    s.upgrades = o.upgrades ? U.copy(o.upgrades) : null; // null: saved by 0.5.0 or older, rebuilt by Chain
    // a state is saved between blocks, when every note it holds may be spent
    if (o.zk) s.zk = { count: o.zk.count, sealed: o.zk.count, pool: o.zk.pool };
    if (o.rot !== undefined && o.rot !== null) {
      if (!R.wellFormed(o.rot)) throw new Error('bad proposer rotation in saved state');
      s.rot = o.rot;
    }
    s.height = o.height;
    s.lastHash = o.lastHash;
    s.treeV2 = treeV2;
    s._track();
    return s;
  }

  bal(a) {
    return this.balances.get(a) || 0;
  }
  /** Amount still locked by vesting at `height` (linear from genesis to endHeight). */
  locked(a, height) {
    const l = this.locks.get(a);
    if (!l || height >= l.endHeight) return 0;
    return Math.ceil((l.amount * (l.endHeight - height)) / l.endHeight);
  }
  stake(a) {
    return this.stakes.get(a) || 0;
  }
  nonce(a) {
    return this.nonces.get(a) || 0;
  }
  add(a, n) {
    this.balances.set(a, this.bal(a) + n);
  }

  /** Value of one state leaf ("a:umb1...", "w:...", "x:service"...), undefined if absent. */
  leafValue(key) {
    const p = key.slice(0, 2);
    const a = key.slice(2);
    if (p === 'a:') {
      const v = {
        b: this.bal(a) || undefined,
        s: this.stake(a) || undefined,
        n: this.nonce(a) || undefined,
        k: this.pubkeys.get(a),
        p: this.proposed.get(a) || undefined,
        m: this.missed.get(a) || undefined,
        j: this.jailed.get(a),
      };
      return Object.values(v).some((x) => x !== undefined) ? v : undefined;
    }
    if (p === 'w:') return this.webhosts.get(a);
    if (p === 's:') return this.sites.get(a);
    if (p === 'l:') return this.locks.get(a);
    if (p === 'm:') return this.shared.get(a);
    if (p === 'c:') return this.notes.get(a);
    if (p === 'n:') return this.nullifiers.get(a);
    if (p === 'r:') return this.chunks.get(a);
    if (key === 'x:unbonding') return this.unbonding.length ? this.unbonding : undefined;
    if (key === 'x:slashed') return this.slashed.size ? [...this.slashed].sort() : undefined;
    if (key === 'x:service') return Object.keys(this.service).length ? this.service : undefined;
    if (key === 'x:upgrades') return U.leafOf(this.upgrades);
    if (key === 'x:shielded')
      return this.zk.count || this.zk.pool ? { count: this.zk.count, pool: this.zk.pool } : undefined;
    if (key === 'x:rotation') return this.rot || undefined;
    return undefined;
  }

  /** Sorted [key, value] leaves of the state Merkle tree. */
  leaves() {
    const accts = new Set([
      ...this.balances.keys(),
      ...this.stakes.keys(),
      ...this.nonces.keys(),
      ...this.pubkeys.keys(),
      ...this.proposed.keys(),
      ...this.missed.keys(),
      ...this.jailed.keys(),
    ]);
    const out = [];
    for (const a of accts) {
      const v = this.leafValue('a:' + a);
      if (v) out.push(['a:' + a, v]);
    }
    for (const [a, w] of this.webhosts) out.push(['w:' + a, w]);
    for (const [u, m] of this.sites) out.push(['s:' + u, m]);
    if (this.unbonding.length) out.push(['x:unbonding', this.unbonding]);
    if (this.slashed.size) out.push(['x:slashed', [...this.slashed].sort()]);
    for (const [a, l] of this.locks) out.push(['l:' + a, l]);
    for (const [a, r] of this.shared) out.push(['m:' + a, r]);
    for (const [i, cm] of this.notes) out.push(['c:' + i, cm]);
    for (const [nf, v] of this.nullifiers) out.push(['n:' + nf, v]);
    for (const [n, acc] of this.chunks) out.push(['r:' + n, acc]);
    const zk = this.leafValue('x:shielded');
    if (zk) out.push(['x:shielded', zk]);
    if (this.rot) out.push(['x:rotation', this.rot]);
    if (Object.keys(this.service).length) out.push(['x:service', this.service]);
    const up = U.leafOf(this.upgrades);
    if (up) out.push(['x:upgrades', up]);
    return out.sort((x, y) => (x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : 0));
  }

  /* ----- incremental tree (stateTree 2) ----- */
  _syncTree() {
    const changes = new Map();
    const leafHash = (k) => {
      const v = this.leafValue(k);
      return v === undefined ? null : M.leafHash(canonical([k, v]));
    };
    if (!this._t) {
      for (const [k, v] of this.leaves()) changes.set(k, M.leafHash(canonical([k, v])));
    } else {
      for (const k of this._dirty) changes.set(k, leafHash(k));
      for (const k of SINGLE_LEAVES) changes.set(k, leafHash(k)); // arrays/objects changed in place
    }
    const t = new Tree(this._t);
    t.apply(changes);
    this._t = t;
    this._dirty.clear();
    return t;
  }

  /* ----- full rebuild (legacy chains) ----- */
  /** Build the whole tree once; kept with this state so proofs don't rebuild it. */
  _buildTree() {
    const leaves = this.leaves();
    const lv = leaves.length ? M.levels(leaves.map((l) => M.leafHash(canonical(l)))) : [[]];
    const index = new Map();
    leaves.forEach((l, i) => index.set(l[0], i));
    this._tree = {
      at: this.height + ':' + this.lastHash,
      leaves,
      lv,
      index,
      root: leaves.length ? lv[lv.length - 1][0] : M.EMPTY,
    };
    return this._tree;
  }
  root() {
    return this.treeV2 ? this._syncTree().root : this._buildTree().root;
  }

  /** Merkle proofs for keys such as "a:umb1..." or "w:umb1..." (null where absent). */
  proofs(keys) {
    if (this.treeV2) {
      const t = this._dirty.size || !this._t ? this._syncTree() : this._t;
      return keys.map((key) => {
        const p = t.proof(key);
        return p ? { key, value: this.leafValue(key), proof: p } : null;
      });
    }
    const t = this._tree && this._tree.at === this.height + ':' + this.lastHash ? this._tree : this._buildTree();
    return keys.map((key) => {
      const i = t.index.get(key);
      return i === undefined ? null : { key, value: t.leaves[i][1], proof: M.proofAt(t.lv, i) };
    });
  }
  proof(key) {
    return this.proofs([key])[0];
  }

  /**
   * Proof that `key` has no leaf (incremental tree only): every [key, value] of its bucket
   * and the bucket's path to the root. null if the key exists, on the legacy tree, or if the
   * bucket's values are larger than maxBytes (a light wallet then treats it as unknown).
   */
  absenceProof(key, maxBytes = 1 << 20) {
    if (!this.treeV2 || typeof key !== 'string' || this.leafValue(key) !== undefined) return null;
    const t = this._dirty.size || !this._t ? this._syncTree() : this._t;
    const bp = t.bucketProof(key);
    const bucket = [];
    let size = 0;
    for (const k of bp.keys) {
      const v = this.leafValue(k);
      size += k.length + JSON.stringify(v).length;
      if (size > maxBytes) return null;
      bucket.push([k, v]);
    }
    return { key, absent: true, bucket, path: bp.path };
  }

  totalSupply() {
    let t = this.balances.sum + this.stakes.sum; // running totals, kept exactly (integers < 2^53)
    for (const u of this.unbonding) t += u.amount;
    for (const e of Object.values(this.service)) t += e.pool;
    return t + this.zk.pool; // coins held in private notes
  }

  /**
   * The active validator set, sorted by address. Cached: the cache is tied to the stake,
   * key and jail maps' write counters (and to the map objects themselves), so any change
   * to them recomputes it. Callers must not modify what is returned.
   */
  validators() {
    const v = this.stakes.version + ':' + this.pubkeys.version + ':' + this.jailed.version;
    const c = this._vals;
    if (c && c.v === v && c.s === this.stakes && c.p === this.pubkeys && c.j === this.jailed) return c.list;
    const list = [...this.stakes.entries()]
      .filter(([a, st]) => st >= PARAMS.MIN_VALIDATOR_STAKE && this.pubkeys.has(a) && !this.jailed.has(a))
      .sort(([a], [b]) => (a < b ? -1 : 1));
    this._vals = { v, s: this.stakes, p: this.pubkeys, j: this.jailed, list };
    return list;
  }

  valSet() {
    const vals = this.validators();
    if (this._vset && this._vset.list === vals) return this._vset.set;
    const set = {
      stakes: new Map(vals),
      pubkeys: new Map(vals.map(([a]) => [a, this.pubkeys.get(a)])),
      total: vals.reduce((t, [, st]) => t + st, 0),
    };
    this._vset = { list: vals, set };
    return set;
  }

  /** Sum of active stake as a BigInt (proposer selection), cached with the validator list. */
  stakeTotalBig() {
    const vals = this.validators();
    if (this._vtot && this._vtot.list === vals) return this._vtot.t;
    const t = vals.reduce((x, [, st]) => x + BigInt(st), 0n);
    this._vtot = { list: vals, t };
    return t;
  }

  valHash() {
    const vals = this.validators();
    if (this._vh && this._vh.list === vals) return this._vh.h;
    const h = valHashOf(vals.map(([a, st]) => [a, st, this.pubkeys.get(a)]));
    this._vh = { list: vals, h };
    return h;
  }

  eject(address, height) {
    const rest = this.stake(address);
    if (rest > 0) this.unbonding.push({ address, amount: rest, release: height + PARAMS.UNBONDING_BLOCKS });
    this.stakes.set(address, 0);
    this.webhosts.delete(address);
  }
}

/** Validator list entries are [address, stake, pubKeyHex], sorted by address. */
const valHashOf = (list) => C.hashHex(canonical(list));
const valSetFromList = (list) => ({
  stakes: new Map(list.map(([a, s]) => [a, s])),
  pubkeys: new Map(list.map(([a, , k]) => [a, k])),
  total: list.reduce((t, [, s]) => t + s, 0),
});
/** A proven absence: item = {key, absent: true, bucket, path} from State.absenceProof. */
const verifyAbsence = (stateRoot, item) =>
  !!item && item.absent === true && verifyAbsenceIn(stateRoot, item.key, item.bucket, item.path, canonical);
const verifyStateProof = (stateRoot, item) =>
  item && Array.isArray(item.proof) && M.verify(M.leafHash(canonical([item.key, item.value])), item.proof, stateRoot);

module.exports = { State, valHashOf, valSetFromList, verifyStateProof, verifyAbsence, STATE_MAPS };
