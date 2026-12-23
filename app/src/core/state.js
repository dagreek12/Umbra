'use strict';
/**
 * The ledger's state: balances, stakes, validators, webhosts, shared accounts, the pay
 * ledger, private-payment notes, the proposer rotation and upgrade bookkeeping, with its
 * Merkle tree (roots, proofs, absence proofs).
 * core/chain.js holds the rules that change it.
 */
const C = require('./crypto');
const M = require('./merkle');
const { Tree, verifyAbsence: verifyAbsenceIn, DEFAULT_BITS } = require('./state-tree');
const { LayerMap, KeyMap } = require('./layer-map');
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
  unbonds: 'u:', // coins waiting to be released, per address (the "unstake-wait" rule)
  due: 'd:', // and the queue of each height at which some are released
  proven: 'k:', // double signatures a penalty has been given for (the same rule)
  pools: 'v:', // the webhost pool of each open period (the "pay-leaves" rule)
  served: 'h:', // and which webhosts each customer of a period counts for
  payq: 'q:', // and the customers of each period in the order they came, with the head counts
  htlcs: 't:', // open hash locks (core/htlc.js, the "hash-locks" rule)
};
// With the "key-leaves" rule an account's public key is a leaf of its own, "p:<address>"
// (from the same `pubkeys` map: see leafValue).
const KEY_LEAF = 'p:';
const STATE_MAPS = [...ACCOUNT_MAPS, ...Object.keys(KEYED_MAPS)];
const SUM_MAPS = new Set(['balances', 'stakes', 'pools']); // running totals for the supply check
const SINGLE_LEAVES = ['x:unbonding', 'x:slashed', 'x:service', 'x:shielded', 'x:rotation'];
const PAY_CHUNK = 64; // customers in one leaf of a period's queue
const NO_NOTES = Object.freeze({ count: 0, sealed: 0, pool: 0 });
const NONE = Object.freeze([]);

/**
 * The ledger state. Its maps are copy-on-write layers (core/layer-map.js): a block runs on
 * a fork of the committed state (O(1) to make), and committing it merges the fork's
 * changes back (O(changes)). Values in the maps are never changed in place, only
 * replaced, so a fork and its base can share them.
 */
class State {
  constructor(empty = true) {
    if (empty)
      for (const k of STATE_MAPS) this[k] = k === 'pubkeys' ? new KeyMap() : new LayerMap(null, null, SUM_MAPS.has(k));
    // balances, stakes, nonces: address -> amount / count
    // pubkeys: address -> ML-DSA public key hex (kept as bytes: core/layer-map.js, KeyMap)
    // proposed: address -> blocks proposed
    // missed: address -> blocks missed this liveness window     jailed: address -> unjail height
    // webhosts: address -> {endpoint, kemPub, since, wg?}     sites: url -> {addedBy, height}
    // locks: address -> {amount, endHeight}: linear vesting set at genesis
    // notes: position -> note commitment (hex), in the order they were made
    // nullifiers: nullifier (hex) -> 1 for every note that has been spent
    // chunks: number -> running hash over the records of 4,096 private payments (for light wallets)
    // unbonds: address -> [[amount, release height, the height it left the stake at, penalty taken], ...], oldest first
    // due: "<height>" -> how many are in that height's queue; "<height>:<i>" -> the address at place i
    // proven: "<validator>:<height>:<round>:<vote type>" -> 1: a penalty was given for these two votes.
    //   (Before the "unstake-wait" rule they were kept in `slashed` below: one leaf for all,
    //   read and hashed again for every block, which anybody could make grow for a small fee.)
    // pools: "<period>" -> micro-UMB in that period's webhost pool
    // served: "<period>:<customer>" -> [webhost, ...]: the webhosts that customer counts for
    // payq: "<period>" -> customers counted so far (while it is being cleared: still to clear)
    //       "<period>:<j>" -> [customer, ...]: places 64j to 64j+63 of the period's queue
    //       "<period>:#<webhost>" -> customers counted for that webhost
    //       "old" -> [period, ...]: paid out, their entries being cleared a few a block
    //   (Before the "pay-leaves" rule all of this was `service` below: one leaf for the whole
    //   network, read and hashed again for every block.)
    // addresses with at least a validator's stake -> stake: an index over `stakes`, kept by setStake
    this._big = new Map();
    this._bigOwn = true; // false while shared with the state this one was copied from
    this._bigAt = 0; // the write count of `stakes` this index is in step with
    this._bigVer = 0; // counts the index's own changes
    // the stake that makes a validator: the network's genesis.params.minValidatorStake, or
    // 100,000 UMB for a network that names none; and how many sign blocks at most, those
    // with the largest stakes (genesis.params.maxValidators; 0: no limit). See setValidatorRules.
    this.minStake = PARAMS.MIN_VALIDATOR_STAKE;
    this.maxVals = 0;
    this.unbonding = []; // {address, amount, release}: unstaked before the "unstake-wait" rule (one leaf for all)
    this.waiting = 0; // micro-UMB in `unbonds` (kept exactly, for the supply check; not a leaf)
    this.slashed = new Set(); // "validator:height:round:type" already punished
    this.service = {}; // epoch -> {pool, clients: {addr: [hosts]}, sids: {sid: 1}}: the pay ledger before "pay-leaves" (one leaf for all)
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
    this.treeBits = DEFAULT_BITS; // genesis.params.stateTreeBits: that tree has 2^treeBits buckets
    this._t = null; // incremental tree, correct except for the leaves named in _dirty and _dirtyA
    this._dirty = new Set(); // leaf keys
    this._dirtyA = new Set(); // addresses whose account leaf ("a:<address>") changed
    if (empty) this._track(); // otherwise the caller sets the maps, then tracks them
  }

  /**
   * Record which leaves change, so the incremental tree only rehashes those. An account's
   * leaf is noted by its address, the text the maps already hold: making "a:<address>" for
   * every write (three for a payment) was the largest single cost of applying one.
   */
  _track() {
    const dirty = this._dirty;
    const accounts = this._dirtyA;
    const account = (key) => accounts.add(key);
    for (const k of ACCOUNT_MAPS) this[k].onWrite = account;
    for (const k of Object.keys(KEYED_MAPS)) {
      const p = KEYED_MAPS[k];
      this[k].onWrite = (key) => dirty.add(p + key);
    }
    // a public key changes its account's leaf and, with "key-leaves", its own (_syncTree
    // leaves the second out while that rule is off)
    this.pubkeys.onWrite = (key) => {
      accounts.add(key);
      dirty.add(KEY_LEAF + key);
    };
  }

  /**
   * Whether public keys are in leaves of their own in this state's tree ("key-leaves").
   * The tree is that of the state after a block, so it follows the rules as of that block.
   */
  _keyLeaves() {
    return !!this.upgrades && U.isOn(this.upgrades, 'key-leaves', this.height);
  }

  /**
   * A copy to run a block on: O(1) for the maps (layers), small copies of the rest.
   * track: false for copies whose state root is never needed (the mempool's pending view):
   * they skip recording which leaves changed.
   */
  clone({ track = true } = {}) {
    const s = new State(false);
    for (const k of STATE_MAPS) s[k] = this[k].fork();
    s.unbonding = this.unbonding.length ? this.unbonding.map((u) => ({ ...u })) : [];
    s.waiting = this.waiting;
    // The validator list and what follows from it (its hash, its total) stay as worked out
    // here until the copy changes a stake, a jail term or the key of an address with a
    // validator's stake: a block that changes none of them works none of it out again.
    const list = this.validators();
    s._big = this._big;
    s._bigOwn = false;
    this._bigOwn = false; // (shared from now on: whichever of the two changes it next copies it first)
    s._bigVer = this._bigVer;
    s._bigAt = s.stakes.version;
    s._vals = s._valsFor(list, this._vals.noKey);
    s._vset = this._vset;
    s._vh = this._vh;
    s._vtot = this._vtot;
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
    s.recover = this.recover;
    s._recRot = this._recRot;
    s._zkc = this._zkc;
    s.height = this.height;
    s.lastHash = this.lastHash;
    s.treeV2 = this.treeV2;
    s.treeBits = this.treeBits;
    s.minStake = this.minStake;
    s.maxVals = this.maxVals;
    s._t = this._t; // trees are never changed in place, so sharing is safe
    s._tKeyLeaves = this._tKeyLeaves;
    s._dirty = new Set(this._dirty);
    s._dirtyA = new Set(this._dirtyA);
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
    // (the validator list is worked out on the copy: it is the same for the merged maps)
    const list = this.validators();
    const { noKey } = this._vals;
    for (const k of STATE_MAPS) if (this[k].base) this[k] = this[k].mergeIntoBase();
    this._bigAt = this.stakes.version;
    this._vals = this._valsFor(list, noKey);
    this._track();
  }

  /**
   * The state as plain data. rawKeys: public keys as they are kept (bytes) rather than as
   * hex text: for the block store, which writes them out as bytes (the text of a million
   * keys is 4 GB). A state that keeps its keys in the block store's key log says instead how
   * much of the log is its own: {logged: {count, bytes}}.
   */
  toJSON({ rawKeys = false } = {}) {
    const o = {};
    for (const k of STATE_MAPS)
      o[k] =
        rawKeys === true && k === 'pubkeys'
          ? this.pubkeys.store
            ? { logged: this.pubkeys.position() }
            : [...this.pubkeys.keptEntries()]
          : [...this[k]];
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

  /**
   * keyLog: the block store's key log (storage/blockstore.js, keyStore), for a state whose
   * keys stay there: o.pubkeys is then where they lie ({logged, places, last}: blockstore
   * latestSnapshot with keyBytes 'places').
   */
  static fromJSON(o, treeV2 = false, treeBits = DEFAULT_BITS, keyLog = null) {
    const s = new State(false);
    const pk = o.pubkeys;
    const placed = pk && !Array.isArray(pk) && Array.isArray(pk.places);
    if (placed && !keyLog) throw new Error('these keys are in a key log, and no key log was given');
    for (const k of STATE_MAPS)
      s[k] =
        k === 'pubkeys'
          ? placed
            ? KeyMap.fromLog(keyLog, pk)
            : new KeyMap(null, null, pk || [])
          : new LayerMap(null, null, SUM_MAPS.has(k), o[k] || []);
    s.unbonding = o.unbonding || [];
    s.waiting = 0;
    for (const list of s.unbonds.values()) for (const e of list) s.waiting += e[0];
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
    s.treeBits = treeBits;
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
    this.balances.addTo(a, n);
  }
  /**
   * Change a stake. Stakes are written through here so that the validator list can be made
   * from the addresses with a validator's stake alone (`_big`), not by reading every stake
   * there is: anybody can stake a millionth of a coin from as many addresses as they like.
   */
  /**
   * Set the network's validator rules, from its genesis: the stake that makes a validator,
   * and how many of them sign blocks at most (0: all). The validator list is worked out again.
   */
  setValidatorRules(minStake, maxVals = 0) {
    if (!Number.isInteger(minStake) || minStake <= 0)
      throw new Error('a validator stake must be a positive whole number');
    if (!Number.isInteger(maxVals) || maxVals < 0) throw new Error('the number of validators must be a whole number');
    if (minStake === this.minStake && maxVals === this.maxVals) return;
    this.minStake = minStake;
    this.maxVals = maxVals;
    this._bigAt = -1; // (validators() reads every stake again)
    this._vals = null;
  }
  setStake(a, v) {
    const inStep = this._bigAt === this.stakes.version;
    this.stakes.set(a, v);
    if (!inStep) return; // the map was written directly at some point: validators() reads it all once
    this._bigAt = this.stakes.version;
    const big = v >= this.minStake;
    if (!big && !this._big.has(a)) return;
    if (!this._bigOwn) {
      this._big = new Map(this._big); // shared with the state this one was copied from until now
      this._bigOwn = true;
    }
    if (big) this._big.set(a, v);
    else this._big.delete(a);
    this._bigVer++;
  }

  /** Value of one state leaf ("a:umb1...", "w:...", "x:service"...), undefined if absent. */
  leafValue(key) {
    const p = key.slice(0, 2);
    const a = key.slice(2);
    if (p === 'a:') {
      // k: the account's public key (hex). With "key-leaves": 1 when the key is known, and
      // the key itself is the leaf "p:<address>". (An address is the hash of its key, so
      // nothing is lost: the 4 KB were hashed again with every change of the balance, and
      // sent to a light wallet with every proof of it.)
      const v = {
        b: this.bal(a) || undefined,
        s: this.stake(a) || undefined,
        n: this.nonce(a) || undefined,
        k: this._keyLeaves() ? (this.pubkeys.has(a) ? 1 : undefined) : this.pubkeys.get(a),
        p: this.proposed.get(a) || undefined,
        m: this.missed.get(a) || undefined,
        j: this.jailed.get(a),
      };
      const none =
        v.b === undefined &&
        v.s === undefined &&
        v.n === undefined &&
        v.k === undefined &&
        v.p === undefined &&
        v.m === undefined &&
        v.j === undefined;
      return none ? undefined : v;
    }
    if (p === 'w:') return this.webhosts.get(a);
    if (p === 's:') return this.sites.get(a);
    if (p === 'l:') return this.locks.get(a);
    if (p === 'm:') return this.shared.get(a);
    if (p === 'c:') return this.notes.get(a);
    if (p === 'n:') return this.nullifiers.get(a);
    if (p === 'r:') return this.chunks.get(a);
    if (p === 'u:') return this.unbonds.get(a);
    if (p === 'd:') return this.due.get(a);
    if (p === 'k:') return this.proven.get(a);
    if (p === 'v:') return this.pools.get(a);
    if (p === 'h:') return this.served.get(a);
    if (p === 'q:') return this.payq.get(a);
    if (p === 't:') return this.htlcs.get(a);
    if (p === KEY_LEAF) return this._keyLeaves() ? this.pubkeys.get(a) : undefined;
    if (key === 'x:unbonding') return this.unbonding.length ? this.unbonding : undefined;
    if (key === 'x:slashed') return this.slashed.size ? [...this.slashed].sort() : undefined;
    if (key === 'x:service') return Object.keys(this.service).length ? this.service : undefined;
    if (key === 'x:upgrades') return U.leafOf(this.upgrades);
    if (key === 'x:shielded')
      return this.zk.count || this.zk.pool ? { count: this.zk.count, pool: this.zk.pool } : undefined;
    if (key === 'x:rotation') return this.rot || undefined;
    return undefined;
  }

  /** Every leaf of the state tree, in no particular order: calls fn(key, value) for each. */
  _eachLeaf(fn) {
    const seen = new Set();
    for (const m of [this.balances, this.stakes, this.nonces, this.pubkeys, this.proposed, this.missed, this.jailed])
      for (const a of m.keys()) {
        if (seen.has(a)) continue;
        seen.add(a);
        const v = this.leafValue('a:' + a);
        if (v) fn('a:' + a, v);
      }
    for (const name of Object.keys(KEYED_MAPS)) {
      const p = KEYED_MAPS[name];
      for (const [k, v] of this[name]) fn(p + k, v);
    }
    // (the keys as they lie: on disk, read in their order, a few megabytes at a time)
    if (this._keyLeaves())
      for (const [a, v] of this.pubkeys.keptEntries()) fn(KEY_LEAF + a, typeof v === 'string' ? v : v.toString('hex'));
    for (const k of [...SINGLE_LEAVES, 'x:upgrades']) {
      const v = this.leafValue(k);
      if (v !== undefined) fn(k, v);
    }
  }

  /** Sorted [key, value] leaves of the state Merkle tree. */
  leaves() {
    const out = [];
    this._eachLeaf((k, v) => out.push([k, v]));
    return out.sort((x, y) => (x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : 0));
  }

  /* ----- incremental tree (stateTree 2) ----- */
  _syncTree() {
    const changes = new Map();
    const leafHash = (k) => {
      const v = this.leafValue(k);
      return v === undefined ? null : M.leafHash(canonical([k, v]));
    };
    // the block that switches "key-leaves" on changes every account's leaf: the tree is made anew, once
    const keyLeaves = this._keyLeaves();
    if (this._t && this._tKeyLeaves !== keyLeaves) this._t = null;
    if (!this._t) {
      // (one leaf at a time: the list of all of them, values and all, is the state over again)
      this._eachLeaf((k, v) => changes.set(k, M.leafHash(canonical([k, v]))));
    } else {
      for (const a of this._dirtyA) {
        const k = 'a:' + a;
        changes.set(k, leafHash(k));
      }
      for (const k of this._dirty) {
        if (!keyLeaves && k.startsWith(KEY_LEAF)) continue; // (no such leaves under the first rule)
        changes.set(k, leafHash(k));
      }
      for (const k of SINGLE_LEAVES) changes.set(k, leafHash(k)); // arrays/objects changed in place
    }
    const t = new Tree(this._t, this.treeBits);
    t.apply(changes);
    this._t = t;
    this._tKeyLeaves = keyLeaves;
    this._dirty.clear();
    this._dirtyA.clear();
    return t;
  }

  /** The incremental tree, brought up to date if anything changed since it was last asked for. */
  _treeNow() {
    return this._dirty.size || this._dirtyA.size || !this._t || this._tKeyLeaves !== this._keyLeaves()
      ? this._syncTree()
      : this._t;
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
      const t = this._treeNow();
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
    const t = this._treeNow();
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
    let t = this.balances.sum + this.stakes.sum + this.waiting; // running totals, kept exactly (integers < 2^53)
    for (const u of this.unbonding) t += u.amount;
    for (const e of Object.values(this.service)) t += e.pool;
    return t + this.pools.sum + this.zk.pool; // (the pools under "pay-leaves"; coins held in private notes)
  }

  /**
   * The active validator set, sorted by address. Cached: the cache is tied to the stake,
   * key and jail maps' write counters (and to the map objects themselves), so any change
   * to them recomputes it. Callers must not modify what is returned.
   */
  validators() {
    if (this._bigAt !== this.stakes.version) {
      // stakes were written without setStake (a test, a tool, a saved state just read): read them all, once
      this._big = new Map();
      this._bigOwn = true;
      for (const [a, st] of this.stakes) if (st >= this.minStake) this._big.set(a, st);
      this._bigAt = this.stakes.version;
      this._bigVer++;
    }
    const c = this._vals;
    const rec = !!this.recover; // at a recovery point (core/recovery.js): nobody is jailed for the next block
    if (
      c &&
      c.big === this._big &&
      c.bv === this._bigVer &&
      c.j === this.jailed &&
      c.jv === this.jailed.version &&
      c.r === rec
    ) {
      if (c.p === this.pubkeys && c.pv === this.pubkeys.version) return c.list;
      // Public keys were added since (every new account's first transaction adds one): the
      // list changes only if one belongs to an address that has the stake and had no key.
      if (c.p === this.pubkeys && !c.noKey.some((a) => this.pubkeys.has(a))) {
        c.pv = this.pubkeys.version;
        return c.list;
      }
    }
    let list = [];
    const noKey = [];
    for (const [a, st] of this._big) {
      if (!this.pubkeys.has(a)) noKey.push(a);
      else if (rec || !this.jailed.has(a)) list.push([a, st]);
    }
    // A network with a limit takes the largest stakes (equal stakes: the lower address).
    // Without one, a low validator stake would let one holder split coins into hundreds of
    // validators, each voting every round and signing every block.
    if (this.maxVals && list.length > this.maxVals)
      list = list.sort(([a, x], [b, y]) => y - x || (a < b ? -1 : 1)).slice(0, this.maxVals);
    list.sort(([a], [b]) => (a < b ? -1 : 1));
    this._vals = this._valsFor(list, noKey);
    return list;
  }
  /** The record validators() keeps of a list it worked out, for this state's maps as they are now. */
  _valsFor(list, noKey) {
    return {
      big: this._big,
      bv: this._bigVer,
      j: this.jailed,
      jv: this.jailed.version,
      r: !!this.recover,
      p: this.pubkeys,
      pv: this.pubkeys.version,
      list,
      noKey,
    };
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
    const keys = this.valSet().pubkeys; // (the keys as hex text, made once for this set of validators)
    const h = valHashOf(vals.map(([a, st]) => [a, st, keys.get(a)]));
    this._vh = { list: vals, h };
    return h;
  }

  /**
   * Take a validator's whole stake out (it signed twice and has paid the penalty). wait:
   * the blocks its coins wait under the "unstake-wait" rule; null under the rule before it.
   */
  eject(address, height, wait = null) {
    const rest = this.stake(address);
    if (rest > 0) {
      if (wait === null) this.unbonding.push({ address, amount: rest, release: height + PARAMS.UNBONDING_BLOCKS });
      else this.unbond(address, rest, height + wait, height, 1); // (1: the penalty has been taken from these)
    }
    this.setStake(address, 0);
    this.webhosts.delete(address);
  }

  /* ----- coins waiting to be released (the "unstake-wait" rule) -----
   *
   * Each address has its own short list (a leaf of its own), and each height its own queue
   * of the addresses with something to release then, kept as one small leaf per place. So
   * an unstake costs the same work however many others are waiting, a block's releases
   * are found without looking at anything else, and a wallet can be shown its own coins
   * without the network's. (Before this rule all of it was one list in one leaf, which the
   * two minutes of waiting kept short.)
   *
   * An entry is [amount, release, since, cut]:
   *   amount   micro-UMB
   *   release  the height at whose start they go back to the balance
   *   since    the height they left the stake at: they stood behind every block the
   *            validator signed up to and including that one
   *   cut      1 once a penalty for signing twice has been taken from them (never twice)
   */

  /** What an address has waiting: [[amount, release, since, cut], ...], oldest first. */
  unbondsOf(address) {
    return this.unbonds.get(address) || NONE;
  }

  /**
   * Whether a penalty for signing twice at height `since` would find anything of `address`
   * to act on: a stake, or coins that left it at that height or later and have not paid.
   */
  answerable(address, since) {
    return this.stake(address) > 0 || this.unbondsOf(address).some((e) => !e[3] && e[2] >= since);
  }

  /** Whether coins put in line with these values would join the address's newest entry (and so take no place of their own). */
  unbondJoins(address, release, since, cut = 0) {
    const list = this.unbondsOf(address);
    const last = list[list.length - 1];
    return !!last && last[1] === release && last[2] === since && last[3] === cut;
  }

  /** Put `amount` in line to be released to `address` at height `release`; it left the stake at `since`. */
  unbond(address, amount, release, since, cut = 0) {
    const list = this.unbondsOf(address);
    if (this.unbondJoins(address, release, since, cut)) {
      // a second one in the same block: one entry, already in that height's queue
      const last = list[list.length - 1];
      this.unbonds.set(address, [...list.slice(0, -1), [last[0] + amount, release, since, cut]]);
    } else {
      this.unbonds.set(address, [...list, [amount, release, since, cut]]);
      const key = String(release);
      const n = this.due.get(key) || 0;
      this.due.set(`${key}:${n}`, address);
      this.due.set(key, n + 1);
    }
    this.waiting += amount;
  }

  /** Start of block `height`: what is due goes back to its owners' balances. */
  releaseDue(height) {
    const key = String(height);
    const n = this.due.get(key);
    if (!n) return;
    for (let i = 0; i < n; i++) {
      const address = this.due.get(`${key}:${i}`);
      this.due.delete(`${key}:${i}`);
      const list = this.unbondsOf(address);
      const rest = list.filter((e) => e[1] > height);
      if (rest.length === list.length) continue; // (an address can stand in a queue twice; the first time took all)
      let out = 0;
      for (const e of list) if (e[1] <= height) out += e[0];
      if (rest.length) this.unbonds.set(address, rest);
      else this.unbonds.delete(address);
      this.add(address, out);
      this.waiting -= out;
    }
    this.due.delete(key);
  }

  /**
   * The penalty for signing twice at height `since`, on what `address` has waiting: take
   * `percent` of every amount that left its stake at that height or later (the coins that
   * stood behind the signatures, wherever they are by now) and has not paid a penalty yet.
   * Returns what was taken.
   */
  cutUnbonds(address, since, percent) {
    const list = this.unbondsOf(address);
    let cut = 0;
    let any = false;
    const next = list.map((e) => {
      if (e[3] || e[2] < since) return e;
      const c = Math.floor((e[0] * percent) / 100);
      cut += c;
      any = true;
      return [e[0] - c, e[1], e[2], 1];
    });
    if (any) {
      this.unbonds.set(address, next);
      this.waiting -= cut;
    }
    return cut;
  }

  /* ----- the pay ledger (the "pay-leaves" rule) -----
   *
   * Which customers count in a period, and for which webhosts. A customer's entry is a leaf
   * of its own; the period's customers stand in a queue in the order they came (64 to a
   * leaf), which is the order they are paid for and cleared in; and two head counts, for
   * the period and for each webhost, are small leaves of their own, so a wallet can be
   * shown them by proof. A claim therefore costs the same work however many customers the
   * network has, where the whole ledger used to be read and hashed again for every block.
   */

  /** The webhosts `customer` counts for in `period` (do not change the list). */
  payHosts(period, customer) {
    return this.served.get(period + ':' + customer) || NONE;
  }
  /** Customers counted in `period`. */
  payCount(period) {
    return this.payq.get(String(period)) || 0;
  }
  /** Customers counted for `webhost` in `period`. */
  payCountOf(period, webhost) {
    return this.payq.get(period + ':#' + webhost) || 0;
  }
  /** Count `customer` for `webhost` in `period` (the caller has checked that it does not yet). */
  payAdd(period, customer, webhost) {
    const key = period + ':' + customer;
    const hosts = this.served.get(key);
    if (hosts) this.served.set(key, [...hosts, webhost]);
    else {
      this.served.set(key, [webhost]);
      const n = this.payCount(period);
      const at = period + ':' + Math.floor(n / PAY_CHUNK);
      this.payq.set(at, n % PAY_CHUNK ? [...this.payq.get(at), customer] : [customer]);
      this.payq.set(String(period), n + 1);
    }
    const hk = period + ':#' + webhost;
    this.payq.set(hk, (this.payq.get(hk) || 0) + 1);
  }
  /** The customers of `period` in the order they came, each with its webhosts: calls fn(customer, hosts). */
  payEach(period, fn) {
    const n = this.payCount(period);
    for (let j = 0; j * PAY_CHUNK < n; j++)
      for (const c of this.payq.get(period + ':' + j)) fn(c, this.served.get(period + ':' + c));
  }
  /** `period` has been paid out: its pool is gone, and its entries are cleared from here on (payClear). */
  payClose(period) {
    this.pools.delete(String(period));
    if (this.payCount(period)) this.payq.set('old', [...(this.payq.get('old') || NONE), Number(period)]);
  }
  /**
   * Clear up to `max` customers of periods that have been paid out, last come first: a
   * period with very many customers is cleared over the blocks that follow, not all in the
   * block that pays it out.
   */
  payClear(max) {
    const was = this.payq.get('old');
    if (!was) return;
    let old = was;
    while (max > 0 && old.length) {
      const period = old[0];
      let n = this.payCount(period);
      while (max > 0 && n > 0) {
        const at = period + ':' + Math.floor((n - 1) / PAY_CHUNK);
        const chunk = this.payq.get(at);
        const take = Math.min(max, chunk.length);
        for (let i = chunk.length - take; i < chunk.length; i++) {
          const key = period + ':' + chunk[i];
          for (const h of this.served.get(key))
            if (this.payq.has(period + ':#' + h)) this.payq.delete(period + ':#' + h);
          this.served.delete(key);
        }
        if (take === chunk.length) this.payq.delete(at);
        else this.payq.set(at, chunk.slice(0, chunk.length - take));
        n -= take;
        max -= take;
      }
      if (n > 0) {
        this.payq.set(String(period), n);
        break;
      }
      this.payq.delete(String(period));
      old = old.slice(1);
    }
    if (!old.length) this.payq.delete('old');
    else if (old !== was) this.payq.set('old', old);
  }
  /**
   * The block that switches "pay-leaves" on: what the older ledger holds goes into the new
   * one, customers in the order of their addresses (the older one kept them in no order
   * that every node shares). The receipt numbers it kept are dropped: a customer counts
   * once for a webhost in a period, whatever the number on the receipt.
   */
  payAdopt() {
    for (const ep of Object.keys(this.service).sort((a, b) => a - b)) {
      const L = this.service[ep];
      if (L.pool) this.pools.set(ep, L.pool);
      for (const c of Object.keys(L.clients).sort()) for (const h of L.clients[c]) this.payAdd(ep, c, h);
    }
    this.service = {};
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
/** treeBits: the network's genesis.params.stateTreeBits (16 if it names none). */
const verifyAbsence = (stateRoot, item, treeBits = DEFAULT_BITS) =>
  !!item && item.absent === true && verifyAbsenceIn(stateRoot, item.key, item.bucket, item.path, canonical, treeBits);
const verifyStateProof = (stateRoot, item) =>
  item && Array.isArray(item.proof) && M.verify(M.leafHash(canonical([item.key, item.value])), item.proof, stateRoot);

module.exports = { State, valHashOf, valSetFromList, verifyStateProof, verifyAbsence, STATE_MAPS };
