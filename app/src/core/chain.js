'use strict';
/**
 * Umbra proof-of-stake ledger.
 *
 * Fixed supply: 1,000,000,000 UMB (no inflation; block rewards are paid out of
 * the genesis reserve until it runs dry, after which validators earn fees only).
 *
 * Genesis allocation
 *   100,000,000  founder wallet (liquid, owner-controlled)
 *   860,000,000  protocol reserve (block rewards / ecosystem; no private key)
 *    40,000,000  bootstrap validators (split between the genesis validators, staked)
 *
 * Block header = everything except the tx list, signatures and commit:
 *   txRoot     Merkle root of the tx ids
 *   stateRoot  Merkle root of the state after the block (one leaf per account,
 *              webhost, site...) - light wallets verify balances against it
 *   valHash    hash of the validator set after the block - light wallets use it to
 *              know who must sign the next block
 *   lastCommit the >2/3 precommit certificate for the previous block, so every node
 *              agrees on who signed (used for downtime penalties)
 *
 * Finality: a block is only accepted with a commit certificate - ML-DSA precommit
 * signatures from validators holding more than 2/3 of the stake (Tendermint-style).
 */
const nodeCrypto = require('crypto');
const C = require('./crypto');
const M = require('./merkle');
const { Tree } = require('./state-tree');
const { LayerMap } = require('./layer-map');
const { encodeTx, sigBytesOf } = require('./txcodec');

const DECIMALS = 1_000_000; // 1 UMB = 1,000,000 micro-UMB (integers stay < 2^53)
const UMB = (n) => Math.round(n * DECIMALS);

const PARAMS = Object.freeze({
  TOTAL_SUPPLY: UMB(1_000_000_000),
  FOUNDER_ALLOCATION: UMB(100_000_000),
  BOOTSTRAP_TOTAL: UMB(40_000_000),
  BLOCK_REWARD: UMB(2),
  MIN_FEE: UMB(0.001),
  MIN_VALIDATOR_STAKE: UMB(100_000),
  MIN_WEBHOST_STAKE: UMB(100_000),
  UNBONDING_BLOCKS: 30,
  MAX_TXS_PER_BLOCK: 25_000, // block weight: a batch payment counts once per recipient
  MAX_BATCH_OUTPUTS: 500, // recipients in one batch payment (multi_transfer)
  BATCH_OUTPUTS_PER_FEE: 4, // a batch pays at least MIN_FEE per 4 recipients
  MAX_SITES: 5000,
  MAX_TX_DATA_BYTES: 1024,
  MAX_MEMPOOL: 50_000,
  MAX_PENDING_PER_SENDER: 256, // waiting transactions per sender (a busy account can still reach ~64 tx/s)
  SLASH_PERCENT: 5,
  EVIDENCE_MAX_AGE: 10_000,
  MAX_CLOCK_DRIFT_MS: 15_000,
});

/** Network rules a genesis may override in genesis.params. */
const DEFAULT_LIVENESS = Object.freeze({
  livenessWindow: 100, // blocks per review window
  minSignedPercent: 50, // must sign at least this share of blocks in a window
  downtimeSlashBps: 10, // 0.10% of stake when jailed for downtime
  jailBlocks: 600, // blocks before an unjail tx is accepted
  // block reward split: the rest of each reward goes to the webhost pool for that epoch
  stakingRewardPercent: 60,
  serviceEpoch: 900, // blocks per webhost payout period (1 hour at 4 s blocks)
  serviceGrace: 90, // blocks after an epoch ends during which its receipts are still accepted
  receiptMinBalanceUmb: 100, // a customer wallet must hold this much (liquid + staked) for its receipts to count
  maxReceiptsPerClaim: 20,
});
const DEFAULT_PARAMS = DEFAULT_LIVENESS;
// Measured in binary transaction size: about 9,900 transfers, ~2,475/s at one block every
// 4 s, ~8 MB/s per validator. (Consensus rule: every validator must run the same limit.)
const MAX_BLOCK_TX_BYTES = 80 * 1024 * 1024;
const EARLY_MAX = 5000; // txs held because an earlier nonce from the same sender hasn't arrived yet
const EARLY_TTL_MS = 60_000;

const RESERVE_ADDRESS = 'umb1' + '0'.repeat(36) + 'fee5'; // unspendable: no key hashes to it
const ADDR_RE = /^umb1[0-9a-f]{40}$/;
const HEX_RE = /^[0-9a-f]+$/;

/* ------------------------------------------------------------------ signature cache
 * A signature is checked when a tx reaches the mempool and then again while building,
 * validating and committing blocks. ML-DSA verification is the most expensive step a
 * node does, so successful checks are remembered: the key is a hash of the exact
 * (public key, message, signature) bytes, so a cached "valid" can never be reused for
 * anything other than those exact bytes. Only successes are cached. */
const VERIFIED = new Map();
const VERIFIED_MAX = 200_000;
const LEN = Buffer.alloc(12);
function verifySig(pub, msg, sig) {
  LEN.writeUInt32BE(pub.length, 0);
  LEN.writeUInt32BE(msg.length, 4);
  LEN.writeUInt32BE(sig.length, 8);
  const k = nodeCrypto.createHash('sha256').update(LEN).update(pub).update(msg).update(sig).digest('base64');
  if (VERIFIED.has(k)) return true;
  const ok = C.provider().dsa.verify(pub, msg, sig);
  if (ok) {
    if (VERIFIED.size >= VERIFIED_MAX) VERIFIED.delete(VERIFIED.keys().next().value);
    VERIFIED.set(k, 1);
  }
  return ok;
}

/* Transaction encoding. v2 (current): signature and public key in base64, and the
 * public key only on an address's first transaction (the chain remembers it after
 * that). That cuts a transfer from about 10.8 KB to about 4.7 KB. Older transactions
 * with no "v" use hex and always carry the key; they stay valid. */
const TX_VERSION = 2;
function decodeBin(str, b64) {
  if (typeof str !== 'string' || !str.length) throw new Error('unsigned tx');
  if (b64) {
    // decoding then re-encoding must give back the same text: that alone proves it is
    // canonical base64 (a pattern check on top cost a quarter of the node's CPU time)
    const b = Buffer.from(str, 'base64');
    if (b.toString('base64') !== str) throw new Error('non-canonical base64');
    return new Uint8Array(b);
  }
  if (!HEX_RE.test(str) || str.length % 2) throw new Error('unsigned tx');
  return C.fromHex(str);
}
const toB64 = (u8) => Buffer.from(u8).toString('base64');
/** Record a signature checked elsewhere (the worker pool) so the chain's own check is free. */
function markVerified(pub, msg, sig) {
  LEN.writeUInt32BE(pub.length, 0);
  LEN.writeUInt32BE(msg.length, 4);
  LEN.writeUInt32BE(sig.length, 8);
  const k = nodeCrypto.createHash('sha256').update(LEN).update(pub).update(msg).update(sig).digest('base64');
  if (VERIFIED.size >= VERIFIED_MAX) VERIFIED.delete(VERIFIED.keys().next().value);
  VERIFIED.set(k, 1);
}
/**
 * What a worker thread needs to check a gossiped transaction's signature, as plain strings
 * (the decoding happens on the worker too), or null if the tx is malformed or its key is
 * unknown. key: 'hex' = a key the chain already has; 'b64' = the tx's own (or a pending)
 * key, which must also hash to the sender's address.
 */
function txSigJob(tx, knownPub, pendingKey) {
  try {
    if (!tx || typeof tx.id !== 'string' || typeof tx.sig !== 'string' || txId(tx) !== tx.id) return null;
    const v2 = tx.v === TX_VERSION;
    // the signature's bytes, when the tx came in binary and still matches them (no base64 to undo)
    const sigBytes = v2 ? sigBytesOf(tx) : null;
    const base = { from: tx.from, msg: tx.id, sig: tx.sig, v2, sigBytes };
    if (tx.pubKey !== undefined)
      return typeof tx.pubKey === 'string' ? { kenc: v2 ? 'b64' : 'hex', key: tx.pubKey, own: true, ...base } : null;
    const hex = knownPub(tx.from);
    if (hex) return { kenc: 'hex', key: hex, own: false, ...base };
    const p = pendingKey && pendingKey(tx.from); // the sender's first tx is still being checked
    if (p) return { kenc: p.v2 ? 'b64' : 'hex', key: p.key, own: true, ...base };
    return null;
  } catch (_) {
    return null;
  }
}
/** Older interface (tests, tools): decoded (public key, message, signature) or null. */
function txSigInputs(tx, knownPub) {
  const j = txSigJob(tx, knownPub);
  if (!j) return null;
  try {
    const pub = decodeBin(j.key, j.kenc === 'b64');
    if (j.own && C.addressFromPub(pub) !== tx.from) return null;
    return { pub, msg: C.fromHex(tx.id), sig: decodeBin(tx.sig, j.v2) };
  } catch (_) {
    return null;
  }
}

/**
 * Deterministic JSON (sorted keys) so every node hashes identical bytes. Byte-for-byte the
 * same output as the original map/join version (checked by scripts/selftest), just without
 * the intermediate arrays: undefined object values are left out, and an array element that
 * JSON can't represent becomes empty, as Array.join does.
 */
function canonical(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) {
    let s = '[';
    for (let i = 0; i < v.length; i++) {
      if (i) s += ',';
      const c = canonical(v[i]);
      if (c !== undefined) s += c;
    }
    return s + ']';
  }
  const keys = Object.keys(v).sort();
  let s = '{';
  let first = true;
  for (let i = 0; i < keys.length; i++) {
    const k = keys[i];
    const x = v[k];
    if (x === undefined) continue;
    if (!first) s += ',';
    first = false;
    s += JSON.stringify(k) + ':' + canonical(x);
  }
  return s + '}';
}

const stripSig = (o) => {
  const { sig, hash, id, ...rest } = o;
  return rest;
};
/*
 * The canonical text of a transaction without sig/id/hash, written straight out when it has
 * only the usual fields: their sorted order is fixed, so no copy, no key sort. Byte-for-byte
 * what canonical(stripSig(tx)) gives (scripts/selftest compares them on random objects);
 * anything unusual goes the general way.
 */
const TX_KEYS = ['amount', 'chainId', 'data', 'fee', 'from', 'nonce', 'pubKey', 'timestamp', 'to', 'type', 'v'];
if (TX_KEYS.join() !== [...TX_KEYS].sort().join()) throw new Error('TX_KEYS must be in sorted order');
const TX_KEY_OK = new Set([...TX_KEYS, 'sig', 'id', 'hash']);
const TX_KEY_TEXT = TX_KEYS.map((k) => JSON.stringify(k) + ':');
const ownEnumerable = Object.prototype.propertyIsEnumerable; // exactly the keys Object.keys lists
function txCanonical(tx) {
  for (const k of Object.keys(tx)) if (!TX_KEY_OK.has(k)) return canonical(stripSig(tx));
  let s = '{';
  let first = true;
  for (let i = 0; i < TX_KEYS.length; i++) {
    const k = TX_KEYS[i];
    if (!ownEnumerable.call(tx, k)) continue;
    const x = tx[k];
    if (x === undefined) continue;
    if (!first) s += ',';
    first = false;
    s += TX_KEY_TEXT[i] + canonical(x);
  }
  return s + '}';
}
// Each transaction object remembers its ID, its key check and whether its signature
// checked out, so the several checks a transaction goes through don't redo the work.
// Every cached answer remembers the exact field values it was computed from (compared by
// identity, so the check costs a few pointer comparisons): if anything in the object were
// changed afterwards, the values differ and the work is simply done again.
const TX_ID = new WeakMap(); // tx -> { ks: [keys], vs: [values], id }
const TX_SIG_OK = new WeakMap(); // tx -> { id, sig, pubHex }
const TX_KEY = new WeakMap(); // tx -> { b, from, pubHex }: tx.pubKey hashes to tx.from
const TX_STATIC = new WeakMap(); // tx -> id whose content-only checks passed (see applyTx)
const SKIP_IN_ID = (k) => k === 'sig' || k === 'id' || k === 'hash';
const fieldSnap = (tx) => {
  const ks = [];
  const vs = [];
  for (const k in tx) {
    if (SKIP_IN_ID(k)) continue;
    const v = tx[k];
    ks.push(k);
    vs.push(v !== null && typeof v === 'object' ? { j: JSON.stringify(v) } : v); // objects compared by content
  }
  return { ks, vs };
};
const sameFields = (tx, c) => {
  const { ks, vs } = c;
  let i = 0;
  for (const k in tx) {
    if (SKIP_IN_ID(k)) continue;
    if (i >= ks.length || ks[i] !== k) return false;
    const v = tx[k];
    const w = vs[i];
    if (v !== null && typeof v === 'object') {
      if (w === null || typeof w !== 'object' || JSON.stringify(v) !== w.j) return false;
    } else if (v !== w) return false;
    i++;
  }
  return i === ks.length;
};
const txId = (tx) => {
  const c = TX_ID.get(tx);
  if (c && sameFields(tx, c)) return c.id;
  const snap = fieldSnap(tx);
  const id = C.hashHex(txCanonical(tx));
  TX_ID.set(tx, { ks: snap.ks, vs: snap.vs, id });
  return id;
};
/** A tx's own public key, checked against its sender address once per tx object. */
function ownKey(tx, v2) {
  const c = TX_KEY.get(tx);
  if (c && c.b === tx.pubKey && c.from === tx.from) return c.pubHex;
  const pub = decodeBin(tx.pubKey, v2);
  if (C.addressFromPub(pub) !== tx.from) throw new Error('pubKey does not match sender');
  const pubHex = C.toHex(pub);
  TX_KEY.set(tx, { b: tx.pubKey, from: tx.from, pubHex });
  return pubHex;
}
/**
 * Record a signature check done on a worker thread (see core/sig-check.js), so the chain's
 * own check of this tx object is free. The record names the exact ID, signature text and
 * key it covers; applyTx only uses it when all three still match.
 */
function markTxVerified(tx, id, pubHex, ownKeyB64) {
  if (ownKeyB64 !== undefined) TX_KEY.set(tx, { b: ownKeyB64, from: tx.from, pubHex });
  TX_SIG_OK.set(tx, { id, sig: tx.sig, pubHex });
}
/** The header is the block without txs, signatures and its own commit. */
const headerOf = (b) => {
  const { txs, txIds, sig, hash, id, commit, vals, _txn, ...h } = b;
  return h;
}; // _txn: local tx count, never hashed
const blockHash = (b) => C.hashHex(canonical(b.height === 0 ? stripSig({ ...b, commit: undefined }) : headerOf(b)));
const txRootOf = (txs) => M.root(txs.map((t) => M.leafHash(txId(t))));

/* ------------------------------------------------------------------ votes */
const VOTE_TYPES = ['prevote', 'precommit'];
function voteBytes(chainId, height, round, type, hash) {
  return C.hash(canonical({ c: chainId, h: height, r: round, t: type, x: hash || 'nil' }));
}
function signVote(signer, chainId, height, round, type, hash) {
  return {
    type,
    height,
    round,
    hash: hash || null,
    validator: signer.address,
    sig: C.toHex(C.provider().dsa.sign(signer.secretKey, voteBytes(chainId, height, round, type, hash))),
  };
}
function verifyVote(pubHex, chainId, v) {
  if (!pubHex || !v || typeof v.sig !== 'string' || !HEX_RE.test(v.sig)) return false;
  return verifySig(C.fromHex(pubHex), voteBytes(chainId, v.height, v.round, v.type, v.hash), C.fromHex(v.sig));
}

/* ------------------------------------------------------------------ service receipts
 * When a tunnel ends, the CUSTOMER signs a receipt for the webhost that served it.
 * Webhosts submit receipts in a service_claim tx; each epoch's webhost pool is paid
 * out by them: every eligible customer is worth one equal share per epoch, split
 * across the webhosts it used. */
const receiptBytes = (r) =>
  C.hash(canonical({ t: 'umbra-receipt', c: r.chainId, h: r.host, u: r.client, s: r.sid, e: r.epoch, b: r.bytes }));
function signReceipt(wallet, { chainId, host, sid, epoch, bytes }) {
  const r = { chainId, host, client: wallet.address, clientPub: C.toHex(wallet.publicKey), sid, epoch, bytes };
  r.sig = C.toHex(C.provider().dsa.sign(wallet.secretKey, receiptBytes(r)));
  return r;
}
function verifyReceipt(r, chainId) {
  if (
    !r ||
    r.chainId !== chainId ||
    !ADDR_RE.test(r.host) ||
    typeof r.sid !== 'string' ||
    !/^[0-9a-f]{32}$/.test(r.sid)
  )
    return false;
  if (!Number.isInteger(r.epoch) || r.epoch < 0 || !Number.isInteger(r.bytes) || r.bytes < 0) return false;
  if (typeof r.clientPub !== 'string' || !HEX_RE.test(r.clientPub) || typeof r.sig !== 'string' || !HEX_RE.test(r.sig))
    return false;
  if (C.addressFromPub(C.fromHex(r.clientPub)) !== r.client || r.client === r.host) return false;
  return verifySig(C.fromHex(r.clientPub), receiptBytes(r), C.fromHex(r.sig));
}
const epochOf = (height, P) => Math.floor(height / P.serviceEpoch);

/**
 * A validator set: { stakes: Map addr->stake, pubkeys: Map addr->pubHex, total }.
 * checkCommit returns the set of signers if they hold > 2/3 of the stake, else throws.
 */
function checkCommit(vs, chainId, height, hash, commit) {
  if (
    !commit ||
    !Number.isInteger(commit.round) ||
    commit.round < 0 ||
    !Array.isArray(commit.sigs) ||
    commit.sigs.length > 1000
  )
    throw new Error('missing commit');
  const signers = new Set();
  let power = 0;
  for (const { v, s } of commit.sigs) {
    if (signers.has(v) || !vs.stakes.has(v)) continue;
    const vote = { type: 'precommit', height, round: commit.round, hash, validator: v, sig: s };
    if (verifyVote(vs.pubkeys.get(v), chainId, vote)) {
      signers.add(v);
      power += vs.stakes.get(v);
    }
  }
  if (!(power * 3 > vs.total * 2)) throw new Error('commit lacks 2/3 of stake');
  return signers;
}

/* ------------------------------------------------------------------ state */
const ACCOUNT_MAPS = ['balances', 'stakes', 'nonces', 'pubkeys', 'proposed', 'missed', 'jailed'];
const KEYED_MAPS = { webhosts: 'w:', sites: 's:', locks: 'l:' };
const STATE_MAPS = [...ACCOUNT_MAPS, ...Object.keys(KEYED_MAPS)];
const SUM_MAPS = new Set(['balances', 'stakes']); // running totals for the supply check
const leafPrefix = (k) => KEYED_MAPS[k] || 'a:';
const SINGLE_LEAVES = ['x:unbonding', 'x:slashed', 'x:service'];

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
    this.unbonding = []; // {address, amount, release}
    this.slashed = new Set(); // "validator:height:round:type" already punished
    this.service = {}; // epoch -> {pool, clients: {addr: [hosts]}, sids: {sid: 1}}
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
    if (key === 'x:unbonding') return this.unbonding.length ? this.unbonding : undefined;
    if (key === 'x:slashed') return this.slashed.size ? [...this.slashed].sort() : undefined;
    if (key === 'x:service') return Object.keys(this.service).length ? this.service : undefined;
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
    if (Object.keys(this.service).length) out.push(['x:service', this.service]);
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

  totalSupply() {
    let t = this.balances.sum + this.stakes.sum; // running totals, kept exactly (integers < 2^53)
    for (const u of this.unbonding) t += u.amount;
    for (const e of Object.values(this.service)) t += e.pool;
    return t;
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
const verifyStateProof = (stateRoot, item) =>
  item && Array.isArray(item.proof) && M.verify(M.leafHash(canonical([item.key, item.value])), item.proof, stateRoot);

/* ------------------------------------------------------------------ txs */
function validateUrl(u) {
  try {
    const x = new URL(u);
    return (x.protocol === 'https:' || x.protocol === 'http:') && u.length <= 200 && !x.username && !x.password;
  } catch (_) {
    return false;
  }
}

function checkEvidence(state, chainId, ev, height) {
  const { a, b } = ev || {};
  if (!a || !b) throw new Error('evidence needs two votes');
  if (a.validator !== b.validator || a.height !== b.height || a.round !== b.round || a.type !== b.type)
    throw new Error('votes are not for the same slot');
  if (!VOTE_TYPES.includes(a.type)) throw new Error('bad vote type');
  if ((a.hash || null) === (b.hash || null)) throw new Error('votes agree; no double-sign');
  if (!(a.height <= height && a.height >= height - PARAMS.EVIDENCE_MAX_AGE)) throw new Error('evidence too old');
  const pub = state.pubkeys.get(a.validator);
  if (!verifyVote(pub, chainId, a) || !verifyVote(pub, chainId, b)) throw new Error('evidence signature invalid');
  const key = `${a.validator}:${a.height}:${a.round}:${a.type}`;
  if (state.slashed.has(key)) throw new Error('already slashed for this');
  return { offender: a.validator, key };
}

/**
 * A pay-ledger epoch this state may change in place. A copy made by State.clone() shares
 * the epoch's client and receipt lists with the state it was copied from; they are copied
 * here, once, before the first change. States not made by clone() own everything.
 */
function serviceEpochForWrite(state, ep) {
  const key = String(ep);
  let L = state.service[key];
  if (!L) {
    L = state.service[key] = { pool: 0, clients: {}, sids: {} };
    if (state._svcOwn) state._svcOwn.add(key);
    return L;
  }
  if (state._svcOwn && !state._svcOwn.has(key)) {
    const clients = {};
    for (const c of Object.keys(L.clients)) clients[c] = L.clients[c].slice();
    L.clients = clients;
    L.sids = { ...L.sids };
    state._svcOwn.add(key);
  }
  return L;
}

const WG_KEY_RE = /^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$/; // 32-byte base64 WireGuard public key

/**
 * allowPruned: the transaction comes from a finalized block whose commit has already been
 * checked, and its signature may have been removed to save space (see storage/blockstore).
 * Never set for new proposals or the mempool.
 */
function applyTx(state, tx, height, chainId, P = DEFAULT_PARAMS, allowPruned = false) {
  // Every check comes before any change to `state`: a tx that throws leaves it untouched.
  const id = txId(tx);
  if (tx.id && tx.id !== id) throw new Error('tx id mismatch');
  if (tx.v !== undefined && tx.v !== TX_VERSION) throw new Error('unknown tx version');
  const v2 = tx.v === TX_VERSION;
  const pruned = tx.sig === undefined && allowPruned;
  if ((!pruned && typeof tx.sig !== 'string') || (!v2 && typeof tx.pubKey !== 'string')) throw new Error('unsigned tx');
  if (tx.chainId !== chainId) throw new Error('tx for another chain');
  // Checks that depend only on the transaction's own content run once per content: the
  // record is tied to its ID, which changes if any field does (signatures aside, and
  // those are checked separately below).
  if (TX_STATIC.get(tx) !== id) {
    if (!ADDR_RE.test(tx.from)) throw new Error('bad sender');
    // room for post-quantum keys and signatures carried in data: a webhost's ML-KEM key is
    // 2,368 hex characters, an ML-DSA signature 6,618
    const extra =
      tx.type === 'evidence'
        ? 16384
        : tx.type === 'service_claim'
          ? 320 * 1024
          : tx.type === 'register_webhost'
            ? 4096
            : tx.type === 'multi_transfer'
              ? 48 * 1024
              : 0;
    if (tx.data !== undefined && JSON.stringify(tx.data).length > PARAMS.MAX_TX_DATA_BYTES + extra)
      throw new Error('tx data too large');
    if (tx.type === 'transfer' && !ADDR_RE.test(tx.to)) throw new Error('bad recipient');
    TX_STATIC.set(tx, id);
  }
  if (tx.nonce !== state.nonce(tx.from) + 1) throw new Error(`bad nonce (expected ${state.nonce(tx.from) + 1})`);
  let pubHex;
  if (tx.pubKey !== undefined)
    pubHex = ownKey(tx, v2); // checked once per tx object
  else {
    pubHex = state.pubkeys.get(tx.from);
    if (!pubHex) throw new Error('the first transaction from an address must include its public key');
  }
  if (!pruned) {
    const ok = TX_SIG_OK.get(tx);
    if (!(ok && ok.id === id && ok.sig === tx.sig && ok.pubHex === pubHex)) {
      // decode only when the signature really has to be checked
      if (!verifySig(C.fromHex(pubHex), C.fromHex(id), decodeBin(tx.sig, v2))) throw new Error('bad signature');
      TX_SIG_OK.set(tx, { id, sig: tx.sig, pubHex }); // same contents, signature and key: skip next time
    }
  }
  if (!Number.isSafeInteger(tx.fee) || tx.fee < PARAMS.MIN_FEE) throw new Error('fee too low');
  const amt = tx.amount || 0;
  if (!Number.isSafeInteger(amt) || amt < 0) throw new Error('bad amount');
  if (state.bal(tx.from) < tx.fee) throw new Error('insufficient balance for fee');

  switch (tx.type) {
    case 'transfer': // its recipient address was checked with the content-only checks above
      if (amt <= 0 || state.bal(tx.from) < amt + tx.fee) throw new Error('insufficient balance');
      if (state.bal(tx.from) - amt - tx.fee < state.locked(tx.from, height))
        throw new Error(
          `amount exceeds unlocked balance (${state.locked(tx.from, height) / DECIMALS} UMB still vesting)`,
        );
      state.add(tx.from, -amt);
      state.add(tx.to, amt);
      break;
    case 'multi_transfer': {
      // a batch payment: one signature for up to MAX_BATCH_OUTPUTS recipients (signatures are
      // ~95% of a transfer's bytes and most of its checking cost, so this is where they are
      // shared); every check comes before any change, as everywhere in applyTx
      const d = tx.data;
      const outs = d && d.outputs;
      if (!d || typeof d !== 'object' || Object.keys(d).length !== 1 || !Array.isArray(outs))
        throw new Error('a batch payment needs data.outputs: [[address, amount], ...]');
      if (outs.length < 2 || outs.length > PARAMS.MAX_BATCH_OUTPUTS)
        throw new Error(`a batch payment has 2 to ${PARAMS.MAX_BATCH_OUTPUTS} recipients`);
      if (amt !== 0) throw new Error('a batch payment carries its amounts in its outputs');
      const minFee = PARAMS.MIN_FEE * Math.ceil(outs.length / PARAMS.BATCH_OUTPUTS_PER_FEE);
      if (tx.fee < minFee)
        throw new Error(`fee too low for ${outs.length} recipients (at least ${minFee / DECIMALS} UMB)`);
      const seen = new Set();
      let total = 0;
      for (const o of outs) {
        if (
          !Array.isArray(o) ||
          o.length !== 2 ||
          typeof o[0] !== 'string' ||
          !ADDR_RE.test(o[0]) ||
          !Number.isSafeInteger(o[1]) ||
          o[1] <= 0
        )
          throw new Error('bad batch output (each is [address, amount > 0])');
        if (seen.has(o[0])) throw new Error('the same recipient twice in one batch');
        seen.add(o[0]);
        total += o[1];
      }
      if (!Number.isSafeInteger(total) || state.bal(tx.from) < total + tx.fee) throw new Error('insufficient balance');
      if (state.bal(tx.from) - total - tx.fee < state.locked(tx.from, height))
        throw new Error(
          `amount exceeds unlocked balance (${state.locked(tx.from, height) / DECIMALS} UMB still vesting)`,
        );
      state.add(tx.from, -total);
      for (const [to, a] of outs) state.add(to, a);
      break;
    }
    case 'stake':
      if (amt <= 0 || state.bal(tx.from) < amt + tx.fee) throw new Error('insufficient balance');
      state.add(tx.from, -amt);
      state.stakes.set(tx.from, state.stake(tx.from) + amt);
      break;
    case 'unstake':
      if (amt <= 0 || state.stake(tx.from) < amt) throw new Error('not enough staked');
      state.stakes.set(tx.from, state.stake(tx.from) - amt);
      state.unbonding.push({ address: tx.from, amount: amt, release: height + PARAMS.UNBONDING_BLOCKS });
      if (state.stake(tx.from) < PARAMS.MIN_WEBHOST_STAKE) state.webhosts.delete(tx.from);
      break;
    case 'register_webhost': {
      if (state.stake(tx.from) < PARAMS.MIN_WEBHOST_STAKE) throw new Error('webhost requires 100,000 UMB staked');
      const d = tx.data || {};
      if (typeof d.endpoint !== 'string' || d.endpoint.length > 100) throw new Error('bad endpoint');
      if (typeof d.kemPub !== 'string' || !HEX_RE.test(d.kemPub)) throw new Error('bad KEM key');
      const w = { endpoint: d.endpoint, kemPub: d.kemPub, since: height };
      if (d.wg !== undefined) {
        if (
          !d.wg ||
          typeof d.wg.port !== 'number' ||
          !Number.isInteger(d.wg.port) ||
          d.wg.port < 1 ||
          d.wg.port > 65535
        )
          throw new Error('bad WireGuard port');
        w.wg = { port: d.wg.port };
      }
      state.webhosts.set(tx.from, w);
      break;
    }
    case 'register_site': {
      if (!state.webhosts.has(tx.from)) throw new Error('only registered webhosts may list sites');
      const url = tx.data && tx.data.url;
      if (!validateUrl(url)) throw new Error('bad url');
      if (state.sites.size >= PARAMS.MAX_SITES) throw new Error('site registry full');
      state.sites.set(url, { addedBy: tx.from, height });
      break;
    }
    case 'evidence': {
      const { offender, key } = checkEvidence(state, chainId, tx.data, height);
      const penalty = Math.floor((state.stake(offender) * PARAMS.SLASH_PERCENT) / 100);
      state.stakes.set(offender, state.stake(offender) - penalty);
      state.add(RESERVE_ADDRESS, penalty);
      state.eject(offender, height);
      state.jailed.delete(offender);
      state.slashed.add(key);
      break;
    }
    case 'service_claim': {
      if (!state.webhosts.has(tx.from)) throw new Error('only registered webhosts can claim service');
      const rs = tx.data && tx.data.receipts;
      if (!Array.isArray(rs) || !rs.length || rs.length > P.maxReceiptsPerClaim)
        throw new Error(`claim 1 to ${P.maxReceiptsPerClaim} receipts`);
      const cur = epochOf(height, P);
      const minBal = Math.round(P.receiptMinBalanceUmb * DECIMALS);
      const inClaim = new Set();
      for (const r of rs) {
        // check everything first...
        if (!verifyReceipt(r, chainId)) throw new Error('invalid receipt signature');
        if (r.host !== tx.from) throw new Error('receipt is for another webhost');
        if (!(r.epoch === cur || (r.epoch === cur - 1 && height % P.serviceEpoch < P.serviceGrace)))
          throw new Error('receipt epoch is closed');
        if (state.bal(r.client) + state.stake(r.client) < minBal)
          throw new Error(`customer wallet holds less than ${P.receiptMinBalanceUmb} UMB`);
        const seen = state.service[r.epoch];
        if ((seen && seen.sids[r.sid]) || inClaim.has(r.epoch + ':' + r.sid))
          throw new Error('receipt already claimed');
        inClaim.add(r.epoch + ':' + r.sid);
      }
      for (const r of rs) {
        // ...then record
        const L = serviceEpochForWrite(state, r.epoch);
        L.sids[r.sid] = 1;
        const hosts = L.clients[r.client] || (L.clients[r.client] = []);
        if (!hosts.includes(r.host)) hosts.push(r.host);
      }
      break;
    }
    case 'unjail': {
      const until = state.jailed.get(tx.from);
      if (until === undefined) throw new Error('not jailed');
      if (height < until) throw new Error(`still jailed until block ${until}`);
      state.jailed.delete(tx.from);
      break;
    }
    default:
      throw new Error('unknown tx type');
  }
  state.add(tx.from, -tx.fee);
  state.nonces.set(tx.from, tx.nonce);
  if (!state.pubkeys.has(tx.from)) state.pubkeys.set(tx.from, pubHex);
  return tx.fee;
}

/**
 * Sign a transaction. Pass `withPubKey: false` once the chain already knows the
 * sender's key (any earlier transaction from the address has been included); the
 * default includes it, which is always accepted.
 */
function signTx(unsigned, keypair, chainId, { withPubKey = true } = {}) {
  const tx = {
    ...unsigned,
    v: TX_VERSION,
    chainId,
    from: keypair.address,
    timestamp: unsigned.timestamp || Date.now(),
  };
  if (withPubKey) tx.pubKey = toB64(keypair.publicKey);
  const id = txId(tx);
  tx.sig = toB64(C.provider().dsa.sign(keypair.secretKey, C.fromHex(id)));
  tx.id = id;
  return tx;
}
// A transaction's size for the block limit: its binary size, the bytes that actually travel
// between nodes (txcodec), or its JSON size if it has no binary form (older formats).
const TX_SIZE = new WeakMap();
/** A transaction's weight towards the block limit: one per payment it makes. */
const txWeight = (tx) =>
  tx && tx.type === 'multi_transfer' && tx.data && Array.isArray(tx.data.outputs)
    ? Math.max(1, tx.data.outputs.length)
    : 1;
const txBytes = (tx) => {
  let n = TX_SIZE.get(tx);
  if (n === undefined) {
    const b = encodeTx(tx);
    n = b ? b.length : JSON.stringify(tx).length;
    TX_SIZE.set(tx, n);
  }
  return n;
};

/**
 * Block building: the mempool as one queue per sender (nonce order), in a binary heap keyed
 * by each queue's next transaction: higher fee first, then the lower nonce (equal fees go
 * nonce level by nonce level across senders, as before), then the sender seen first.
 */
class SenderHeap {
  static of(txs) {
    const by = new Map();
    let seq = 0;
    for (const tx of txs) {
      let e = by.get(tx.from);
      if (!e) by.set(tx.from, (e = { q: [], i: 0, seq: seq++ }));
      e.q.push(tx);
    }
    const h = new SenderHeap();
    for (const e of by.values()) {
      if (e.q.length > 1) e.q.sort((a, b) => a.nonce - b.nonce || b.fee - a.fee);
      h.a.push(e);
    }
    for (let i = (h.a.length >> 1) - 1; i >= 0; i--) h._down(i);
    return h;
  }
  constructor() {
    this.a = [];
  }
  get size() {
    return this.a.length;
  }
  top() {
    return this.a[0];
  }
  /** The top queue's next transaction changed. */
  changedTop() {
    this._down(0);
  }
  pop() {
    const last = this.a.pop();
    if (this.a.length) {
      this.a[0] = last;
      this._down(0);
    }
  }
  static better(a, b) {
    const x = a.q[a.i];
    const y = b.q[b.i];
    return x.fee > y.fee || (x.fee === y.fee && (x.nonce < y.nonce || (x.nonce === y.nonce && a.seq < b.seq)));
  }
  _down(i) {
    const a = this.a;
    const n = a.length;
    for (;;) {
      const l = 2 * i + 1;
      let m = i;
      if (l < n && SenderHeap.better(a[l], a[m])) m = l;
      if (l + 1 < n && SenderHeap.better(a[l + 1], a[m])) m = l + 1;
      if (m === i) return;
      const t = a[i];
      a[i] = a[m];
      a[m] = t;
      i = m;
    }
  }
}

/* ------------------------------------------------------------------ PoS */
function selectProposer(state, prevHash, height, round = 0) {
  const vals = state.validators();
  if (!vals.length) return null;
  const total = state.stakeTotalBig ? state.stakeTotalBig() : vals.reduce((t, [, s]) => t + BigInt(s), 0n);
  let r = BigInt('0x' + C.hashHex(`${prevHash}:${height}:${round}`)) % total;
  for (const [addr, s] of vals) {
    if (r < BigInt(s)) return addr;
    r -= BigInt(s);
  }
  return vals[vals.length - 1][0];
}
const isQuorum = (part, total) => part * 3 > total * 2;

/* ------------------------------------------------------------------ storage */
/** In-memory block store (tests, light use). The file-backed one is src/storage/blockstore.js. */
class MemoryStore {
  constructor() {
    this.blocks = [];
  }
  count() {
    return this.blocks.length;
  }
  get(h) {
    return this.blocks[h] || null;
  }
  getHeader(h) {
    const b = this.blocks[h];
    return b ? headerWithCount(b) : null;
  }
  getRaw(h) {
    const b = this.blocks[h];
    return b ? require('../storage/blockcodec').blockRecord(b) : null;
  }
  append(b) {
    if (b.height !== this.blocks.length) throw new Error('store out of order');
    this.blocks.push(b);
  }
}
/** A block without its transactions, with txCount (cheap to keep and to send). */
function headerWithCount(b) {
  const { txs, ...rest } = b;
  rest._txn = Array.isArray(txs) ? txs.length : rest.txCount || 0; // local only: headerOf() strips it, so hashes never change
  return rest;
}

/* ------------------------------------------------------------------ chain */
class Chain {
  /**
   * store    : block store; if empty, genesis is written into it
   * snapshot : optional {state, prevVals, height} to resume from instead of genesis
   */
  constructor(genesis, { store = new MemoryStore(), snapshot = null } = {}) {
    this.genesis = genesis;
    this.chainId = genesis.chainId;
    this.params = { ...DEFAULT_LIVENESS, ...(genesis.params || {}) };
    const P = this.params;
    if (!Number.isInteger(P.stakingRewardPercent) || P.stakingRewardPercent < 0 || P.stakingRewardPercent > 100)
      throw new Error('stakingRewardPercent must be a whole number 0-100');
    if (
      !Number.isInteger(P.serviceEpoch) ||
      P.serviceEpoch < 2 ||
      !Number.isInteger(P.serviceGrace) ||
      P.serviceGrace < 0 ||
      P.serviceGrace >= P.serviceEpoch
    )
      throw new Error('bad service epoch settings');
    if (
      !Number.isInteger(P.livenessWindow) ||
      P.livenessWindow < 2 ||
      !(P.receiptMinBalanceUmb >= 0) ||
      !(P.maxReceiptsPerClaim >= 1 && P.maxReceiptsPerClaim <= 50)
    )
      throw new Error('bad network params');
    if (P.stateTree !== undefined && P.stateTree !== 1 && P.stateTree !== 2)
      throw new Error('stateTree must be 1 or 2');
    // Block capacity is a network rule (every validator must use the same), so it lives in
    // genesis. Defaults: 25,000 payments and 80 MB of transactions per block, so 5,000+
    // transactions a second fit with either signature set at 4 s blocks (about 23,600
    // ML-DSA-65 transfers or 25,000 ML-DSA-44 ones). At full load each validator then needs
    // about 20 MB/s in and out; bigger blocks raise that in proportion, so the bounds stop a
    // network from asking for the impossible.
    this.maxBlockTxBytes = P.maxBlockTxBytes ?? MAX_BLOCK_TX_BYTES;
    this.maxTxsPerBlock = P.maxTxsPerBlock ?? PARAMS.MAX_TXS_PER_BLOCK;
    if (
      !Number.isInteger(this.maxBlockTxBytes) ||
      this.maxBlockTxBytes < 1024 * 1024 ||
      this.maxBlockTxBytes > 128 * 1024 * 1024
    )
      throw new Error('maxBlockTxBytes must be 1-128 MB');
    if (!Number.isInteger(this.maxTxsPerBlock) || this.maxTxsPerBlock < 100 || this.maxTxsPerBlock > 50_000)
      throw new Error('maxTxsPerBlock must be 100-50,000');
    this.maxMempool = Math.max(PARAMS.MAX_MEMPOOL, 2 * this.maxTxsPerBlock); // room for two full blocks
    const treeV2 = P.stateTree === 2;
    this.store = store;
    this.mempool = new Map();
    this.cache = new Map();
    this.prevVals = null;
    this.state = new State();
    this.state.treeV2 = treeV2;
    this._applyGenesis(genesis);
    if (store.count() === 0) store.append(genesis);
    else if (store.get(0).hash !== genesis.hash) throw new Error('stored chain belongs to a different genesis');
    if (snapshot) {
      this.state = State.fromJSON(snapshot.state, treeV2);
      this.prevVals = snapshot.prevVals ? valSetFromList(snapshot.prevVals) : null;
      const b = store.get(this.state.height);
      if (!b || b.hash !== this.state.lastHash) throw new Error('snapshot does not match stored blocks');
      if (this.state.root() !== b.stateRoot) throw new Error('snapshot state root mismatch');
    }
    if (treeV2) this.state.root(); // build the tree once; later blocks only update it
    this._tip = store.get(this.state.height);
  }

  static buildGenesis({ chainId, timestamp, founder, founderPubKey, bootstrap, sites, params, founderLock }) {
    if (!bootstrap.length) throw new Error('need at least one genesis validator');
    const each = Math.floor(PARAMS.BOOTSTRAP_TOTAL / bootstrap.length);
    const g = {
      height: 0,
      chainId,
      timestamp,
      prevHash: '0'.repeat(64),
      founder,
      founderPubKey: founderPubKey || null,
      reserve: RESERVE_ADDRESS,
      bootstrap: bootstrap.map((b, i) => ({
        address: b.address,
        pubKey: b.pubKey,
        stake: b.stake || (i === 0 ? PARAMS.BOOTSTRAP_TOTAL - each * (bootstrap.length - 1) : each),
        webhost: b.webhost,
      })),
      // New networks use the incremental state tree; a genesis saved before it existed keeps the old one.
      sites,
      params: { stateTree: 2, ...(params || {}) },
      founderLock: founderLock || undefined,
      txs: [],
    };
    g.hash = blockHash(g);
    return g;
  }

  _applyGenesis(g) {
    const s = this.state;
    s.add(g.founder, PARAMS.FOUNDER_ALLOCATION);
    if (g.founderPubKey) {
      if (C.addressFromPub(C.fromHex(g.founderPubKey)) !== g.founder) throw new Error('founder key mismatch');
      s.pubkeys.set(g.founder, g.founderPubKey);
    }
    let staked = 0;
    for (const b of g.bootstrap) {
      if (C.addressFromPub(C.fromHex(b.pubKey)) !== b.address) throw new Error('bootstrap key mismatch');
      s.stakes.set(b.address, s.stake(b.address) + b.stake);
      s.pubkeys.set(b.address, b.pubKey);
      staked += b.stake;
      if (b.webhost) s.webhosts.set(b.address, { ...b.webhost, since: 0 });
    }
    if (staked !== PARAMS.BOOTSTRAP_TOTAL) throw new Error('bootstrap stake must total 40,000,000 UMB');
    if (g.founderLock) {
      const { amount, endHeight } = g.founderLock;
      if (
        !Number.isSafeInteger(amount) ||
        amount <= 0 ||
        amount > PARAMS.FOUNDER_ALLOCATION ||
        !Number.isSafeInteger(endHeight) ||
        endHeight < 1
      )
        throw new Error('bad founder lock');
      s.locks.set(g.founder, { amount, endHeight });
    }
    s.add(RESERVE_ADDRESS, PARAMS.TOTAL_SUPPLY - PARAMS.FOUNDER_ALLOCATION - staked);
    for (const url of g.sites) s.sites.set(url, { addedBy: 'genesis', height: 0 });
    if (s.totalSupply() !== PARAMS.TOTAL_SUPPLY) throw new Error('genesis supply mismatch');
    if (blockHash(g) !== g.hash) throw new Error('genesis hash mismatch');
    s.height = 0;
    s.lastHash = g.hash;
  }

  get height() {
    return this.state.height;
  }
  get tip() {
    return this._tip;
  }
  getBlock(h) {
    return h === this.height ? this._tip : this.store.get(h);
  }
  /** A block without its transactions: reads only the header from disk. */
  getHeader(h) {
    if (h === this.height) {
      if (!this._tipHeader || this._tipHeader.hash !== this._tip.hash) this._tipHeader = headerWithCount(this._tip);
      return this._tipHeader;
    }
    return this.store.getHeader ? this.store.getHeader(h) : this.store.get(h) && headerWithCount(this.store.get(h));
  }
  /** One transaction of a stored block, without reading the whole block (when the store can). */
  getTx(h, i) {
    if (h === this.height) return this._tip.txs[i] || null;
    if (this.store.getTx) return this.store.getTx(h, i);
    const b = this.store.get(h);
    return (b && b.txs[i]) || null;
  }
  /** The stored form of a block (binary or JSON), for peers catching up. */
  getRaw(h) {
    return this.store.getRaw ? this.store.getRaw(h) : null;
  }
  recent(n) {
    const out = [];
    for (let h = this.height; h >= 0 && out.length < n; h--) out.push(this.getBlock(h));
    return out;
  }
  recentHeaders(n) {
    const out = [];
    for (let h = this.height; h >= 0 && out.length < n; h--) out.push(this.getHeader(h));
    return out;
  }
  expectedProposer(round = 0) {
    return selectProposer(this.state, this.state.lastHash, this.state.height + 1, round);
  }
  totalStake() {
    return this.state.valSet().total;
  }
  validatorPub(addr) {
    return this.state.pubkeys.get(addr);
  }

  /** Run a block against a copy of state. */
  _execute(block, base, allowPruned = false) {
    const s = this._beginBlock(block, base);
    let fees = 0;
    for (const tx of block.txs) fees += applyTx(s, tx, block.height, this.chainId, this.params, allowPruned);
    return this._finishBlock(block, s, fees);
  }

  /** A copy of `base` with the start-of-block effects applied (before any transaction). */
  _beginBlock(block, base) {
    const s = base.clone();
    const h = block.height;
    s.unbonding = s.unbonding.filter((u) => {
      if (u.release <= h) {
        s.add(u.address, u.amount);
        return false;
      }
      return true;
    });
    // downtime accounting from the (hash-committed) lastCommit. Only signatures that verify
    // count as signed: checkCommit skips entries that don't, so a proposer could otherwise
    // list a validator that never signed and spare it from downtime jailing. (The checks are
    // cached from validating the commit, so this costs a hash per signature.)
    if (block.lastCommit && this.prevVals) {
      const signed = checkCommit(this.prevVals, this.chainId, h - 1, base.lastHash, block.lastCommit);
      for (const a of this.prevVals.stakes.keys())
        if (!signed.has(a) && !s.jailed.has(a)) s.missed.set(a, (s.missed.get(a) || 0) + 1);
    }
    return s;
  }

  /** The end-of-block effects (rewards, payouts, downtime), after the transactions. */
  _finishBlock(block, s, fees) {
    const h = block.height;
    const P = this.params;
    const reward = Math.min(PARAMS.BLOCK_REWARD, s.bal(RESERVE_ADDRESS));
    const toStaking = Math.floor((reward * P.stakingRewardPercent) / 100);
    const toPool = reward - toStaking;
    s.add(RESERVE_ADDRESS, -reward);
    s.add(block.proposer, toStaking + fees);
    if (toPool > 0) {
      const ep = epochOf(h, P);
      const L = s.service[ep] || serviceEpochForWrite(s, ep); // only its pool changes here: the epoch object is this copy's own
      L.pool += toPool;
    }
    s.proposed.set(block.proposer, (s.proposed.get(block.proposer) || 0) + 1);
    // pay out the epoch that closed `serviceGrace` blocks ago
    const payouts = [];
    if (h >= P.serviceEpoch + P.serviceGrace && (h - P.serviceGrace) % P.serviceEpoch === 0) {
      const ep = (h - P.serviceGrace) / P.serviceEpoch - 1;
      const L = s.service[ep];
      if (L) {
        const clients = Object.keys(L.clients).sort();
        let paid = 0;
        if (clients.length) {
          const perClient = Math.floor(L.pool / clients.length);
          const byHost = new Map();
          for (const c of clients) {
            const hosts = L.clients[c];
            const each = Math.floor(perClient / hosts.length);
            for (const host of hosts) byHost.set(host, (byHost.get(host) || 0) + each);
          }
          for (const [host, amt] of [...byHost].sort()) {
            s.add(host, amt);
            paid += amt;
            payouts.push({
              epoch: ep,
              host,
              amount: amt,
              customers: clients.filter((c) => L.clients[c].includes(host)).length,
            });
          }
        }
        s.add(RESERVE_ADDRESS, L.pool - paid); // unclaimed pool and rounding dust go back to the reserve
        delete s.service[ep];
      }
    }
    const jailedNow = [];
    if (h % P.livenessWindow === 0) {
      const maxMissed = Math.floor((P.livenessWindow * (100 - P.minSignedPercent)) / 100);
      for (const [a, m] of s.missed) {
        if (m > maxMissed && s.stake(a) > 0 && !s.jailed.has(a)) {
          const penalty = Math.floor((s.stake(a) * P.downtimeSlashBps) / 10_000);
          s.stakes.set(a, s.stake(a) - penalty);
          s.add(RESERVE_ADDRESS, penalty);
          s.jailed.set(a, h + P.jailBlocks);
          jailedNow.push({ address: a, missed: m, penalty });
        }
      }
      s.missed.clear();
    }
    s.height = h;
    s.lastHash = block.hash;
    return { state: s, reward, fees, jailedNow, payouts, toStaking, toPool };
  }

  /**
   * Build, execute and sign this validator's block in one pass: transactions are chosen
   * by applying them to the very state that becomes the block's result (start-of-block
   * effects first, exactly as validation runs them), so the block is never executed
   * again: not to finish it, not when this validator votes on it, not when it commits.
   */
  buildProposal(signer, round = 0, timestamp = Date.now()) {
    const height = this.height + 1;
    if (signer.address !== this.expectedProposer(round)) throw new Error("not this validator's turn");
    const txs = [];
    const block = {
      height,
      chainId: this.chainId,
      prevHash: this.state.lastHash,
      round,
      timestamp: Math.max(timestamp, this.tip.timestamp + 1),
      proposer: signer.address,
      proposerPub: C.toHex(signer.publicKey),
      lastCommit: height > 1 ? this.tip.commit : null,
      txRoot: '',
      txCount: 0,
      stateRoot: '',
      valHash: '',
      txs,
    };
    const s = this._beginBlock(block, this.state);
    // Highest fee first, each sender's transactions in nonce order: one queue per sender and a
    // heap of the queues by the fee of their next transaction (see SenderHeap). Linear in the
    // mempool: sorting it all and re-scanning what had to wait for an earlier nonce took one
    // pass per nonce level when fees rose with the nonce (100+ passes over 50,000 txs).
    // applyTx never half-applies, so a tx that doesn't fit leaves the state untouched.
    const heap = SenderHeap.of(this.mempool.values());
    let bytes = 0;
    let fees = 0;
    let weight = 0;
    const maxWeight = this.maxTxsPerBlock;
    const maxBytes = this.maxBlockTxBytes;
    while (heap.size && weight < maxWeight) {
      const e = heap.top();
      const tx = e.q[e.i];
      if (tx.nonce === s.nonce(tx.from) + 1) {
        const n = txBytes(tx);
        const w = txWeight(tx);
        if (bytes + n <= maxBytes && weight + w <= maxWeight) {
          try {
            fees += applyTx(s, tx, height, this.chainId, this.params);
            txs.push(tx);
            bytes += n;
            weight += w;
          } catch (_) {
            /* not valid now */
          }
        }
      }
      // this sender's next candidate: past anything now stale; it stays only if that one has
      // the nonce that comes next (a tx that didn't fit or failed blocks its later nonces)
      e.i++;
      const next = s.nonce(tx.from) + 1;
      while (e.i < e.q.length && e.q[e.i].nonce < next) e.i++;
      if (e.i < e.q.length && e.q[e.i].nonce === next) heap.changedTop();
      else heap.pop();
    }
    block.txRoot = txRootOf(txs);
    block.txCount = txs.length;
    const res = this._finishBlock(block, s, fees);
    if (res.state.totalSupply() !== PARAMS.TOTAL_SUPPLY) throw new Error('supply invariant broken');
    block.stateRoot = res.state.root();
    block.valHash = res.state.valHash();
    block.hash = blockHash(block);
    res.state.lastHash = block.hash;
    block.sig = C.toHex(C.provider().dsa.sign(signer.secretKey, C.fromHex(block.hash)));
    this._rememberValid(block, res);
    return block;
  }

  /**
   * Results of blocks already executed on the current state, by hash. A block is usually
   * checked when it is proposed and again when it commits (as a copy with the commit
   * attached), so the second check reuses the first: same hash, same header fields, the
   * very same transaction objects, same base state.
   */
  _rememberValid(block, res) {
    if (!this._validated || this._validated.base !== this.state)
      this._validated = { base: this.state, byHash: new Map() };
    const m = this._validated.byHash;
    m.set(block.hash, { block, txs: block.txs, n: block.txs.length, res });
    if (m.size > 4) m.delete(m.keys().next().value);
  }
  _validResult(block) {
    const v = this._validated;
    if (!v || v.base !== this.state || !block || typeof block.hash !== 'string') return null;
    const e = v.byHash.get(block.hash);
    if (!e || e.txs !== block.txs || e.n !== block.txs.length) return null;
    for (const k in e.block) if (k !== 'commit' && k !== 'vals' && e.block[k] !== block[k]) return null;
    for (const k in block) if (k !== 'commit' && k !== 'vals' && !(k in e.block)) return null;
    return e.res;
  }

  validateProposal(block, { now = Date.now(), checkClock = true, allowPruned = false } = {}) {
    const known = this._validResult(block);
    if (known) {
      if (checkClock && block.timestamp > now + PARAMS.MAX_CLOCK_DRIFT_MS) throw new Error('timestamp in the future');
      return known;
    }
    if (!block || block.height !== this.height + 1) throw new Error('non-sequential block');
    if (block.prevHash !== this.state.lastHash) throw new Error('prevHash mismatch');
    if (block.chainId !== this.chainId) throw new Error('wrong chain');
    if (!Number.isInteger(block.round) || block.round < 0) throw new Error('bad round');
    if (!Array.isArray(block.txs) || block.txs.length > this.maxTxsPerBlock) throw new Error('bad tx list');
    let size = 0;
    let weight = 0;
    for (const t of block.txs) {
      if (!t || typeof t !== 'object') throw new Error('bad tx list');
      size += txBytes(t);
      weight += txWeight(t);
    }
    if (size > this.maxBlockTxBytes) throw new Error('block too large'); // same measure the proposer used
    if (weight > this.maxTxsPerBlock) throw new Error('block has too many payments');
    if (blockHash(block) !== block.hash) throw new Error('block hash mismatch');
    if (txRootOf(block.txs) !== block.txRoot || block.txCount !== block.txs.length) throw new Error('txRoot mismatch');
    if (block.proposer !== this.expectedProposer(block.round)) throw new Error('wrong proposer for slot');
    const pub = C.fromHex(block.proposerPub);
    if (C.addressFromPub(pub) !== block.proposer) throw new Error('proposer key mismatch');
    if (!verifySig(pub, C.fromHex(block.hash), C.fromHex(block.sig))) throw new Error('bad block signature');
    if (block.timestamp <= this.tip.timestamp) throw new Error('timestamp not after parent');
    if (checkClock && block.timestamp > now + PARAMS.MAX_CLOCK_DRIFT_MS) throw new Error('timestamp in the future');
    if (block.height > 1) {
      if (!this.prevVals) throw new Error('previous validator set unknown');
      checkCommit(this.prevVals, this.chainId, block.height - 1, this.state.lastHash, block.lastCommit);
    } else if (block.lastCommit) throw new Error('first block has no previous commit');
    const res = this._execute(block, this.state, allowPruned === true);
    if (res.state.root() !== block.stateRoot) throw new Error('stateRoot mismatch');
    if (res.state.valHash() !== block.valHash) throw new Error('valHash mismatch');
    if (res.state.totalSupply() !== PARAMS.TOTAL_SUPPLY) throw new Error('supply invariant broken');
    this._rememberValid(block, res);
    return res;
  }

  verifyCommit(block) {
    return checkCommit(this.state.valSet(), this.chainId, block.height, block.hash, block.commit);
  }

  /** Validate + commit a block. `persist:false` is used when replaying blocks already in the store. */
  addBlock(block, opts = {}) {
    // The commit is checked first, always: a block that more than 2/3 of stake didn't sign
    // is turned away for the price of a few signature checks, before any of its (up to
    // thousands of) transactions are run. A finalized block whose transaction signatures
    // were removed (old blocks, see storage/blockstore) is accepted on the strength of that
    // commit: the validators signed this exact block after checking every signature.
    if (!block || !Array.isArray(block.txs)) throw new Error('bad tx list');
    this.verifyCommit(block);
    const pruned = block.txs.some((t) => t && t.sig === undefined);
    const res = this.validateProposal(block, { checkClock: false, ...opts, allowPruned: pruned });
    if (res.state.valHash() !== this.state.valHash())
      block.vals = res.state.validators().map(([a, st]) => [a, st, res.state.pubkeys.get(a)]);
    else delete block.vals;
    if (opts.persist !== false) this.store.append(block);
    this.prevVals = this.state.valSet(); // before the merge below: it reads the current state
    res.state.commitFork();
    this.state = res.state;
    this._tip = block;
    this._validated = null;
    for (const tx of block.txs) this.mempool.delete(tx.id);
    this._rebuildPending();
    return res;
  }

  /** Replay blocks that are already in the store (after a snapshot). */
  replayStored() {
    const n = this.store.count();
    for (let h = this.height + 1; h < n; h++) this.addBlock(this.store.get(h), { persist: false });
  }

  /** Snapshot of the current state, for fast restarts. */
  snapshot() {
    return {
      height: this.height,
      state: this.state.toJSON(),
      prevVals: this.prevVals ? [...this.prevVals.stakes].map(([a, s]) => [a, s, this.prevVals.pubkeys.get(a)]) : null,
    };
  }

  /** Devnet helper: every local validator signs at once (all keys live on one machine). */
  produceBlock(signer, localSigners, timestamp) {
    const block = this.buildProposal(signer, 0, timestamp);
    const vs = this.state.valSet();
    const sigs = [];
    for (const s of localSigners) {
      if (!s || !vs.stakes.has(s.address)) continue;
      sigs.push({ v: s.address, s: signVote(s, this.chainId, block.height, 0, 'precommit', block.hash).sig });
    }
    block.commit = { round: 0, sigs };
    return { block, res: this.addBlock(block) };
  }

  /**
   * The mempool keeps one "pending" state: the chain state with every waiting tx
   * applied in order. A new tx is checked against it directly, so accepting a tx
   * costs one tx's worth of work instead of a copy of the whole state.
   * After each block it is rebuilt once from the new state; txs that no longer fit
   * are dropped.
   */
  _pending() {
    if (!this._pend) this._rebuildPending();
    return this._pend;
  }
  _rebuildPending() {
    const s = this.state.clone({ track: false }); // its root is never computed
    const h = this.height + 1;
    const counts = new Map();
    // In the order they were accepted: each was checked against all the ones before it (a
    // payment received from another pending transaction included), and a sender's are in
    // nonce order. No sort needed; deleting the entry being visited is safe in a Map loop.
    for (const tx of this.mempool.values()) {
      try {
        applyTx(s, tx, h, this.chainId, this.params);
        counts.set(tx.from, (counts.get(tx.from) || 0) + 1);
      } catch (_) {
        this.mempool.delete(tx.id);
      }
    }
    this._pend = { state: s, height: h, counts };
    this._releaseEarly();
  }

  submitTx(tx) {
    if (!tx || typeof tx.id !== 'string') throw new Error('bad transaction');
    if (this.mempool.has(tx.id)) return tx.id;
    if (this.mempool.size >= this.maxMempool) throw new Error('mempool full, try again shortly');
    const p = this._pending();
    if ((p.counts.get(tx.from) || 0) >= PARAMS.MAX_PENDING_PER_SENDER)
      throw new Error('too many pending transactions from this sender');
    try {
      applyTx(p.state, tx, p.height, this.chainId, this.params);
    } catch (e) {
      // Gossip can deliver a sender's nonce 5 before nonce 4. Hold such txs briefly
      // and retry them when the gap fills, instead of dropping them.
      const want = p.state.nonce(tx.from) + 1;
      if (
        /^bad nonce/.test(e.message) &&
        Number.isInteger(tx.nonce) &&
        tx.nonce > want &&
        tx.nonce <= want + PARAMS.MAX_PENDING_PER_SENDER
      )
        this._holdEarly(tx);
      throw e;
    }
    p.counts.set(tx.from, (p.counts.get(tx.from) || 0) + 1);
    this.mempool.set(tx.id, tx);
    if (this.onAccept) this.onAccept(tx); // e.g. announce it to peers
    this._releaseEarly(tx.from);
    return tx.id;
  }

  /*
   * Transactions that arrived before an earlier nonce from the same sender. They are held
   * (at most EARLY_MAX, for EARLY_TTL_MS) and indexed by sender, so a sender's next
   * transaction is found directly instead of by scanning every held one.
   */
  _holdEarly(tx) {
    if (!this.early) {
      this.early = new Map();
      this.earlyBy = new Map();
    } // id -> {tx, at}; sender -> Map(nonce -> id)
    if (this.early.has(tx.id)) return;
    this.early.set(tx.id, { tx, at: Date.now() });
    let by = this.earlyBy.get(tx.from);
    if (!by) {
      by = new Map();
      this.earlyBy.set(tx.from, by);
    }
    if (!by.has(tx.nonce)) by.set(tx.nonce, tx.id);
    if (this.early.size > EARLY_MAX) this._dropEarly(this.early.keys().next().value);
  }
  _dropEarly(id) {
    const e = this.early.get(id);
    if (!e) return;
    this.early.delete(id);
    const by = this.earlyBy.get(e.tx.from);
    if (by && by.get(e.tx.nonce) === id) {
      by.delete(e.tx.nonce);
      if (!by.size) this.earlyBy.delete(e.tx.from);
    }
  }
  _releaseEarly(from) {
    if (!this.early || !this.early.size) return;
    const now = Date.now();
    if (from === undefined) {
      // after a block: clear out stale ones, then try every sender once
      for (const [id, e] of this.early) if (now - e.at > EARLY_TTL_MS) this._dropEarly(id);
      for (const f of [...this.earlyBy.keys()]) this._releaseEarly(f);
      return;
    }
    const by = this.earlyBy.get(from);
    const p = this._pend;
    while (by && by.size) {
      const id = by.get(p.state.nonce(from) + 1);
      if (id === undefined) return;
      const e = this.early.get(id);
      this._dropEarly(id);
      if (!e || now - e.at > EARLY_TTL_MS) continue;
      try {
        this.submitTx(e.tx);
      } catch (_) {
        return;
      } // no longer valid (submitTx releases the next one itself)
      return;
    }
  }

  /** Transactions from `address` waiting in the mempool (kept by submitTx, no scan). */
  pendingCount(address) {
    return (this._pend && this._pend.counts.get(address)) || 0;
  }

  nextNonce(address) {
    // the pending state has every waiting tx applied in order, so its nonce is the last one waiting
    return Math.max(this.state.nonce(address), this._pending().state.nonce(address)) + 1;
  }

  /** True once the chain (or a waiting tx) has the address's public key, so new txs can leave it out. */
  knowsKey(address) {
    return this.state.pubkeys.has(address);
  }
  /** Public key from the chain or from a waiting tx. */
  pubKeyOf(address) {
    return this.state.pubkeys.get(address) || (this._pend && this._pend.state.pubkeys.get(address));
  }

  static fromBlocks(blocks) {
    const chain = new Chain(blocks[0]);
    for (const b of blocks.slice(1)) chain.addBlock(b);
    return chain;
  }
}

module.exports = {
  Chain,
  State,
  MemoryStore,
  headerWithCount,
  PARAMS,
  DEFAULT_LIVENESS,
  DEFAULT_PARAMS,
  signReceipt,
  verifyReceipt,
  epochOf,
  DECIMALS,
  UMB,
  RESERVE_ADDRESS,
  ADDR_RE,
  WG_KEY_RE,
  signTx,
  txId,
  txBytes,
  txWeight,
  verifySig,
  markVerified,
  markTxVerified,
  txSigInputs,
  txSigJob,
  txCanonical,
  stripSig,
  decodeBin,
  TX_VERSION,
  MAX_BLOCK_TX_BYTES,
  blockHash,
  headerOf,
  txRootOf,
  canonical,
  selectProposer,
  validateUrl,
  voteBytes,
  signVote,
  verifyVote,
  checkEvidence,
  checkCommit,
  isQuorum,
  valHashOf,
  valSetFromList,
  verifyStateProof,
  __applyTx: applyTx, // for benchmarks
};
