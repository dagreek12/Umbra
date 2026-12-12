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
const { encodeTx } = require('./txcodec');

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
  MAX_TXS_PER_BLOCK: 10_000,
  MAX_SITES: 5000,
  MAX_TX_DATA_BYTES: 1024,
  MAX_MEMPOOL: 50_000,
  MAX_PENDING_PER_SENDER: 64,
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
// Measured in binary transaction size: about 4,900 transfers, ~1,200/s at one block every
// 4 s, ~4 MB/s per validator.
const MAX_BLOCK_TX_BYTES = 16 * 1024 * 1024;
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
  LEN.writeUInt32BE(pub.length, 0); LEN.writeUInt32BE(msg.length, 4); LEN.writeUInt32BE(sig.length, 8);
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
  LEN.writeUInt32BE(pub.length, 0); LEN.writeUInt32BE(msg.length, 4); LEN.writeUInt32BE(sig.length, 8);
  const k = nodeCrypto.createHash('sha256').update(LEN).update(pub).update(msg).update(sig).digest('base64');
  if (VERIFIED.size >= VERIFIED_MAX) VERIFIED.delete(VERIFIED.keys().next().value);
  VERIFIED.set(k, 1);
}
/** The (public key, message, signature) a tx's validity rests on, or null if it is malformed. */
function txSigInputs(tx, knownPub) {
  try {
    if (!tx || typeof tx.id !== 'string' || txId(tx) !== tx.id) return null;
    const v2 = tx.v === TX_VERSION;
    let pub;
    if (tx.pubKey !== undefined) {
      pub = decodeBin(tx.pubKey, v2);
      if (C.addressFromPub(pub) !== tx.from) return null;
    } else {
      const hex = knownPub(tx.from);
      if (!hex) return null;
      pub = C.fromHex(hex);
    }
    return { pub, msg: C.fromHex(tx.id), sig: decodeBin(tx.sig, v2) };
  } catch (_) { return null; }
}

/** Deterministic JSON (sorted keys) so every node hashes identical bytes. */
function canonical(v) {
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  if (v && typeof v === 'object') {
    return '{' + Object.keys(v).sort().filter((k) => v[k] !== undefined).map((k) => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
  }
  return JSON.stringify(v);
}

const stripSig = (o) => { const { sig, hash, id, ...rest } = o; return rest; };
// Each transaction object remembers its ID and whether its signature checked out, so the
// several checks a transaction goes through don't redo the work. Every cached answer is
// tied to a fingerprint of the fields it depends on: if anything in the object were
// changed afterwards, the fingerprint differs and the work is simply done again.
const TX_ID = new WeakMap(); // tx -> { fp, id }
const TX_SIG_OK = new WeakMap(); // tx -> { id, sig, pubHex }
const fpOf = (tx) => {
  let fp = '';
  for (const k of Object.keys(tx).sort()) {
    if (k === 'sig' || k === 'id') continue;
    const v = tx[k];
    fp += k + '\u0000' + (v !== null && typeof v === 'object' ? JSON.stringify(v) : String(v)) + '\u0001' + typeof v + '\u0002';
  }
  return fp;
};
const txId = (tx) => {
  const fp = fpOf(tx);
  const c = TX_ID.get(tx);
  if (c && c.fp === fp) return c.id;
  const id = C.hashHex(canonical(stripSig(tx)));
  TX_ID.set(tx, { fp, id });
  return id;
};
/** The header is the block without txs, signatures and its own commit. */
const headerOf = (b) => { const { txs, txIds, sig, hash, id, commit, vals, ...h } = b; return h; };
const blockHash = (b) => C.hashHex(canonical(b.height === 0 ? stripSig({ ...b, commit: undefined }) : headerOf(b)));
const txRootOf = (txs) => M.root(txs.map((t) => M.leafHash(txId(t))));

/* ------------------------------------------------------------------ votes */
const VOTE_TYPES = ['prevote', 'precommit'];
function voteBytes(chainId, height, round, type, hash) {
  return C.hash(canonical({ c: chainId, h: height, r: round, t: type, x: hash || 'nil' }));
}
function signVote(signer, chainId, height, round, type, hash) {
  return {
    type, height, round, hash: hash || null, validator: signer.address,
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
const receiptBytes = (r) => C.hash(canonical({ t: 'umbra-receipt', c: r.chainId, h: r.host, u: r.client, s: r.sid, e: r.epoch, b: r.bytes }));
function signReceipt(wallet, { chainId, host, sid, epoch, bytes }) {
  const r = { chainId, host, client: wallet.address, clientPub: C.toHex(wallet.publicKey), sid, epoch, bytes };
  r.sig = C.toHex(C.provider().dsa.sign(wallet.secretKey, receiptBytes(r)));
  return r;
}
function verifyReceipt(r, chainId) {
  if (!r || r.chainId !== chainId || !ADDR_RE.test(r.host) || typeof r.sid !== 'string' || !/^[0-9a-f]{32}$/.test(r.sid)) return false;
  if (!Number.isInteger(r.epoch) || r.epoch < 0 || !Number.isInteger(r.bytes) || r.bytes < 0) return false;
  if (typeof r.clientPub !== 'string' || !HEX_RE.test(r.clientPub) || typeof r.sig !== 'string' || !HEX_RE.test(r.sig)) return false;
  if (C.addressFromPub(C.fromHex(r.clientPub)) !== r.client || r.client === r.host) return false;
  return verifySig(C.fromHex(r.clientPub), receiptBytes(r), C.fromHex(r.sig));
}
const epochOf = (height, P) => Math.floor(height / P.serviceEpoch);

/**
 * A validator set: { stakes: Map addr->stake, pubkeys: Map addr->pubHex, total }.
 * checkCommit returns the set of signers if they hold > 2/3 of the stake, else throws.
 */
function checkCommit(vs, chainId, height, hash, commit) {
  if (!commit || !Number.isInteger(commit.round) || commit.round < 0 || !Array.isArray(commit.sigs) || commit.sigs.length > 1000) throw new Error('missing commit');
  const signers = new Set();
  let power = 0;
  for (const { v, s } of commit.sigs) {
    if (signers.has(v) || !vs.stakes.has(v)) continue;
    const vote = { type: 'precommit', height, round: commit.round, hash, validator: v, sig: s };
    if (verifyVote(vs.pubkeys.get(v), chainId, vote)) { signers.add(v); power += vs.stakes.get(v); }
  }
  if (!(power * 3 > vs.total * 2)) throw new Error('commit lacks 2/3 of stake');
  return signers;
}

/* ------------------------------------------------------------------ state */
const ACCOUNT_MAPS = ['balances', 'stakes', 'nonces', 'pubkeys', 'proposed', 'missed', 'jailed'];
const KEYED_MAPS = { webhosts: 'w:', sites: 's:', locks: 'l:' };
const SINGLE_LEAVES = ['x:unbonding', 'x:slashed', 'x:service'];

class State {
  constructor() {
    this.balances = new Map();
    this.stakes = new Map();
    this.nonces = new Map();
    this.pubkeys = new Map(); // address -> ML-DSA public key hex
    this.proposed = new Map(); // address -> blocks proposed
    this.missed = new Map(); // address -> blocks missed in the current liveness window
    this.jailed = new Map(); // address -> height from which unjail is allowed
    this.unbonding = []; // {address, amount, release}
    this.webhosts = new Map(); // address -> {endpoint, kemPub, since, wg?}
    this.sites = new Map(); // url -> {addedBy, height}
    this.slashed = new Set(); // "validator:height:round:type" already punished
    this.locks = new Map(); // address -> {amount, endHeight}: linear vesting set at genesis
    this.service = {}; // epoch -> {pool, clients: {addr: [hosts]}, sids: {sid: 1}}
    this.height = -1;
    this.lastHash = '0'.repeat(64);
    this.treeV2 = false; // genesis.params.stateTree === 2: incremental bucketed tree
    this._t = null; // incremental tree, correct except for keys in _dirty
    this._dirty = new Set();
    this._track();
  }

  /** Record which leaves change, so the incremental tree only rehashes those. */
  _track() {
    const dirty = this._dirty;
    const watch = (map, prefix) => {
      map.set = (k, v) => { dirty.add(prefix + k); return Map.prototype.set.call(map, k, v); };
      map.delete = (k) => { dirty.add(prefix + k); return Map.prototype.delete.call(map, k); };
      map.clear = () => { for (const k of Map.prototype.keys.call(map)) dirty.add(prefix + k); return Map.prototype.clear.call(map); };
    };
    for (const k of ACCOUNT_MAPS) watch(this[k], 'a:');
    for (const [k, prefix] of Object.entries(KEYED_MAPS)) watch(this[k], prefix);
  }

  clone() {
    const s = new State();
    for (const k of ACCOUNT_MAPS) s[k] = new Map(this[k]);
    s.unbonding = this.unbonding.map((u) => ({ ...u }));
    s.webhosts = new Map([...this.webhosts].map(([k, v]) => [k, { ...v }]));
    s.sites = new Map([...this.sites].map(([k, v]) => [k, { ...v }]));
    s.slashed = new Set(this.slashed);
    s.locks = new Map(this.locks);
    s.service = JSON.parse(JSON.stringify(this.service));
    s.height = this.height;
    s.lastHash = this.lastHash;
    s.treeV2 = this.treeV2;
    s._t = this._t; // trees are never changed in place, so sharing is safe
    s._dirty = new Set(this._dirty);
    s._track();
    return s;
  }

  toJSON() {
    const o = {};
    for (const k of ['balances', 'stakes', 'nonces', 'pubkeys', 'proposed', 'missed', 'jailed', 'webhosts', 'sites', 'locks']) o[k] = [...this[k]];
    return { ...o, unbonding: this.unbonding, slashed: [...this.slashed], service: this.service, height: this.height, lastHash: this.lastHash };
  }

  static fromJSON(o, treeV2 = false) {
    const s = new State();
    for (const k of ['balances', 'stakes', 'nonces', 'pubkeys', 'proposed', 'missed', 'jailed', 'webhosts', 'sites', 'locks']) s[k] = new Map(o[k] || []);
    s.unbonding = o.unbonding || [];
    s.slashed = new Set(o.slashed || []);
    s.service = o.service || {};
    s.height = o.height; s.lastHash = o.lastHash;
    s.treeV2 = treeV2;
    s._track();
    return s;
  }

  bal(a) { return this.balances.get(a) || 0; }
  /** Amount still locked by vesting at `height` (linear from genesis to endHeight). */
  locked(a, height) {
    const l = this.locks.get(a);
    if (!l || height >= l.endHeight) return 0;
    return Math.ceil(l.amount * (l.endHeight - height) / l.endHeight);
  }
  stake(a) { return this.stakes.get(a) || 0; }
  nonce(a) { return this.nonces.get(a) || 0; }
  add(a, n) { this.balances.set(a, this.bal(a) + n); }

  /** Value of one state leaf ("a:umb1...", "w:...", "x:service"...), undefined if absent. */
  leafValue(key) {
    const p = key.slice(0, 2);
    const a = key.slice(2);
    if (p === 'a:') {
      const v = { b: this.bal(a) || undefined, s: this.stake(a) || undefined, n: this.nonce(a) || undefined, k: this.pubkeys.get(a), p: this.proposed.get(a) || undefined, m: this.missed.get(a) || undefined, j: this.jailed.get(a) };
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
    const accts = new Set([...this.balances.keys(), ...this.stakes.keys(), ...this.nonces.keys(), ...this.pubkeys.keys(), ...this.proposed.keys(), ...this.missed.keys(), ...this.jailed.keys()]);
    const out = [];
    for (const a of accts) { const v = this.leafValue('a:' + a); if (v) out.push(['a:' + a, v]); }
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
    const leafHash = (k) => { const v = this.leafValue(k); return v === undefined ? null : M.leafHash(canonical([k, v])); };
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
    this._tree = { at: this.height + ':' + this.lastHash, leaves, lv, index, root: leaves.length ? lv[lv.length - 1][0] : M.EMPTY };
    return this._tree;
  }
  root() { return this.treeV2 ? this._syncTree().root : this._buildTree().root; }

  /** Merkle proofs for keys such as "a:umb1..." or "w:umb1..." (null where absent). */
  proofs(keys) {
    if (this.treeV2) {
      const t = this._dirty.size || !this._t ? this._syncTree() : this._t;
      return keys.map((key) => { const p = t.proof(key); return p ? { key, value: this.leafValue(key), proof: p } : null; });
    }
    const t = this._tree && this._tree.at === this.height + ':' + this.lastHash ? this._tree : this._buildTree();
    return keys.map((key) => {
      const i = t.index.get(key);
      return i === undefined ? null : { key, value: t.leaves[i][1], proof: M.proofAt(t.lv, i) };
    });
  }
  proof(key) { return this.proofs([key])[0]; }

  totalSupply() {
    let t = 0;
    for (const v of this.balances.values()) t += v;
    for (const v of this.stakes.values()) t += v;
    for (const u of this.unbonding) t += u.amount;
    for (const e of Object.values(this.service)) t += e.pool;
    return t;
  }

  validators() {
    return [...this.stakes.entries()]
      .filter(([a, s]) => s >= PARAMS.MIN_VALIDATOR_STAKE && this.pubkeys.has(a) && !this.jailed.has(a))
      .sort(([a], [b]) => (a < b ? -1 : 1));
  }

  valSet() {
    const vals = this.validators();
    return { stakes: new Map(vals), pubkeys: new Map(vals.map(([a]) => [a, this.pubkeys.get(a)])), total: vals.reduce((t, [, s]) => t + s, 0) };
  }

  valHash() { return valHashOf(this.validators().map(([a, s]) => [a, s, this.pubkeys.get(a)])); }

  eject(address, height) {
    const rest = this.stake(address);
    if (rest > 0) this.unbonding.push({ address, amount: rest, release: height + PARAMS.UNBONDING_BLOCKS });
    this.stakes.set(address, 0);
    this.webhosts.delete(address);
  }
}

/** Validator list entries are [address, stake, pubKeyHex], sorted by address. */
const valHashOf = (list) => C.hashHex(canonical(list));
const valSetFromList = (list) => ({ stakes: new Map(list.map(([a, s]) => [a, s])), pubkeys: new Map(list.map(([a, , k]) => [a, k])), total: list.reduce((t, [, s]) => t + s, 0) });
const verifyStateProof = (stateRoot, item) => item && Array.isArray(item.proof) && M.verify(M.leafHash(canonical([item.key, item.value])), item.proof, stateRoot);

/* ------------------------------------------------------------------ txs */
function validateUrl(u) {
  try {
    const x = new URL(u);
    return (x.protocol === 'https:' || x.protocol === 'http:') && u.length <= 200 && !x.username && !x.password;
  } catch (_) { return false; }
}

function checkEvidence(state, chainId, ev, height) {
  const { a, b } = ev || {};
  if (!a || !b) throw new Error('evidence needs two votes');
  if (a.validator !== b.validator || a.height !== b.height || a.round !== b.round || a.type !== b.type) throw new Error('votes are not for the same slot');
  if (!VOTE_TYPES.includes(a.type)) throw new Error('bad vote type');
  if ((a.hash || null) === (b.hash || null)) throw new Error('votes agree; no double-sign');
  if (!(a.height <= height && a.height >= height - PARAMS.EVIDENCE_MAX_AGE)) throw new Error('evidence too old');
  const pub = state.pubkeys.get(a.validator);
  if (!verifyVote(pub, chainId, a) || !verifyVote(pub, chainId, b)) throw new Error('evidence signature invalid');
  const key = `${a.validator}:${a.height}:${a.round}:${a.type}`;
  if (state.slashed.has(key)) throw new Error('already slashed for this');
  return { offender: a.validator, key };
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
  if (!ADDR_RE.test(tx.from)) throw new Error('bad sender');
  // room for post-quantum keys and signatures carried in data: a webhost's ML-KEM key is
  // 2,368 hex characters, an ML-DSA signature 6,618
  const extra = tx.type === 'evidence' ? 16384 : tx.type === 'service_claim' ? 320 * 1024 : tx.type === 'register_webhost' ? 4096 : 0;
  if (tx.data !== undefined && JSON.stringify(tx.data).length > PARAMS.MAX_TX_DATA_BYTES + extra) throw new Error('tx data too large');
  if (tx.nonce !== state.nonce(tx.from) + 1) throw new Error(`bad nonce (expected ${state.nonce(tx.from) + 1})`);
  let pub;
  let pubHex;
  if (tx.pubKey !== undefined) {
    pub = decodeBin(tx.pubKey, v2);
    if (C.addressFromPub(pub) !== tx.from) throw new Error('pubKey does not match sender');
    pubHex = C.toHex(pub);
  } else {
    pubHex = state.pubkeys.get(tx.from);
    if (!pubHex) throw new Error('the first transaction from an address must include its public key');
    pub = C.fromHex(pubHex);
  }
  const ok = TX_SIG_OK.get(tx);
  if (!pruned && !(ok && ok.id === id && ok.sig === tx.sig && ok.pubHex === pubHex)) {
    if (!verifySig(pub, C.fromHex(id), decodeBin(tx.sig, v2))) throw new Error('bad signature');
    TX_SIG_OK.set(tx, { id, sig: tx.sig, pubHex }); // same contents, signature and key: skip next time
  }
  if (!Number.isSafeInteger(tx.fee) || tx.fee < PARAMS.MIN_FEE) throw new Error('fee too low');
  const amt = tx.amount || 0;
  if (!Number.isSafeInteger(amt) || amt < 0) throw new Error('bad amount');
  if (state.bal(tx.from) < tx.fee) throw new Error('insufficient balance for fee');

  switch (tx.type) {
    case 'transfer':
      if (!ADDR_RE.test(tx.to)) throw new Error('bad recipient');
      if (amt <= 0 || state.bal(tx.from) < amt + tx.fee) throw new Error('insufficient balance');
      if (state.bal(tx.from) - amt - tx.fee < state.locked(tx.from, height)) throw new Error(`amount exceeds unlocked balance (${state.locked(tx.from, height) / DECIMALS} UMB still vesting)`);
      state.add(tx.from, -amt);
      state.add(tx.to, amt);
      break;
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
        if (!d.wg || typeof d.wg.port !== 'number' || !Number.isInteger(d.wg.port) || d.wg.port < 1 || d.wg.port > 65535) throw new Error('bad WireGuard port');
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
      const penalty = Math.floor(state.stake(offender) * PARAMS.SLASH_PERCENT / 100);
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
      if (!Array.isArray(rs) || !rs.length || rs.length > P.maxReceiptsPerClaim) throw new Error(`claim 1 to ${P.maxReceiptsPerClaim} receipts`);
      const cur = epochOf(height, P);
      const minBal = Math.round(P.receiptMinBalanceUmb * DECIMALS);
      const inClaim = new Set();
      for (const r of rs) { // check everything first...
        if (!verifyReceipt(r, chainId)) throw new Error('invalid receipt signature');
        if (r.host !== tx.from) throw new Error('receipt is for another webhost');
        if (!(r.epoch === cur || (r.epoch === cur - 1 && height % P.serviceEpoch < P.serviceGrace))) throw new Error('receipt epoch is closed');
        if (state.bal(r.client) + state.stake(r.client) < minBal) throw new Error(`customer wallet holds less than ${P.receiptMinBalanceUmb} UMB`);
        const seen = state.service[r.epoch];
        if ((seen && seen.sids[r.sid]) || inClaim.has(r.epoch + ':' + r.sid)) throw new Error('receipt already claimed');
        inClaim.add(r.epoch + ':' + r.sid);
      }
      for (const r of rs) { // ...then record
        const L = state.service[r.epoch] || (state.service[r.epoch] = { pool: 0, clients: {}, sids: {} });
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
  const tx = { ...unsigned, v: TX_VERSION, chainId, from: keypair.address, timestamp: unsigned.timestamp || Date.now() };
  if (withPubKey) tx.pubKey = toB64(keypair.publicKey);
  const id = txId(tx);
  tx.sig = toB64(C.provider().dsa.sign(keypair.secretKey, C.fromHex(id)));
  tx.id = id;
  return tx;
}
// A transaction's size for the block limit: its binary size, the bytes that actually travel
// between nodes (txcodec), or its JSON size if it has no binary form (older formats).
const TX_SIZE = new WeakMap();
const txBytes = (tx) => {
  let n = TX_SIZE.get(tx);
  if (n === undefined) { const b = encodeTx(tx); n = b ? b.length : JSON.stringify(tx).length; TX_SIZE.set(tx, n); }
  return n;
};

/* ------------------------------------------------------------------ PoS */
function selectProposer(state, prevHash, height, round = 0) {
  const vals = state.validators();
  if (!vals.length) return null;
  const total = vals.reduce((t, [, s]) => t + BigInt(s), 0n);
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
  constructor() { this.blocks = []; }
  count() { return this.blocks.length; }
  get(h) { return this.blocks[h] || null; }
  append(b) { if (b.height !== this.blocks.length) throw new Error('store out of order'); this.blocks.push(b); }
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
    if (!Number.isInteger(P.stakingRewardPercent) || P.stakingRewardPercent < 0 || P.stakingRewardPercent > 100) throw new Error('stakingRewardPercent must be a whole number 0-100');
    if (!Number.isInteger(P.serviceEpoch) || P.serviceEpoch < 2 || !Number.isInteger(P.serviceGrace) || P.serviceGrace < 0 || P.serviceGrace >= P.serviceEpoch) throw new Error('bad service epoch settings');
    if (!Number.isInteger(P.livenessWindow) || P.livenessWindow < 2 || !(P.receiptMinBalanceUmb >= 0) || !(P.maxReceiptsPerClaim >= 1 && P.maxReceiptsPerClaim <= 50)) throw new Error('bad network params');
    if (P.stateTree !== undefined && P.stateTree !== 1 && P.stateTree !== 2) throw new Error('stateTree must be 1 or 2');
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
      height: 0, chainId, timestamp, prevHash: '0'.repeat(64), founder, founderPubKey: founderPubKey || null, reserve: RESERVE_ADDRESS,
      bootstrap: bootstrap.map((b, i) => ({
        address: b.address, pubKey: b.pubKey,
        stake: b.stake || (i === 0 ? PARAMS.BOOTSTRAP_TOTAL - each * (bootstrap.length - 1) : each),
        webhost: b.webhost,
      })),
      // New networks use the incremental state tree; a genesis saved before it existed keeps the old one.
      sites, params: { stateTree: 2, ...(params || {}) }, founderLock: founderLock || undefined, txs: [],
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
      if (!Number.isSafeInteger(amount) || amount <= 0 || amount > PARAMS.FOUNDER_ALLOCATION || !Number.isSafeInteger(endHeight) || endHeight < 1) throw new Error('bad founder lock');
      s.locks.set(g.founder, { amount, endHeight });
    }
    s.add(RESERVE_ADDRESS, PARAMS.TOTAL_SUPPLY - PARAMS.FOUNDER_ALLOCATION - staked);
    for (const url of g.sites) s.sites.set(url, { addedBy: 'genesis', height: 0 });
    if (s.totalSupply() !== PARAMS.TOTAL_SUPPLY) throw new Error('genesis supply mismatch');
    if (blockHash(g) !== g.hash) throw new Error('genesis hash mismatch');
    s.height = 0;
    s.lastHash = g.hash;
  }

  get height() { return this.state.height; }
  get tip() { return this._tip; }
  getBlock(h) { return h === this.height ? this._tip : this.store.get(h); }
  recent(n) { const out = []; for (let h = this.height; h >= 0 && out.length < n; h--) out.push(this.getBlock(h)); return out; }
  expectedProposer(round = 0) { return selectProposer(this.state, this.state.lastHash, this.state.height + 1, round); }
  totalStake() { return this.state.valSet().total; }
  validatorPub(addr) { return this.state.pubkeys.get(addr); }

  /** Run a block against a copy of state. */
  _execute(block, base, allowPruned = false) {
    const s = base.clone();
    const h = block.height;
    const P = this.params;
    s.unbonding = s.unbonding.filter((u) => {
      if (u.release <= h) { s.add(u.address, u.amount); return false; }
      return true;
    });
    // downtime accounting from the (hash-committed) lastCommit
    if (block.lastCommit && this.prevVals) {
      const signed = new Set(block.lastCommit.sigs.map((x) => x.v));
      for (const a of this.prevVals.stakes.keys()) if (!signed.has(a) && !s.jailed.has(a)) s.missed.set(a, (s.missed.get(a) || 0) + 1);
    }
    let fees = 0;
    for (const tx of block.txs) fees += applyTx(s, tx, h, this.chainId, this.params, allowPruned);
    const reward = Math.min(PARAMS.BLOCK_REWARD, s.bal(RESERVE_ADDRESS));
    const toStaking = Math.floor(reward * P.stakingRewardPercent / 100);
    const toPool = reward - toStaking;
    s.add(RESERVE_ADDRESS, -reward);
    s.add(block.proposer, toStaking + fees);
    if (toPool > 0) {
      const ep = epochOf(h, P);
      const L = s.service[ep] || (s.service[ep] = { pool: 0, clients: {}, sids: {} });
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
          for (const [host, amt] of [...byHost].sort()) { s.add(host, amt); paid += amt; payouts.push({ epoch: ep, host, amount: amt, customers: clients.filter((c) => L.clients[c].includes(host)).length }); }
        }
        s.add(RESERVE_ADDRESS, L.pool - paid); // unclaimed pool and rounding dust go back to the reserve
        delete s.service[ep];
      }
    }
    const jailedNow = [];
    if (h % P.livenessWindow === 0) {
      const maxMissed = Math.floor(P.livenessWindow * (100 - P.minSignedPercent) / 100);
      for (const [a, m] of s.missed) {
        if (m > maxMissed && s.stake(a) > 0 && !s.jailed.has(a)) {
          const penalty = Math.floor(s.stake(a) * P.downtimeSlashBps / 10_000);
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

  buildProposal(signer, round = 0, timestamp = Date.now()) {
    const height = this.height + 1;
    if (signer.address !== this.expectedProposer(round)) throw new Error('not this validator\'s turn');
    // Highest fee first; a sender's later nonces become valid once earlier ones are in.
    // applyTx never half-applies, so one working copy of the state is enough.
    let candidates = [...this.mempool.values()].sort((a, b) => b.fee - a.fee || a.nonce - b.nonce);
    const trial = this.state.clone();
    const txs = [];
    let bytes = 0;
    while (candidates.length && txs.length < PARAMS.MAX_TXS_PER_BLOCK) {
      const waiting = [];
      for (const tx of candidates) {
        if (txs.length >= PARAMS.MAX_TXS_PER_BLOCK) break;
        const n = txBytes(tx);
        if (bytes + n > MAX_BLOCK_TX_BYTES) continue;
        if (tx.nonce > trial.nonce(tx.from) + 1) { waiting.push(tx); continue; }
        try { applyTx(trial, tx, height, this.chainId, this.params); txs.push(tx); bytes += n; } catch (_) { /* not valid now */ }
      }
      if (waiting.length === candidates.length) break;
      candidates = waiting;
    }
    const block = {
      height, chainId: this.chainId, prevHash: this.state.lastHash, round, timestamp: Math.max(timestamp, this.tip.timestamp + 1),
      proposer: signer.address, proposerPub: C.toHex(signer.publicKey),
      lastCommit: height > 1 ? this.tip.commit : null,
      txRoot: txRootOf(txs), txCount: txs.length, stateRoot: '', valHash: '', txs,
    };
    const { state } = this._execute({ ...block, hash: 'pending' }, this.state);
    block.stateRoot = state.root();
    block.valHash = state.valHash();
    block.hash = blockHash(block);
    block.sig = C.toHex(C.provider().dsa.sign(signer.secretKey, C.fromHex(block.hash)));
    return block;
  }

  validateProposal(block, { now = Date.now(), checkClock = true, allowPruned = false } = {}) {
    // The same block is usually validated twice (when it is proposed and when it is
    // committed). Executing it again on the same base state gives the same result.
    const memo = this._validated;
    if (memo && memo.block === block && memo.base === this.state && memo.hash === block.hash) {
      if (checkClock && block.timestamp > now + PARAMS.MAX_CLOCK_DRIFT_MS) throw new Error('timestamp in the future');
      return memo.res;
    }
    if (!block || block.height !== this.height + 1) throw new Error('non-sequential block');
    if (block.prevHash !== this.state.lastHash) throw new Error('prevHash mismatch');
    if (block.chainId !== this.chainId) throw new Error('wrong chain');
    if (!Number.isInteger(block.round) || block.round < 0) throw new Error('bad round');
    if (!Array.isArray(block.txs) || block.txs.length > PARAMS.MAX_TXS_PER_BLOCK) throw new Error('bad tx list');
    let size = 0;
    for (const t of block.txs) { if (!t || typeof t !== 'object') throw new Error('bad tx list'); size += txBytes(t); }
    if (size > MAX_BLOCK_TX_BYTES) throw new Error('block too large'); // same measure the proposer used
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
    this._validated = { block, base: this.state, hash: block.hash, res };
    return res;
  }

  verifyCommit(block) { return checkCommit(this.state.valSet(), this.chainId, block.height, block.hash, block.commit); }

  /** Validate + commit a block. `persist:false` is used when replaying blocks already in the store. */
  addBlock(block, opts = {}) {
    // A finalized block whose transaction signatures were removed (old blocks, see
    // storage/blockstore) is accepted on the strength of its commit: more than 2/3 of stake
    // signed this exact block, after checking every signature. So the commit is checked
    // first, and only then are the transactions run without their signatures.
    const pruned = Array.isArray(block.txs) && block.txs.some((t) => t && t.sig === undefined);
    if (pruned) this.verifyCommit(block);
    const res = this.validateProposal(block, { checkClock: false, ...opts, allowPruned: pruned });
    if (!pruned) this.verifyCommit(block);
    if (res.state.valHash() !== this.state.valHash()) block.vals = res.state.validators().map(([a, st]) => [a, st, res.state.pubkeys.get(a)]);
    else delete block.vals;
    if (opts.persist !== false) this.store.append(block);
    this.prevVals = this.state.valSet();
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
      height: this.height, state: this.state.toJSON(),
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
    const s = this.state.clone();
    const h = this.height + 1;
    const counts = new Map();
    const txs = [...this.mempool.values()].sort((a, b) => (a.from < b.from ? -1 : a.from > b.from ? 1 : a.nonce - b.nonce));
    for (const tx of txs) {
      try { applyTx(s, tx, h, this.chainId, this.params); counts.set(tx.from, (counts.get(tx.from) || 0) + 1); } catch (_) { this.mempool.delete(tx.id); }
    }
    this._pend = { state: s, height: h, counts };
    this._releaseEarly();
  }

  submitTx(tx) {
    if (!tx || typeof tx.id !== 'string') throw new Error('bad transaction');
    if (this.mempool.has(tx.id)) return tx.id;
    if (this.mempool.size >= PARAMS.MAX_MEMPOOL) throw new Error('mempool full, try again shortly');
    const p = this._pending();
    if ((p.counts.get(tx.from) || 0) >= PARAMS.MAX_PENDING_PER_SENDER) throw new Error('too many pending transactions from this sender');
    try {
      applyTx(p.state, tx, p.height, this.chainId, this.params);
    } catch (e) {
      // Gossip can deliver a sender's nonce 5 before nonce 4. Hold such txs briefly
      // and retry them when the gap fills, instead of dropping them.
      const want = p.state.nonce(tx.from) + 1;
      if (/^bad nonce/.test(e.message) && Number.isInteger(tx.nonce) && tx.nonce > want && tx.nonce <= want + PARAMS.MAX_PENDING_PER_SENDER) this._holdEarly(tx);
      throw e;
    }
    p.counts.set(tx.from, (p.counts.get(tx.from) || 0) + 1);
    this.mempool.set(tx.id, tx);
    if (this.onAccept) this.onAccept(tx); // e.g. announce it to peers
    this._releaseEarly(tx.from);
    return tx.id;
  }

  _holdEarly(tx) {
    if (!this.early) this.early = new Map(); // id -> {tx, at}
    if (this.early.has(tx.id)) return;
    this.early.set(tx.id, { tx, at: Date.now() });
    if (this.early.size > EARLY_MAX) this.early.delete(this.early.keys().next().value);
  }
  _releaseEarly(from) {
    if (!this.early || !this.early.size) return;
    const now = Date.now();
    const p = this._pend;
    let more = true;
    while (more) {
      more = false;
      for (const [id, e] of this.early) {
        if (now - e.at > EARLY_TTL_MS) { this.early.delete(id); continue; }
        if (from !== undefined && e.tx.from !== from) continue;
        if (e.tx.nonce !== p.state.nonce(e.tx.from) + 1) continue;
        this.early.delete(id);
        try { this.submitTx(e.tx); more = true; } catch (_) { /* no longer valid */ }
        break;
      }
    }
  }

  nextNonce(address) {
    let n = this.state.nonce(address);
    for (const t of this.mempool.values()) if (t.from === address) n = Math.max(n, t.nonce);
    return n + 1;
  }

  /** True once the chain (or a waiting tx) has the address's public key, so new txs can leave it out. */
  knowsKey(address) { return this.state.pubkeys.has(address); }
  /** Public key from the chain or from a waiting tx. */
  pubKeyOf(address) { return this.state.pubkeys.get(address) || (this._pend && this._pend.state.pubkeys.get(address)); }

  static fromBlocks(blocks) {
    const chain = new Chain(blocks[0]);
    for (const b of blocks.slice(1)) chain.addBlock(b);
    return chain;
  }
}

module.exports = {
  Chain, State, MemoryStore, PARAMS, DEFAULT_LIVENESS, DEFAULT_PARAMS, signReceipt, verifyReceipt, epochOf, DECIMALS, UMB, RESERVE_ADDRESS, ADDR_RE, WG_KEY_RE,
  signTx, txId, txBytes, verifySig, markVerified, txSigInputs, TX_VERSION, MAX_BLOCK_TX_BYTES, blockHash, headerOf, txRootOf, canonical, selectProposer, validateUrl,
  voteBytes, signVote, verifyVote, checkEvidence, checkCommit, isQuorum, valHashOf, valSetFromList, verifyStateProof,
  __applyTx: applyTx, // for benchmarks
};
